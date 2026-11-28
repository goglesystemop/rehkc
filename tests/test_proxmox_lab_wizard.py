"""Comprehensive unit & GUI integration tests for Proxmox VE LAB connection wizard.

Covers:
- Strict HTTPS endpoint validation, default port 8006, unsafe host/URL refusal.
- Real TLS server with self-signed certificate: system CA default refusal, unauthenticated
  certificate inspection (zero token sent), strict SHA-256 fingerprint pin mismatch refusal
  before any HTTP bytes/token are sent, and verified SHA-256 pinned inventory read.
- Strict read-only GET allowlist (all mutating methods/paths refused before socket open).
- Proxmox 401/403/permission-filtered/empty/redirect/oversized/timeout/malformed responses.
- Token secret redaction across repr/str/errors and secret-free 0o600 persistence.
- Strict (node, vmid) reconciliation without silent remapping on rename/renumbering.
- Worker identity mismatch blocking against saved Proxmox VM association.
- OS-FIRST -> OS-aware discovery -> reuse installed tools -> install-if-missing policy
  (Windows, Linux unimplemented stop, unknown OS stop, cross-VM refusal).
- Real Qt offscreen GUI tests for ProxmoxWizardDialog, LabDialog, GoalDialog, menu action,
  async non-blocking + stale cancellation, old standalone JSON flow, and offline run reopen.
"""
from datetime import datetime, timedelta, timezone
import hashlib
import http.server
import ipaddress
import json
import os
from pathlib import Path
import socketserver
import ssl
import stat
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / 'app'
if str(APP) not in sys.path:
    sys.path.insert(0, str(APP))

from PyQt5.QtCore import QProcess
from PyQt5.QtWidgets import QApplication, QLineEdit

from rea_lab_associations import (
    HypervisorAssociationStore,
    assert_no_secrets,
    build_association_record,
    build_guest_os_context,
    evaluate_lab_tool_reuse,
    reconcile_vm_observation,
    verify_worker_matches_association,
)
from rea_lab_hypervisor import (
    HypervisorAuthError,
    HypervisorPermissionError,
    HypervisorProtocolError,
    HypervisorProvider,
    HypervisorTimeoutError,
    HypervisorTlsError,
    ProxmoxCredentials,
    ProxmoxLabProvider,
    TlsTrustConfig,
    create_hypervisor_provider,
    fetch_peer_certificate_info,
    normalize_proxmox_endpoint,
    normalize_sha256_fingerprint,
    redact_secrets,
)
from rea_lab_selection import ProfileCatalog, enrollment
from rehkc_goal_ui import GoalDialog
from rehkc_lab_ui import LabDialog
from rehkc_proxmox_wizard import ProxmoxWizardDialog


def _generate_self_signed_cert(directory):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'pve-unit-test.local')])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.IPv4Address('127.0.0.1'))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = Path(directory) / 'pve-test.crt'
    key_path = Path(directory) / 'pve-test.key'
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    fp_hex = hashlib.sha256(der).hexdigest().upper()
    fp = ':'.join(fp_hex[i:i + 2] for i in range(0, 64, 2))
    return cert_path, key_path, fp


class _FakeProxmoxHttpsServer:
    """Real local TLS HTTPS server simulating Proxmox VE /api2/json endpoints."""

    def __init__(self, cert_path, key_path, handler_fn):
        self.requests = []
        self.handler_fn = handler_fn

        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_GET(self):
                auth = self.headers.get('Authorization', '')
                outer.requests.append(('GET', self.path, auth))
                status, body, extra_headers = outer.handler_fn('GET', self.path, auth)
                if isinstance(body, (dict, list)):
                    payload = json.dumps(body).encode('utf-8')
                elif isinstance(body, str):
                    payload = body.encode('utf-8')
                else:
                    payload = body
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                for k, v in (extra_headers or {}).items():
                    self.send_header(k, v)
                self.send_header('Content-Length', str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        class ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

            def handle_error(self, request, client_address):
                # Expected when TLS pin/CA validation deliberately closes the socket pre-HTTP.
                return

        self.server = ThreadedServer(('127.0.0.1', 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.endpoint = f'https://127.0.0.1:{self.port}'
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


def _wait_until(app, predicate, timeout=4.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        app.processEvents()
        if predicate():
            return True
        time.sleep(0.01)
    app.processEvents()
    return bool(predicate())


def _write_private_json(path, doc):
    path.write_text(json.dumps(doc), encoding='utf-8')
    path.chmod(0o600)
    return path


class ProxmoxBackendSecurityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='rea-pve-unit-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.cert_path, self.key_path, self.cert_fp = _generate_self_signed_cert(self.root)
        self.creds = ProxmoxCredentials('ankare@pve!readonly', 'super-secret-token-value-12345')

    def test_endpoint_and_credential_validation(self):
        ep, host, port = normalize_proxmox_endpoint('pve.lab.internal')
        self.assertEqual((ep, host, port), ('https://pve.lab.internal:8006', 'pve.lab.internal', 8006))
        ep6, host6, port6 = normalize_proxmox_endpoint('https://[::1]:9006')
        self.assertEqual((ep6, host6, port6), ('https://[::1]:9006', '::1', 9006))
        for bad in (
            'http://192.168.1.10:8006',
            'https://user:pass@192.168.1.10:8006',
            'https://192.168.1.10:8006/api2/json',
            'https://192.168.1.10:8006?token=leak',
            'https://192.168.1.10:8006#frag',
            'https://0.0.0.0:8006',
            'https://169.254.169.254:8006',
            'https://224.0.0.1:8006',
            'https://[::ffff:169.254.169.254]:8006',
            'https://[::ffff:0.0.0.0]:8006',
            'https://[::ffff:224.0.0.1]:8006',
            'https://bad host:8006',
            'https://pve.local:99999',
        ):
            with self.assertRaises(ValueError, msg=bad):
                normalize_proxmox_endpoint(bad)

        self.assertNotIn('super-secret-token-value-12345', repr(self.creds))
        self.assertNotIn('super-secret-token-value-12345', str(self.creds))
        with self.assertRaises(ValueError):
            ProxmoxCredentials('invalid-token-id', 'valid-secret')
        with self.assertRaises(ValueError):
            ProxmoxCredentials('u@pve!t=extra', 'valid-secret')
        with self.assertRaises(ValueError):
            ProxmoxCredentials('u@pve!t', 'PVEAPIToken=u@pve!t=abc')
        with self.assertRaises(ValueError):
            ProxmoxCredentials('u@pve!t', 'line1\nline2')

    def test_readonly_interface_and_future_provider_slot(self):
        pve = ProxmoxLabProvider('https://127.0.0.1:8006', self.creds)
        self.assertIsInstance(pve, HypervisorProvider)
        for forbidden_attr in ('start', 'stop', 'reboot', 'shutdown', 'snapshot', 'rollback', 'clone', 'delete', 'migrate', 'exec'):
            self.assertFalse(hasattr(pve, forbidden_attr), f'Mutating method must not exist: {forbidden_attr}')
        for method in ('POST', 'PUT', 'DELETE', 'PATCH'):
            with self.assertRaises(HypervisorProtocolError):
                pve._request(method, '/cluster/resources?type=vm')
        for bad_path in (
            '/nodes/pve/qemu/116/status/start',
            '/nodes/pve/qemu/116/status/stop',
            '/nodes/pve/qemu/116/snapshot',
            '/nodes/pve/qemu/116/agent/exec',
            '/access/users',
            '/nodes/../etc/passwd',
            '/nodes/pve/qemu/116/config',
        ):
            with self.assertRaises(HypervisorProtocolError, msg=bad_path):
                pve._request('GET', bad_path)
        for unsupported in ('vmware', 'virtualbox', 'hyperv'):
            with self.assertRaises(NotImplementedError):
                create_hypervisor_provider(unsupported)

    def test_tls_default_rejects_self_signed_and_pinned_mismatch_sends_zero_http(self):
        def handler(method, path, auth):
            return 200, {'data': []}, {}

        srv = _FakeProxmoxHttpsServer(self.cert_path, self.key_path, handler)
        self.addCleanup(srv.close)

        # 1. Default system_ca MUST refuse self-signed cert (no verify=False)
        pve_default = ProxmoxLabProvider(srv.endpoint, self.creds)
        with self.assertRaises(HypervisorTlsError):
            pve_default.list_vms()
        self.assertEqual(srv.requests, [])

        # 2. Unauthenticated cert inspection sends ZERO HTTP requests & ZERO tokens
        cert_info = fetch_peer_certificate_info(srv.endpoint)
        self.assertEqual(cert_info['fingerprint_sha256'], self.cert_fp)
        self.assertIn('pve-unit-test.local', cert_info['subject'])
        self.assertEqual(srv.requests, [])

        # 3. Wrong SHA-256 pin MUST refuse BEFORE sending HTTP or Authorization header
        wrong_fp = ':'.join(['AA'] * 32)
        pve_wrong_pin = ProxmoxLabProvider(
            srv.endpoint,
            self.creds,
            tls=TlsTrustConfig(mode='pinned_sha256', fingerprint_sha256=wrong_fp),
        )
        with self.assertRaises(HypervisorTlsError):
            pve_wrong_pin.list_vms()
        self.assertEqual(srv.requests, [])

    def test_pinned_tls_inventory_auth_permissions_redirects_budget_timeout_redaction(self):
        expected_auth = self.creds.authorization_header()
        mode = {'case': 'ok'}

        def handler(method, path, auth):
            c = mode['case']
            if c == '401':
                return 401, {'error': f'denied for {auth}'}, {}
            if c == '403_all':
                return 403, {'data': None}, {}
            if c == '403_fallback_partial':
                if path == '/api2/json/version':
                    return 403, {}, {}
                if path == '/api2/json/cluster/resources?type=vm':
                    return 403, {}, {}
                if path == '/api2/json/nodes':
                    return 200, {'data': [{'node': 'pve1', 'status': 'online'}, {'node': 'pve2', 'status': 'online'}]}, {}
                if path == '/api2/json/nodes/pve1/qemu':
                    return 200, {'data': [{'vmid': 116, 'name': 'win11-lab', 'status': 'running'}]}, {}
                if path == '/api2/json/nodes/pve2/qemu':
                    return 403, {}, {}
            if c == 'empty':
                if path == '/api2/json/version':
                    return 200, {'data': {'version': '9.2.1', 'release': '1'}}, {}
                return 200, {'data': []}, {}
            if c == 'redirect':
                return 302, '', {'Location': 'https://evil.example.invalid/steal'}
            if c == 'oversized':
                return 200, b'{"data": "' + b'A' * 3000 + b'"}', {}
            if c == 'malformed':
                return 200, '{"data": 1, "data": 2}', {}
            if c == 'timeout':
                time.sleep(2.2)
                return 200, {'data': []}, {}
            # default ok
            if path == '/api2/json/version':
                return 200, {'data': {'version': '9.2.0', 'release': '2'}}, {}
            if path == '/api2/json/cluster/resources?type=vm':
                return 200, {
                    'data': [
                        {'id': 'qemu/116', 'type': 'qemu', 'node': 'pve', 'vmid': 116, 'name': 'win11-lab', 'status': 'running', 'maxcpu': 4, 'maxmem': 8589934592},
                        {'id': 'qemu/105', 'type': 'qemu', 'node': 'pve', 'vmid': 105, 'name': 'ubuntu-off', 'status': 'stopped'},
                        {'id': 'lxc/200', 'type': 'lxc', 'node': 'pve', 'vmid': 200, 'name': 'ct-dns', 'status': 'running'},
                    ]
                }, {}
            if path == '/api2/json/nodes/pve/qemu/116/status/current':
                return 200, {'data': {'name': 'win11-lab', 'status': 'running', 'uptime': 1234, 'cpus': 4}}, {}
            return 404, {}, {}

        srv = _FakeProxmoxHttpsServer(self.cert_path, self.key_path, handler)
        self.addCleanup(srv.close)
        tls_pin = TlsTrustConfig(mode='pinned_sha256', fingerprint_sha256=self.cert_fp)

        pve = ProxmoxLabProvider(srv.endpoint, self.creds, tls=tls_pin, timeout=5.0)
        inv = pve.list_vms()
        self.assertEqual(inv.cluster_version, 'PVE 9.2.0 (release 2)')
        self.assertEqual([(v.node, v.vmid, v.status) for v in inv.vms], [('pve', 105, 'stopped'), ('pve', 116, 'running')])
        self.assertEqual(inv.lxc_count, 1)
        self.assertFalse(inv.partial_inventory)
        self.assertTrue(all(auth == expected_auth for _, _, auth in srv.requests))

        st = pve.vm_status('pve', 116)
        self.assertEqual(st['status'], 'running')
        self.assertEqual(st['vmid'], 116)

        mode['case'] = '401'
        with self.assertRaises(HypervisorAuthError) as ctx401:
            pve.list_vms()
        self.assertNotIn('super-secret-token-value-12345', str(ctx401.exception))

        mode['case'] = '403_all'
        with self.assertRaises(HypervisorPermissionError) as ctx403:
            pve.list_vms()
        self.assertIn('VM.Audit', str(ctx403.exception))

        mode['case'] = '403_fallback_partial'
        partial_inv = pve.list_vms()
        self.assertTrue(partial_inv.partial_inventory)
        self.assertEqual(len(partial_inv.vms), 1)
        self.assertIn('pve2', partial_inv.permission_warning)

        mode['case'] = 'empty'
        empty_inv = pve.list_vms()
        self.assertTrue(empty_inv.partial_inventory)
        self.assertIn('VM.Audit', empty_inv.permission_warning)

        mode['case'] = 'redirect'
        with self.assertRaises(HypervisorProtocolError):
            pve.list_vms()

        mode['case'] = 'oversized'
        pve_small = ProxmoxLabProvider(srv.endpoint, self.creds, tls=tls_pin, max_bytes=1024)
        with self.assertRaises(HypervisorProtocolError):
            pve_small.list_vms()

        mode['case'] = 'malformed'
        with self.assertRaises(HypervisorProtocolError):
            pve.list_vms()

        mode['case'] = 'timeout'
        pve_fast = ProxmoxLabProvider(srv.endpoint, self.creds, tls=tls_pin, timeout=1.0)
        with self.assertRaises(HypervisorTimeoutError):
            pve_fast.list_vms()

        # Redaction helper scrubs literal secret and PVEAPIToken headers
        leaked = f'Failure header Authorization: PVEAPIToken=ankare@pve!readonly=super-secret-token-value-12345'
        redacted = redact_secrets(leaked, self.creds.secret_values())
        self.assertNotIn('super-secret-token-value-12345', redacted)
        self.assertIn('<redacted>', redacted)


class AssociationAndOsFirstPolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='rea-pve-assoc-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.store = HypervisorAssociationStore(self.root / 'lab-associations')

    def test_secret_free_storage_permissions_and_rejection(self):
        fp = normalize_sha256_fingerprint('ab' * 32)
        enroll = _write_private_json(
            self.root / 'vm116.json',
            {'endpoint': 'https://lab.example.invalid/rpc', 'expected_worker_id': '1' * 32, 'token_file': str(self.root / 'k'), 'client_id': 'c'},
        )
        _, locator, digest = enrollment(enroll)
        record = build_association_record(
            label='VM116 Windows LAB',
            endpoint='https://192.168.1.50:8006',
            tls=TlsTrustConfig(mode='pinned_sha256', fingerprint_sha256=fp),
            token_id='ankare@pve!readonly',
            node='pve',
            vmid=116,
            vm_name='win11-lab',
            worker={
                'enrollment_profile': str(enroll),
                'enrollment_sha256': digest,
                'lab_id': locator,
                'expected_worker_id': '1' * 32,
                'expected_machine_id': '2' * 32,
                'catalog_sha256': digest,
                'verified_os': 'Windows',
                'verified_architecture': 'AMD64',
            },
        )
        saved = self.store.save(record)
        saved_file = self.store.directory / (saved['id'] + '.json')
        self.assertEqual(stat.S_IMODE(self.store.directory.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(saved_file.stat().st_mode), 0o600)
        raw_text = saved_file.read_text(encoding='utf-8')
        self.assertNotIn('PVEAPIToken=', raw_text)
        self.assertNotIn('token_secret', raw_text)
        self.assertEqual(self.store.get(saved['id']), saved)

        # Attempting to store secrets fails closed
        with self.assertRaises(ValueError):
            assert_no_secrets({'token_secret': 'should-never-save'})
        with self.assertRaises(ValueError):
            assert_no_secrets({'note': 'PVEAPIToken=u@pve!t=secret'})

        # Duplicate (provider, endpoint, node, vmid) under different ID refused
        dup = build_association_record(
            label='Duplicate VM116',
            endpoint='https://192.168.1.50:8006',
            tls=TlsTrustConfig(mode='pinned_sha256', fingerprint_sha256=fp),
            token_id='ankare@pve!readonly',
            node='pve',
            vmid=116,
            vm_name='win11-lab',
            worker=None,
        )
        with self.assertRaises(ValueError):
            self.store.save(dup)

    def test_reconcile_prevents_silent_remapping_and_worker_mismatch_refused(self):
        from rea_lab_hypervisor import HypervisorInventory, HypervisorVm

        enroll = _write_private_json(
            self.root / 'vm116.json',
            {'endpoint': 'https://lab.example.invalid/rpc', 'expected_worker_id': '1' * 32, 'token_file': str(self.root / 'k'), 'client_id': 'c'},
        )
        _, locator, digest = enrollment(enroll)
        assoc = build_association_record(
            label='VM116',
            endpoint='https://192.168.1.50:8006',
            tls=TlsTrustConfig(mode='system_ca'),
            token_id='ankare@pve!readonly',
            node='pve',
            vmid=116,
            vm_name='win11-lab',
            worker={
                'enrollment_profile': str(enroll),
                'enrollment_sha256': digest,
                'lab_id': locator,
                'expected_worker_id': '1' * 32,
                'expected_machine_id': '2' * 32,
                'catalog_sha256': None,
                'verified_os': 'Windows',
                'verified_architecture': 'AMD64',
            },
        )
        # 1. Renamed at same (node, vmid) -> flagged warning
        inv_renamed = HypervisorInventory(
            provider='proxmox',
            endpoint='https://192.168.1.50:8006',
            vms=(HypervisorVm('proxmox', 'pve', 116, 'repurposed-vm', 'qemu', 'stopped'),),
        )
        rec = reconcile_vm_observation(assoc, inv_renamed)
        self.assertEqual(rec['state'], 'found')
        self.assertTrue(rec['vm_renamed'])
        self.assertEqual(rec['vm_status'], 'stopped')
        self.assertTrue(any('otomatik başlatmaz' in w for w in rec['warnings']))

        # 2. Renumbered to pve/216 with same name -> NEVER silently remapped!
        inv_renumbered = HypervisorInventory(
            provider='proxmox',
            endpoint='https://192.168.1.50:8006',
            vms=(HypervisorVm('proxmox', 'pve', 216, 'win11-lab', 'qemu', 'running'),),
        )
        rec2 = reconcile_vm_observation(assoc, inv_renumbered)
        self.assertEqual(rec2['state'], 'missing')
        self.assertIsNone(rec2['vm'])
        self.assertEqual(rec2['same_name_elsewhere'], ['pve/216'])
        self.assertTrue(any('Sessiz yeniden eşleme YAPILMADI' in w for w in rec2['warnings']))

        # 3. Worker identity mismatch rejected
        good_reply = {
            'lab_id': locator,
            'enrollment_sha256': digest,
            'worker': {'worker_id': '1' * 32, 'machine_id': '2' * 32, 'os': 'Windows', 'architecture': 'AMD64'},
        }
        self.assertTrue(verify_worker_matches_association(assoc, good_reply))
        bad_machine = dict(good_reply, worker=dict(good_reply['worker'], machine_id='9' * 32))
        with self.assertRaisesRegex(ValueError, 'Makine ID'):
            verify_worker_matches_association(assoc, bad_machine)
        bad_worker = dict(good_reply, worker=dict(good_reply['worker'], worker_id='8' * 32))
        with self.assertRaisesRegex(ValueError, 'Worker ID'):
            verify_worker_matches_association(assoc, bad_worker)
        bad_os = dict(good_reply, worker=dict(good_reply['worker'], os='Linux'))
        with self.assertRaisesRegex(ValueError, 'işletim sistemi'):
            verify_worker_matches_association(assoc, bad_os)

    def test_os_context_drives_whole_pipeline_and_ignores_untrusted_proxmox_hint(self):
        # Proxmox host/QEMU hint alone NEVER establishes trusted guest OS
        unverified = build_guest_os_context(None, hypervisor_hint={'provider': 'proxmox', 'node': 'pve', 'vmid': 116, 'vm_type': 'qemu'})
        self.assertFalse(unverified['trusted'])
        self.assertTrue(unverified['must_block_execution'])
        self.assertEqual(unverified['family'], 'unknown')
        self.assertEqual(unverified['adapters']['shell_syntax']['status'], 'blocked')
        self.assertEqual(unverified['adapters']['filesystem_rules']['status'], 'blocked')
        self.assertEqual(unverified['adapters']['cleanup_recovery']['status'], 'blocked')

        # Verified Windows guest unlocks Windows capability adapters (while installer remains unimplemented)
        win_ctx = build_guest_os_context({'os': 'Windows', 'architecture': 'AMD64'})
        self.assertTrue(win_ctx['trusted'])
        self.assertFalse(win_ctx['must_block_execution'])
        self.assertEqual(win_ctx['adapters']['shell_syntax']['id'], 'windows_powershell_cmd')
        self.assertEqual(win_ctx['adapters']['filesystem_rules']['id'], 'windows_drive_literal')
        self.assertEqual(win_ctx['adapters']['process_service_api']['id'], 'windows_scm_win32')
        self.assertEqual(win_ctx['adapters']['installer_manager']['status'], 'unimplemented')

        # Verified Linux guest keeps Windows adapters OFF and unlocks POSIX static/discovery (debugger stays unimplemented)
        linux_ctx = build_guest_os_context({'os': 'Linux', 'architecture': 'x86_64'})
        self.assertTrue(linux_ctx['trusted'])
        self.assertEqual(linux_ctx['adapters']['tool_discovery']['id'], 'linux-posix-catalog-v1')
        self.assertEqual(linux_ctx['adapters']['tool_discovery']['status'], 'implemented')
        self.assertEqual(linux_ctx['adapters']['filesystem_rules']['id'], 'posix_literal_path')
        self.assertEqual(linux_ctx['adapters']['debugger_adapters']['ids'], [])
        self.assertEqual(linux_ctx['adapters']['debugger_adapters']['status'], 'unimplemented')

        # Darwin (macOS) MUST NOT be misclassified as Windows ('win' in 'darwin' regression guard)
        darwin_ctx = build_guest_os_context({'os': 'Darwin', 'architecture': 'ARM64'})
        self.assertEqual(darwin_ctx['family'], 'macos')
        self.assertTrue(darwin_ctx['must_block_execution'])
        self.assertEqual(darwin_ctx['adapters']['shell_syntax']['status'], 'blocked')

        # Unsupported string containing 'win' must not default to Windows
        odd_ctx = build_guest_os_context({'os': 'Cygwin', 'architecture': 'x86_64'})
        self.assertEqual(odd_ctx['family'], 'unsupported')
        self.assertTrue(odd_ctx['must_block_execution'])

        # Failed discovery on verified Windows guest marks required tools as unknown, not install_required
        failed_disc = evaluate_lab_tool_reuse(
            {'supported': False, 'error': 'timeout'},
            worker_identity={'os': 'Windows', 'architecture': 'AMD64'},
            required_tools=('ghidra',),
        )
        self.assertEqual(failed_disc['tools'][0]['classification'], 'unknown')
        self.assertFalse(failed_disc['tools'][0]['download_required'])

    def test_os_first_tool_reuse_policy_windows_linux_unknown_and_cross_vm(self):
        # 1. Authenticated Windows guest -> windows adapter, reuse installed, mark missing
        win_report = {
            'supported': True,
            'host_name': 'DESKTOP-LAB116',
            'account': 'labuser',
            'elevated': False,
            'powershell_version': '5.1.19041',
            'machine_id': '2' * 32,
            'tools': [
                {'id': 'x64dbg', 'category': 'debugger', 'status': 'available', 'path': r'C:\ProgramData\chocolatey\bin\x64dbg.exe'},
                {'id': 'ida', 'category': 'disassembler', 'status': 'available', 'path': r'C:\Program Files\IDA Professional 9.5\ida.exe'},
                {'id': 'ghidra', 'category': 'disassembler', 'status': 'unavailable'},
                {'id': 'procmon', 'category': 'monitor', 'status': 'blocked'},
            ],
        }
        win_policy = evaluate_lab_tool_reuse(
            win_report,
            worker_identity={'os': 'Windows', 'architecture': 'AMD64', 'machine_id': '2' * 32},
            lab_id='1' * 32,
            x64dbg_gui_report={'supported': True, 'gui_ready': True},
        )
        self.assertEqual(win_policy['ordering'], 'os_first_then_discover_then_reuse_then_install')
        self.assertEqual(win_policy['guest_os']['family'], 'windows')
        self.assertEqual(win_policy['discovery_adapter']['id'], 'windows-ssh-catalog-v1')
        self.assertFalse(win_policy['general_auto_installer_implemented'])
        by_id = {t['id']: t for t in win_policy['tools']}
        self.assertEqual(by_id['x64dbg']['decision'], 'reuse_installed')
        self.assertFalse(by_id['x64dbg']['download_required'])
        self.assertIn('kanıt izolasyonu', by_id['x64dbg']['isolation_note'])
        self.assertEqual(by_id['ghidra']['decision'], 'install_required')
        self.assertIn('Kurulum gerekiyor', by_id['ghidra']['status_label'])
        self.assertEqual(by_id['procmon']['decision'], 'blocked')
        self.assertFalse(by_id['procmon']['download_required'])

        # 2. Authenticated Linux guest -> NEVER uses Windows fixed-path catalog; rejects Windows report fail-closed
        linux_policy = evaluate_lab_tool_reuse(
            win_report,
            worker_identity={'os': 'Linux', 'architecture': 'x86_64', 'machine_id': '2' * 32},
            lab_id='1' * 32,
        )
        self.assertEqual(linux_policy['guest_os']['family'], 'linux')
        self.assertEqual(linux_policy['discovery_adapter']['status'], 'cross_os_report_rejected')
        self.assertFalse(linux_policy['supported'])
        self.assertEqual(linux_policy['tools'], [])
        self.assertIn('Windows sabit yol kataloğu uygulanmadı', linux_policy['stopped_reason'])

        # 3. Unknown / unverified guest OS -> STOP/UNKNOWN, never assume Windows
        unknown_policy = evaluate_lab_tool_reuse(win_report, worker_identity={}, lab_id='1' * 32)
        self.assertEqual(unknown_policy['guest_os']['family'], 'unknown')
        self.assertEqual(unknown_policy['discovery_adapter']['status'], 'stopped_unknown_os')
        self.assertFalse(unknown_policy['supported'])
        self.assertIn('UNKNOWN', unknown_policy['stopped_reason'])

        # 4. Cross-VM inventory rejected
        with self.assertRaisesRegex(ValueError, 'Farklı bir VM'):
            evaluate_lab_tool_reuse(
                win_report,
                worker_identity={'os': 'Windows', 'architecture': 'AMD64', 'machine_id': '9' * 32},
            )


class ProxmoxGuiIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='rea-pve-gui-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.cfg = self.root / 'config'
        self.data = self.root / 'data'
        self.cfg.mkdir(mode=0o700)
        self.data.mkdir(mode=0o700)
        self.env = patch.dict(os.environ, {'REHKC_CONFIG_DIR': str(self.cfg), 'REHKC_DATA_DIR': str(self.data)})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.catalog = ProfileCatalog(self.cfg / 'labs')
        self.associations = HypervisorAssociationStore(self.cfg / 'lab-associations')
        self.cert_path, self.key_path, self.cert_fp = _generate_self_signed_cert(self.root)
        self.secret = 'gui-test-secret-never-saved-999'

    def _make_enrollment(self, name='vm116.json', worker_id='1' * 32):
        return _write_private_json(
            self.root / name,
            {
                'endpoint': 'https://lab.example.invalid/rpc',
                'expected_worker_id': worker_id,
                'token_file': str(self.root / 'key'),
                'client_id': 'operator',
            },
        )

    def test_wizard_async_selection_worker_binding_secret_free_save_and_reopen(self):
        def handler(method, path, auth):
            if path == '/api2/json/version':
                return 200, {'data': {'version': '9.2.0', 'release': '1'}}, {}
            if path == '/api2/json/cluster/resources?type=vm':
                return 200, {
                    'data': [
                        {'id': 'qemu/116', 'type': 'qemu', 'node': 'pve', 'vmid': 116, 'name': 'win11-lab', 'status': 'running'},
                        {'id': 'qemu/120', 'type': 'qemu', 'node': 'pve', 'vmid': 120, 'name': 'win10-off', 'status': 'stopped'},
                    ]
                }, {}
            return 404, {}, {}

        srv = _FakeProxmoxHttpsServer(self.cert_path, self.key_path, handler)
        self.addCleanup(srv.close)

        enroll_path = self._make_enrollment()
        cat_entry = self.catalog.add(enroll_path, 'VM116 Worker')

        wizard = ProxmoxWizardDialog(catalog=self.catalog, associations=self.associations)
        self.addCleanup(wizard.close)

        # Only Proxmox VE is exposed as provider; no VMware/VirtualBox
        self.assertEqual(wizard.provider_combo.count(), 1)
        self.assertEqual(wizard.provider_combo.currentData(), 'proxmox')
        # Secure default: system_ca; password echo masked
        self.assertEqual(wizard.tls_mode_combo.currentData(), 'system_ca')
        self.assertEqual(wizard.token_secret_edit.echoMode(), QLineEdit.Password)

        wizard.nickname_edit.setText('Ev Proxmox VM116')
        wizard.endpoint_edit.setText(srv.endpoint)
        wizard.token_id_edit.setText('ankare@pve!readonly')
        wizard.token_secret_edit.setText(self.secret)
        wizard.tls_mode_combo.setCurrentIndex(wizard.tls_mode_combo.findData('pinned_sha256'))
        wizard.fingerprint_edit.setText(self.cert_fp)

        # Async non-blocking inventory fetch
        wizard.test_proxmox_connection()
        ok = _wait_until(self.app, lambda: wizard.vm_table.rowCount() == 2)
        self.assertTrue(ok, wizard.proxmox_status_label.text())

        # Must NEVER auto-select VM116 or any VM
        self.assertIsNone(wizard.selected_vm)
        self.assertFalse(wizard.save_button.isEnabled())

        # Operator explicitly selects VM116 row
        self.assertTrue(wizard._select_vm_in_table('pve', 116))
        self.assertEqual(wizard.selected_vm['vmid'], 116)
        self.assertTrue(wizard.save_button.isEnabled())

        # Select existing Worker enrollment and simulate real probe reply with OS + tools
        idx = next(
            i for i in range(wizard.worker_combo.count())
            if isinstance(wizard.worker_combo.itemData(i), dict)
            and wizard.worker_combo.itemData(i)['sha256'] == cat_entry['sha256']
        )
        wizard.worker_combo.setCurrentIndex(idx)
        wizard._active_probe_seq = wizard._worker_probe_seq
        wizard._active_probe_entry = cat_entry
        probe_reply = {
            'lab_id': '1' * 32,
            'enrollment_sha256': cat_entry['sha256'],
            'ready': True,
            'worker': {
                'worker_id': '1' * 32,
                'machine_id': '2' * 32,
                'manifest_sha256': '3' * 64,
                'os': 'Windows',
                'architecture': 'AMD64',
                'operations': ['lab.file.sha256'],
                'operations_sha256': '4' * 64,
            },
            'lab_tools': {
                'supported': True,
                'host_name': 'DESKTOP-VM116',
                'account': 'labuser',
                'elevated': False,
                'powershell_version': '5.1',
                'available': ['x64dbg', 'ida'],
                'unavailable': ['ghidra'],
                'blocked': [],
                'tools': [
                    {'id': 'x64dbg', 'status': 'available', 'path': r'C:\ProgramData\chocolatey\bin\x64dbg.exe'},
                    {'id': 'ida', 'status': 'available', 'path': r'C:\Program Files\IDA Professional 9.5\ida.exe'},
                    {'id': 'ghidra', 'status': 'unavailable'},
                ],
            },
            'x64dbg_gui': {'supported': True, 'gui_ready': True, 'session': {'active_console_session_id': 1}},
        }
        with patch.object(wizard.worker_probe, 'readAllStandardOutput', return_value=json.dumps(probe_reply).encode()), \
             patch.object(wizard.worker_probe, 'readAllStandardError', return_value=b''):
            wizard._worker_probe_finished(0, QProcess.NormalExit)

        self.assertIn('Worker doğrulandı', wizard.worker_status_label.text())
        inv_text = wizard.worker_inventory_text.toPlainText()
        self.assertIn('Önce OS Kuralı', inv_text)
        self.assertIn('Windows / AMD64', inv_text)
        self.assertIn('x64dbg', inv_text)
        self.assertIn('Kurulum gerekiyor', inv_text)

        # Save secret-free association
        wizard.save_association()
        self.assertIsNotNone(wizard.saved_association)
        self.assertEqual(wizard.token_secret_edit.text(), '')

        # Verify ZERO secret material anywhere on disk under self.cfg
        for path in self.cfg.rglob('*'):
            if path.is_file():
                content = path.read_text(encoding='utf-8', errors='replace')
                self.assertNotIn(self.secret, content)
                self.assertNotIn('PVEAPIToken=', content)

        # Re-open saved association -> token secret field is empty (requires re-entry)
        wizard2 = ProxmoxWizardDialog(
            catalog=self.catalog,
            associations=self.associations,
            existing_association=wizard.saved_association,
        )
        self.addCleanup(wizard2.close)
        self.assertEqual(wizard2.endpoint_edit.text(), srv.endpoint)
        self.assertEqual(wizard2.token_id_edit.text(), 'ankare@pve!readonly')
        self.assertEqual(wizard2.token_secret_edit.text(), '')
        self.assertEqual(wizard2.selected_vm['vmid'], 116)

    def test_stale_async_result_cancelled_after_edit_or_close(self):
        started = threading.Event()
        release = threading.Event()

        def slow_handler(method, path, auth):
            started.set()
            release.wait(timeout=3.0)
            return 200, {'data': [{'id': 'qemu/116', 'type': 'qemu', 'node': 'pve', 'vmid': 116, 'name': 'win11', 'status': 'running'}]}, {}

        srv = _FakeProxmoxHttpsServer(self.cert_path, self.key_path, slow_handler)
        self.addCleanup(srv.close)

        wizard = ProxmoxWizardDialog(catalog=self.catalog, associations=self.associations)
        self.addCleanup(wizard.close)
        wizard.endpoint_edit.setText(srv.endpoint)
        wizard.token_id_edit.setText('ankare@pve!readonly')
        wizard.token_secret_edit.setText(self.secret)
        wizard.tls_mode_combo.setCurrentIndex(wizard.tls_mode_combo.findData('pinned_sha256'))
        wizard.fingerprint_edit.setText(self.cert_fp)
        wizard.test_proxmox_connection()
        self.assertTrue(started.wait(timeout=2.0))

        # Operator edits endpoint while request is in flight -> stale response ignored AND button re-enabled!
        wizard.endpoint_edit.setText('https://127.0.0.1:8006')
        release.set()
        _wait_until(self.app, lambda: wizard._inflight_thread is not None and not wizard._inflight_thread.isRunning())
        self.assertEqual(wizard.vm_table.rowCount(), 0)
        self.assertIsNone(wizard.last_inventory)
        self.assertTrue(wizard.connect_button.isEnabled())
        self.assertTrue(wizard.inspect_cert_button.isEnabled())

        # Stale Worker probe reply after toggling to unenrolled mode must be ignored!
        enroll_path = self._make_enrollment('stale-worker.json')
        cat_entry = self.catalog.add(enroll_path, 'Stale Worker')
        wizard._reload_worker_catalog(select_sha=cat_entry['sha256'])
        wizard._worker_probe_seq += 1
        wizard._active_probe_seq = wizard._worker_probe_seq
        wizard._active_probe_entry = cat_entry
        wizard.worker_mode_unenrolled.setChecked(True)
        stale_reply = {
            'lab_id': '1' * 32,
            'enrollment_sha256': cat_entry['sha256'],
            'ready': True,
            'worker': {'worker_id': '1' * 32, 'machine_id': '2' * 32, 'os': 'Windows', 'architecture': 'AMD64',
                       'manifest_sha256': '3' * 64, 'operations': [], 'operations_sha256': '4' * 64},
        }
        with patch.object(wizard.worker_probe, 'readAllStandardOutput', return_value=json.dumps(stale_reply).encode()), \
             patch.object(wizard.worker_probe, 'readAllStandardError', return_value=b''):
            wizard._worker_probe_finished(0, QProcess.NormalExit)
        self.assertIsNone(wizard.verified_worker_reply)
        self.assertIn('kayıtlı değil', wizard.worker_status_label.text())

    def test_lab_dialog_proxmox_enrolled_unenrolled_mismatch_offline_and_goal_dialog(self):
        enroll_path = self._make_enrollment()
        cat_entry = self.catalog.add(enroll_path, 'VM116 Worker')
        _, locator, digest = enrollment(enroll_path)

        # Save one enrolled Proxmox association and one unenrolled Proxmox association
        enrolled_assoc = self.associations.save(build_association_record(
            label='VM116 Proxmox LAB',
            endpoint='https://192.168.1.50:8006',
            tls=TlsTrustConfig(mode='pinned_sha256', fingerprint_sha256='ab' * 32),
            token_id='ankare@pve!readonly',
            node='pve',
            vmid=116,
            vm_name='win11-lab',
            worker={
                'enrollment_profile': str(enroll_path),
                'enrollment_sha256': digest,
                'lab_id': locator,
                'expected_worker_id': '1' * 32,
                'expected_machine_id': '2' * 32,
                'catalog_sha256': cat_entry['sha256'],
                'verified_os': 'Windows',
                'verified_architecture': 'AMD64',
            },
        ))
        unenrolled_assoc = self.associations.save(build_association_record(
            label='VM120 Unenrolled',
            endpoint='https://192.168.1.50:8006',
            tls=TlsTrustConfig(mode='pinned_sha256', fingerprint_sha256='ab' * 32),
            token_id='ankare@pve!readonly',
            node='pve',
            vmid=120,
            vm_name='fresh-win',
            worker=None,
        ))

        dialog = LabDialog(catalog=self.catalog, associations=self.associations, choose=True)
        self.addCleanup(dialog.close)
        self.assertEqual(dialog.profiles.count(), 2)

        # Select unenrolled VM -> test and use MUST be disabled, clear message shown
        unenrolled_idx = next(
            i for i in range(dialog.profiles.count())
            if (dialog.profiles.itemData(i).get('association') or {}).get('id') == unenrolled_assoc['id']
        )
        dialog.profiles.setCurrentIndex(unenrolled_idx)
        self.assertFalse(dialog.test_button.isEnabled())
        self.assertFalse(dialog.use_button.isEnabled())
        self.assertIn('Worker kayıtlı değil', dialog.status.text())

        # Select enrolled VM -> test enabled
        enrolled_idx = next(
            i for i in range(dialog.profiles.count())
            if (dialog.profiles.itemData(i).get('association') or {}).get('id') == enrolled_assoc['id']
        )
        dialog.profiles.setCurrentIndex(enrolled_idx)
        self.assertTrue(dialog.test_button.isEnabled())
        self.assertIn('pve/116', dialog.hypervisor_status.text())

        # Offline Worker -> refused cleanly
        with patch.object(dialog.probe, 'readAllStandardOutput', return_value=b''), \
             patch.object(dialog.probe, 'readAllStandardError', return_value=b'worker_pipe_unavailable'):
            dialog._finished(2, QProcess.NormalExit)
        self.assertFalse(dialog.use_button.isEnabled())
        self.assertIn('pipe', dialog.status.text())

        # Mismatched Worker machine_id -> refused cleanly
        wrong_reply = {
            'lab_id': locator,
            'enrollment_sha256': digest,
            'ready': True,
            'worker': {
                'worker_id': '1' * 32,
                'machine_id': '9' * 32,
                'manifest_sha256': '3' * 64,
                'os': 'Windows',
                'architecture': 'AMD64',
                'operations': ['lab.file.sha256'],
                'operations_sha256': '4' * 64,
            },
        }
        with patch.object(dialog.probe, 'readAllStandardOutput', return_value=json.dumps(wrong_reply).encode()), \
             patch.object(dialog.probe, 'readAllStandardError', return_value=b''):
            dialog._finished(0, QProcess.NormalExit)
        self.assertFalse(dialog.use_button.isEnabled())
        self.assertIn('Kimlik uyuşmazlığı', dialog.status.text())

        # Matching verified Worker -> ready, hypervisor_context populated, OS-first tools displayed
        good_reply = dict(wrong_reply, worker=dict(wrong_reply['worker'], machine_id='2' * 32), lab_tools={
            'supported': True,
            'host_name': 'DESKTOP-VM116',
            'account': 'labuser',
            'elevated': False,
            'powershell_version': '5.1',
            'available': ['x64dbg'],
            'unavailable': ['ghidra'],
            'blocked': [],
            'tools': [
                {'id': 'x64dbg', 'status': 'available', 'path': r'C:\ProgramData\chocolatey\bin\x64dbg.exe'},
                {'id': 'ghidra', 'status': 'unavailable'},
            ],
        })
        with patch.object(dialog.probe, 'readAllStandardOutput', return_value=json.dumps(good_reply).encode()), \
             patch.object(dialog.probe, 'readAllStandardError', return_value=b''):
            dialog._finished(0, QProcess.NormalExit)
        self.assertTrue(dialog.use_button.isEnabled())
        self.assertEqual(dialog.hypervisor_context['node'], 'pve')
        self.assertEqual(dialog.hypervisor_context['vmid'], 116)
        self.assertIn('Önce OS Kuralı', dialog.inventory.toPlainText())

        # Pass into GoalDialog -> exact {'profile', 'binding'} preserved, node/vmid shown, defaults safe
        target = self.root / 'sample.exe'
        target.write_bytes(b'MZ' + b'\x00' * 64)
        goal = GoalDialog(target=str(target))
        self.addCleanup(goal.close)
        goal.model.setText('fixture-model')
        goal.goal_edit.setText('Inspect sample')
        selection = {'profile': dialog.checked['profile'], 'binding': dialog.binding}
        goal._set_lab(selection, dialog.ida, dialog.lab_tools, dialog.x64dbg_gui, hypervisor=dialog.hypervisor_context)
        self.assertIn('Proxmox pve/116', goal.lab_status.text())
        self.assertIn('Proxmox pve/116', goal.role_panel.lab_capability_notice.text())
        self.assertFalse(goal.role_panel.auto_fallback.isChecked())
        for row in goal.role_panel.rows.values():
            self.assertFalse(row['authority'].isChecked())

        with patch.object(goal, '_command', side_effect=ValueError('captured')):
            goal.start()
        run_json = goal.job_dir / 'run.json'
        self.assertTrue(run_json.is_file())
        self.assertEqual(set(goal.record['lab_selection']), {'profile', 'binding'})

        # Reopen older run.json offline -> ZERO network calls
        with patch('http.client.HTTPSConnection', side_effect=AssertionError('offline reopen must make zero network calls')), \
             patch('http.client.HTTPConnection', side_effect=AssertionError('offline reopen must make zero network calls')):
            goal.open_record(run_json)
        self.assertEqual(goal.lab_selection, selection)

        # Linux Worker in LabDialog -> OS-first DURDURULDU shown, NO Windows PowerShell capability block
        linux_enroll = self._make_enrollment('linux-worker.json', worker_id='5' * 32)
        linux_entry = self.catalog.add(linux_enroll, 'Linux Guest')
        dialog._reload(selected=linux_entry['sha256'])
        linux_reply = {
            'lab_id': '5' * 32,
            'enrollment_sha256': linux_entry['sha256'],
            'ready': True,
            'worker': {
                'worker_id': '5' * 32,
                'machine_id': '6' * 32,
                'manifest_sha256': '3' * 64,
                'os': 'Linux',
                'architecture': 'x86_64',
                'operations': ['lab.file.sha256'],
                'operations_sha256': '4' * 64,
            },
            'lab_tools': {'supported': True, 'available': ['x64dbg'], 'unavailable': [], 'blocked': [], 'tools': []},
        }
        with patch.object(dialog.probe, 'readAllStandardOutput', return_value=json.dumps(linux_reply).encode()), \
             patch.object(dialog.probe, 'readAllStandardError', return_value=b''):
            dialog._finished(0, QProcess.NormalExit)
        linux_inv = dialog.inventory.toPlainText()
        self.assertIn('DURDURULDU', linux_inv)
        self.assertNotIn('PowerShell/CMD', linux_inv)

    def test_main_window_menu_opens_lab_dialog_with_proxmox_wizard_button(self):
        import rea_gui
        with patch.object(rea_gui, 'CONFIG_DIR', str(self.cfg)), \
             patch.object(rea_gui, 'CONFIG_FILE', str(self.cfg / 'gui_settings.json')), \
             patch.object(rea_gui, 'SESSION_DIR', str(self.data / 'sessions')), \
             patch.object(rea_gui.ReaMainWindow, '_refresh_models'), \
             patch.object(rea_gui.ReaMainWindow, '_refresh_command_catalog'), \
             patch.object(rea_gui.ReaMainWindow, '_poll_model_memory'):
            window = rea_gui.ReaMainWindow()
            window.autosave_timer.stop()
            window.memory_timer.stop()
            self.addCleanup(window.close)
            otonom = next(a for a in window.menuBar().actions() if a.text() == 'Otonom analiz').menu()
            lab_action = next(a for a in otonom.actions() if a.objectName() == 'lab_connections')
            lab_action.trigger()
            self.assertIsNotNone(window.lab_dialog)
            self.addCleanup(window.lab_dialog.close)
            self.assertTrue(window.lab_dialog.isVisible())
            self.assertEqual(window.lab_dialog.proxmox_add_button.text(), 'Proxmox VE ekle…')
            self.assertEqual(window.lab_dialog.add_button.text(), 'Enrollment ekle…')


if __name__ == '__main__':
    unittest.main(verbosity=2)
