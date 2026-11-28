"""Stage 6D local-fixture security & readiness tests for real LAB full-privilege isolation.

Strictly offline / local-fixture only:
- ZERO live Proxmox calls, ZERO VM114/VM116 access, ZERO LAN scans, ZERO Ollama/cloud inference.
- Uses ephemeral Ed25519 keys generated in memory inside temporary directories only.
- Verifies fail-closed enforcement across missing/expired/untrusted/fixture-in-live receipts,
  invalid management CIDR, missing/changed pins, stale Worker manifest, Worker restart
  revocation persistence, model switching grant invariance, controlled Linux & Windows
  production backends, and SshLabTransport (VM116 permanent schema) fail-closed refusal.
"""
import base64
import copy
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
import uuid
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'app'), str(ROOT / 'tests')]

from PyQt5.QtWidgets import QApplication

from rea_analysis import digest_file
from rea_lab_client import LabTools
from rea_lab_guest_privilege import (
    GUEST_OPERATIONS,
    GUEST_OP_COMMAND_EXEC,
    GUEST_OP_FILE_DELETE,
    GUEST_OP_FILE_LIST,
    GUEST_OP_FILE_READ,
    GUEST_OP_FILE_WRITE,
    GUEST_OP_OS_CONFIG,
    GUEST_OP_PACKAGE_MANAGE,
    GUEST_PRIVILEGE_PROFILE_SCHEMA,
    NETWORK_ISOLATION_RECEIPT_SCHEMA,
    generate_verifier_keypair_pem,
    sign_network_isolation_receipt,
    validate_guest_privilege_config,
    verify_network_isolation_receipt,
)
from rea_lab_store import LabStore
from rea_lab_windows_backend import windows_backend
from rea_lab_worker import LabService, linux_static_backend, serve
from rea_operations import fingerprint
from rea_privilege_grants import (
    GRANT_TYPE_LAB_FULL,
    PrivilegeDenied,
    PrivilegeGrantManager,
    build_immutable_guest_identity,
)
from rehkc_privilege_panel import PrivilegeGrantsPanel


def _make_receipt(
    priv_pem: str,
    *,
    machine_id: str,
    os_family: str = 'linux',
    ssh_host_key_sha256: str | None = None,
    worker_manifest_sha256: str | None = None,
    network_perimeter_id: str = 'lab-vlan-99',
    proxmox_mgmt_cidr: str = '10.99.0.0/24',
    boundary_kind: str = 'controlled_test_isolated_fixture',
    fixture_attestation: bool = True,
    live_network_probe_performed: bool = False,
    issued_offset: int = -10,
    expires_offset: int = 3580,
    receipt_sequence: int = 1,
    now: int | None = None,
):
    ts = int(time.time()) if now is None else int(now)
    claims = {
        'schema': NETWORK_ISOLATION_RECEIPT_SCHEMA,
        'receipt_id': uuid.uuid4().hex,
        'verifier_id': 'stage6d-ephemeral-local-verifier',
        'guest_machine_id': machine_id,
        'guest_os_family': os_family,
        'ssh_host_key_sha256': ssh_host_key_sha256,
        'worker_manifest_sha256': worker_manifest_sha256,
        'network_perimeter_id': network_perimeter_id,
        'proxmox_mgmt_cidr': proxmox_mgmt_cidr,
        'proxmox_mgmt_unreachable_verified': True,
        'boundary_kind': boundary_kind,
        'issued_utc': ts + issued_offset,
        'expires_utc': ts + expires_offset,
        'fixture_attestation': fixture_attestation,
        'live_network_probe_performed': live_network_probe_performed,
    }
    if live_network_probe_performed and not fixture_attestation:
        claims.update({
            'challenge_nonce': secrets.token_hex(16),
            'measurement_evidence_sha256': secrets.token_hex(32),
            'measurer_public_key_sha256': 'a' * 64,
            'measurement_source': 'hypervisor_firewall_and_drop_probe',
            'measured_utc': ts + issued_offset,
            'receipt_sequence': receipt_sequence,
        })
    return sign_network_isolation_receipt(priv_pem, claims)


def _start_worker(root: Path, target: Path, *, os_family: str = 'linux', signed_isolation: bool = True,
                  elevation_authorized: bool = False, ssh_pin: str | None = None, store_dir: Path | None = None,
                  secret_file: Path | None = None, verifier_keypair: tuple[str, str] | None = None):
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if secret_file is None:
        secret_file = root / 'client.key'
        secret_file.write_text(secrets.token_hex(32) + '\n', encoding='utf-8')
        secret_file.chmod(0o600)
    target_sha = digest_file(target)
    store = LabStore(store_dir or (root / 'worker-state'))
    exec_root = root / f'guest-{os_family}-fs'
    exec_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    calls = []

    def _runner(argv, *, cwd=None, timeout=30, cancel_event=None, elevated=False):
        calls.append({'argv': list(argv), 'cwd': cwd, 'elevated': bool(elevated)})
        return {
            'exit_code': 0,
            'cancelled_best_effort': False,
            'timed_out': False,
            'stdout': f'stage6d-{os_family}-ok: ' + ' '.join(argv[:3]),
            'stderr': '',
            'rollback_guaranteed': False,
        }

    priv_pem = pub_pem = receipt = None
    cfg = {
        'root': str(store_dir or (root / 'worker-state')),
        'targets': {target_sha: str(target)},
        '_guest_privilege_command_runner': _runner,
    }
    if signed_isolation:
        priv_pem, pub_pem = verifier_keypair if verifier_keypair is not None else generate_verifier_keypair_pem()
        receipt = _make_receipt(
            priv_pem, machine_id=store.machine_id, os_family=os_family,
            ssh_host_key_sha256=ssh_pin, network_perimeter_id=f'fixture-vlan-{os_family}',
        )
        net_iso = {'receipt': receipt, 'expected_network_perimeter_id': f'fixture-vlan-{os_family}'}
        cfg['trusted_verifier_public_key_pem'] = pub_pem
    else:
        net_iso = {'verified': True, 'proxmox_mgmt_unreachable_verified': True}

    cfg['guest_privilege'] = {
        'schema': GUEST_PRIVILEGE_PROFILE_SCHEMA,
        'enabled': True,
        'host_role': 'trusted_guest_vm',
        'guest_os_family': os_family,
        'pinned_machine_id': store.machine_id,
        'pinned_ssh_host_key_sha256': ssh_pin,
        'network_isolation': net_iso,
        'elevation': (
            {'authorized': True, 'credential_source': 'separate_guest_policy', 'account': 'root' if os_family == 'linux' else 'GuestAdmin'}
            if elevation_authorized else {'authorized': False}
        ),
        'execution_root': str(exec_root),
    }

    tools, registry = linux_static_backend(cfg) if os_family == 'linux' else windows_backend(cfg)
    ops = list(registry.operations)
    clients = {
        'operator': {
            'token_file': str(secret_file),
            'realm': 'operator',
            'targets': [target_sha],
            'operations': ops,
            'privileges': ['user', 'guest_full'],
        },
    }
    service = LabService(
        store, registry, {target_sha: target}, clients,
        backend_identity={'guest_privilege': tools.native_identity},
        workers=2,
    )
    sock = root / f'worker-{uuid.uuid4().hex[:6]}.sock'
    endpoint = f'unix:{sock}'
    server, cleanup = serve(service, endpoint)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    profile = {
        'endpoint': endpoint,
        'client_id': 'operator',
        'token_file': str(secret_file),
        'expected_worker_id': store.worker_id,
    }
    lab_id = uuid.uuid4().hex
    enrollment_sha = fingerprint(profile)
    guest_identity = build_immutable_guest_identity(
        lab_id=lab_id,
        enrollment_sha256=enrollment_sha,
        worker_id=store.worker_id,
        machine_id=store.machine_id,
        worker_manifest_sha256=service.manifest,
        guest_os_family=os_family,
        transport_kind='worker_hmac_rpc',
        ssh_host_key_sha256=ssh_pin,
        guest_network_isolation_verified=signed_isolation,
        network_isolation_receipt=receipt,
        trusted_verifier_public_key_pem=pub_pem,
        require_live_probe=False,
        display_label=f'stage6d-{os_family}',
    )

    def shutdown():
        for fn in (
            lambda: (server.shutdown(), server.server_close(), thread.join(timeout=2)),
            service.close,
            cleanup,
            store.close,
        ):
            try:
                fn()
            except Exception:
                pass

    return SimpleNamespace(
        service=service, store=store, tools=tools, profile=profile,
        guest_identity=guest_identity, exec_root=exec_root, calls=calls,
        secret_file=secret_file, lab_id=lab_id, enrollment_sha=enrollment_sha,
        priv_pem=priv_pem, pub_pem=pub_pem, receipt=receipt, shutdown=shutdown,
    )


class Stage6DLabReadinessAndHardeningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication(['test_stage6d'])

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir='/tmp', prefix='s6d-lab-')
        self.root = Path(self.tmp.name)
        self.target = self.root / 'sample.elf'
        self.target.write_bytes(b'\x7fELF' + b'\x00' * 128)
        self.target_sha = digest_file(self.target)

    def tearDown(self):
        self.tmp.cleanup()

    def test_01_live_mode_rejects_fixture_attestation_missing_manifest_and_bad_cidr(self):
        """Live Worker profiles (execution_root=None) MUST fail closed on fixture receipts, omitted manifest, or invalid/broad CIDR."""
        priv, pub = generate_verifier_keypair_pem()
        mid = 'a' * 32
        ssh_pin = 'SHA256:' + 'B' * 43
        manifest_sha = 'c' * 64
        now_s = int(time.time())

        # 1. Fixture receipt is accepted ONLY when require_live_probe=False, and REJECTED when require_live_probe=True (execution_root=None)!
        fixture_rec = _make_receipt(
            priv, machine_id=mid, os_family='linux', ssh_host_key_sha256=ssh_pin,
            worker_manifest_sha256=manifest_sha, boundary_kind='controlled_test_isolated_fixture',
            fixture_attestation=True, live_network_probe_performed=False, now=now_s,
        )
        with self.assertRaises(PrivilegeDenied) as cm_live:
            verify_network_isolation_receipt(
                fixture_rec, trusted_public_key_pem=pub, expected_machine_id=mid,
                expected_os_family='linux', expected_ssh_host_key_sha256=ssh_pin,
                expected_worker_manifest_sha256=manifest_sha, require_live_probe=True, now=now_s,
            )
        self.assertEqual(cm_live.exception.code, 'network_isolation_fixture_rejected_in_live_mode')

        live_profile_with_fixture = {
            'schema': GUEST_PRIVILEGE_PROFILE_SCHEMA,
            'enabled': True,
            'host_role': 'trusted_guest_vm',
            'guest_os_family': 'linux',
            'pinned_machine_id': mid,
            'pinned_ssh_host_key_sha256': ssh_pin,
            'network_isolation': {'receipt': fixture_rec, 'expected_network_perimeter_id': 'lab-vlan-99'},
            'elevation': {'authorized': False},
            # execution_root intentionally None -> live production guest VM mode!
        }
        val_live_fix = validate_guest_privilege_config(
            live_profile_with_fixture, expected_os_family='linux',
            trusted_verifier_public_key_pem=pub, expected_worker_manifest_sha256=manifest_sha, now=now_s,
        )
        self.assertFalse(val_live_fix['network_isolation_verified'])
        self.assertEqual(val_live_fix['network_isolation_failure_code'], 'network_isolation_fixture_rejected_in_live_mode')

        # 2. Live-flagged receipt WITHOUT worker_manifest_sha256 MUST fail closed in live mode!
        live_no_manifest = _make_receipt(
            priv, machine_id=mid, os_family='linux', ssh_host_key_sha256=ssh_pin,
            worker_manifest_sha256=None, boundary_kind='vlan_firewall_verified',
            fixture_attestation=False, live_network_probe_performed=True, now=now_s,
        )
        with self.assertRaises(PrivilegeDenied) as cm_nm:
            verify_network_isolation_receipt(
                live_no_manifest, trusted_public_key_pem=pub, expected_machine_id=mid,
                expected_os_family='linux', expected_ssh_host_key_sha256=ssh_pin,
                require_live_probe=True, now=now_s,
            )
        self.assertEqual(cm_nm.exception.code, 'network_isolation_manifest_missing')

        # 3. Invalid or /0 proxmox_mgmt_cidr MUST fail closed!
        for bad_cidr in ('not-a-cidr', '10.99.0.1', '0.0.0.0/0', '::/0'):
            with self.subTest(bad_cidr=bad_cidr):
                bad_rec = _make_receipt(
                    priv, machine_id=mid, os_family='linux', worker_manifest_sha256=manifest_sha,
                    proxmox_mgmt_cidr=bad_cidr, boundary_kind='vlan_firewall_verified',
                    fixture_attestation=False, live_network_probe_performed=True, now=now_s,
                )
                with self.assertRaises(PrivilegeDenied) as cm_cidr:
                    verify_network_isolation_receipt(
                        bad_rec, trusted_public_key_pem=pub, expected_machine_id=mid,
                        expected_os_family='linux', expected_worker_manifest_sha256=manifest_sha,
                        require_live_probe=True, now=now_s,
                    )
                self.assertEqual(cm_cidr.exception.code, 'network_isolation_perimeter_invalid')

        # 4. Complete live-probed receipt (non-fixture, real VLAN boundary, manifest + SSH pin + valid CIDR) passes ONLY with matching trusted pubkey!
        valid_live_rec = _make_receipt(
            priv, machine_id=mid, os_family='linux', ssh_host_key_sha256=ssh_pin,
            worker_manifest_sha256=manifest_sha, proxmox_mgmt_cidr='10.99.0.0/24',
            boundary_kind='vlan_firewall_verified', fixture_attestation=False,
            live_network_probe_performed=True, now=now_s,
        )
        live_profile_ok = dict(live_profile_with_fixture, network_isolation={'receipt': valid_live_rec, 'expected_network_perimeter_id': 'lab-vlan-99'})
        val_ok = validate_guest_privilege_config(
            live_profile_ok, expected_os_family='linux',
            trusted_verifier_public_key_pem=pub, expected_worker_manifest_sha256=manifest_sha, now=now_s,
        )
        self.assertTrue(val_ok['network_isolation_verified'])
        self.assertTrue(val_ok['network_isolation_live_probe_performed'])
        self.assertFalse(val_ok['network_isolation_fixture_attestation'])

        # Untrusted key STILL fails closed on the same live receipt!
        _other_priv, other_pub = generate_verifier_keypair_pem()
        val_wrong = validate_guest_privilege_config(
            live_profile_ok, expected_os_family='linux',
            trusted_verifier_public_key_pem=other_pub, expected_worker_manifest_sha256=manifest_sha, now=now_s,
        )
        self.assertFalse(val_wrong['network_isolation_verified'])
        self.assertEqual(val_wrong['network_isolation_failure_code'], 'network_isolation_signature_invalid')

    def test_02_worker_restart_persists_revocations_and_blocks_stale_manifest(self):
        """Revoking a grant persists in Worker LabStore across Worker restart; stale manifest & replayed revoked token both fail closed."""
        shared_store_dir = self.root / 'shared-worker-state'
        shared_key = self.root / 'shared-client.key'
        shared_key.write_text(secrets.token_hex(32) + '\n', encoding='utf-8')
        shared_key.chmod(0o600)
        ssh_pin = 'SHA256:' + 'C' * 43
        run_id = uuid.uuid4().hex

        # Phase 1: Start Worker, issue grant, execute op, export HMAC token, then revoke on Worker and shut down!
        w1 = _start_worker(self.root / 'run1', self.target, os_family='linux', signed_isolation=True,
                           ssh_pin=ssh_pin, store_dir=shared_store_dir, secret_file=shared_key)
        lab1 = LabTools(w1.profile)
        mgr = PrivilegeGrantManager(self.root / 'audit.sqlite')
        try:
            g1 = mgr.issue_lab_full_grant(
                run_id=run_id, target_sha256=self.target_sha, guest_identity=w1.guest_identity,
                reason='Stage 6D restart revocation persistence check',
                consent_acknowledged=True, gesture_source='explicit_gui_operator_gesture',
                require_live_probe=False,
            )
            exported_token = mgr.export_worker_grant_token(
                g1['grant_id'], lab1.transport.key,
                worker_session=lab1.capabilities['runtime']['session'],
            )
            ctx1 = SimpleNamespace(
                master=SimpleNamespace(run_id=run_id, digest=self.target_sha, coordinator=SimpleNamespace(owner={'pid': os.getpid()}, fence=1), check=lambda: None),
                operation_identity={'run': run_id, 'task': 's6d/fw1', 'machine': w1.store.machine_id},
            )
            res = lab1.execute_guest_privileged(
                ctx1, GUEST_OP_FILE_WRITE,
                {'path': '/work/ok.txt', 'content': 'before-revoke', 'overwrite': True, 'use_guest_elevation': False},
                grant_manager=mgr, grant_id=g1['grant_id'], guest_identity=w1.guest_identity,
            )
            self.assertEqual(res['receipt']['state'], 'completed')

            # Revoke grant on Worker (persists privilege_revoked event to LabStore SQLite)
            rev = lab1.revoke_guest_privilege(g1['grant_id'], min_epoch=g1['approval_epoch'] + 1)
            self.assertTrue(rev['revoked'])
            self.assertTrue(rev['remote_confirmed'])
            w1_manifest = w1.service.manifest
        finally:
            lab1.close()
            w1.shutdown()

        # Phase 2: Restart Worker on the SAME LabStore -> manifest stays identical (F-01!),
        # AND _revoked_grants & _min_epoch_by_run MUST be reloaded!
        w2 = _start_worker(self.root / 'run2', self.target, os_family='linux', signed_isolation=True,
                           ssh_pin=ssh_pin, store_dir=shared_store_dir, secret_file=shared_key,
                           verifier_keypair=(w1.priv_pem, w1.pub_pem))
        lab2 = LabTools(w2.profile)
        try:
            self.assertEqual(w2.service.manifest, w1_manifest)
            self.assertIn(g1['grant_id'], w2.service._revoked_grants)
            self.assertGreaterEqual(w2.service._min_epoch_by_run.get(run_id, 0), g1['approval_epoch'] + 1)

            # Direct replay of old exported HMAC grant token to restarted Worker MUST fail with grant_revoked!
            ctx2 = SimpleNamespace(
                master=SimpleNamespace(run_id=run_id, digest=self.target_sha, coordinator=SimpleNamespace(owner={'pid': os.getpid()}, fence=2), check=lambda: None),
                operation_identity={'run': run_id, 'task': 's6d/replay', 'machine': w2.store.machine_id},
            )
            lab2.bind(ctx2.master)
            from rea_operations import Invocation
            replay_doc = lab2.document(
                ctx2.master, 's6d/replay',
                Invocation(GUEST_OP_FILE_READ, {'path': '/work/ok.txt', 'max_bytes': 64, 'use_guest_elevation': False, 'grant_token': exported_token}, machine=w2.store.machine_id),
            )
            with self.assertRaises(Exception) as cm_rep:
                lab2._call('submit', document=replay_doc)
            self.assertIn('grant_revoked', str(cm_rep.exception))

            # Stale Worker manifest in guest_identity MUST fail closed at LabTools!
            stale_gid = copy.deepcopy(w2.guest_identity)
            stale_gid['worker_manifest_sha256'] = '9' * 64
            g2 = mgr.issue_lab_full_grant(
                run_id=uuid.uuid4().hex, target_sha256=self.target_sha, guest_identity=w2.guest_identity,
                reason='Fresh grant for stale manifest check',
                consent_acknowledged=True, gesture_source='explicit_gui_operator_gesture',
                require_live_probe=False,
            )
            # Mutate live client capabilities manifest to simulate drift after grant issuance
            lab2.capabilities['manifest_sha256'] = '8' * 64
            with self.assertRaises(PrivilegeDenied) as cm_stale:
                lab2.execute_guest_privileged(
                    SimpleNamespace(
                        master=SimpleNamespace(run_id=g2['run_id'], digest=self.target_sha, coordinator=SimpleNamespace(owner={'pid': os.getpid()}, fence=1), check=lambda: None),
                        operation_identity={'run': g2['run_id'], 'task': 's6d/stale', 'machine': w2.store.machine_id},
                    ),
                    GUEST_OP_FILE_READ,
                    {'path': '/work/ok.txt', 'max_bytes': 64, 'use_guest_elevation': False},
                    grant_manager=mgr, grant_id=g2['grant_id'], guest_identity=w2.guest_identity,
                )
            self.assertEqual(cm_stale.exception.code, 'guest_identity_mismatch')
        finally:
            mgr.close()
            lab2.close()
            w2.shutdown()

    def test_03_controlled_linux_and_windows_backends_model_switch_invariance_and_ssh_transport_refusal(self):
        """Controlled Linux & Windows backends execute under verified fixture receipt; model switch never flips grants; SshLabTransport fails closed for lab.guest.*."""
        run_id = uuid.uuid4().hex
        mgr = PrivilegeGrantManager(self.root / 'audit3.sqlite')
        try:
            # 1. Both Linux and Windows controlled production backends work with signed fixture receipt, and deny unauthorized elevation!
            for fam, shell, cmd, mgr_name, pkg in (
                ('linux', 'sh', 'uname -s', 'apt', 'strace'),
                ('windows', 'powershell', 'Get-ComputerInfo', 'choco', 'sysinternals'),
            ):
                with self.subTest(backend=fam):
                    w = _start_worker(self.root / f'be-{fam}', self.target, os_family=fam,
                                      signed_isolation=True, elevation_authorized=False)
                    lab = LabTools(w.profile)
                    try:
                        g = mgr.issue_lab_full_grant(
                            run_id=uuid.uuid4().hex, target_sha256=self.target_sha,
                            guest_identity=w.guest_identity,
                            reason=f'Stage 6D controlled {fam} backend check',
                            consent_acknowledged=True, gesture_source='explicit_gui_operator_gesture',
                            require_live_probe=False,
                        )
                        ctx = lambda tid: SimpleNamespace(
                            master=SimpleNamespace(run_id=g['run_id'], digest=self.target_sha, coordinator=SimpleNamespace(owner={'pid': os.getpid()}, fence=1), check=lambda: None),
                            operation_identity={'run': g['run_id'], 'task': tid, 'machine': w.store.machine_id},
                        )
                        p_cmd = lab.execute_guest_privileged(
                            ctx(f'{fam}/cmd'), GUEST_OP_COMMAND_EXEC,
                            {'shell': shell, 'command': cmd, 'working_dir': '', 'timeout_seconds': 15, 'use_guest_elevation': False},
                            grant_manager=mgr, grant_id=g['grant_id'], guest_identity=w.guest_identity,
                        )
                        self.assertEqual(p_cmd['receipt']['state'], 'completed')
                        self.assertTrue(p_cmd['body']['result']['production_backend'])
                        self.assertFalse(p_cmd['body']['result']['guest_elevation_used'])

                        p_pkg = lab.execute_guest_privileged(
                            ctx(f'{fam}/pkg'), GUEST_OP_PACKAGE_MANAGE,
                            {'action': 'install', 'package_name': pkg, 'manager': mgr_name, 'use_guest_elevation': False},
                            grant_manager=mgr, grant_id=g['grant_id'], guest_identity=w.guest_identity,
                        )
                        self.assertEqual(p_pkg['receipt']['state'], 'completed')
                        self.assertEqual(p_pkg['body']['result']['state'], 'installed')

                        # Unauthorized elevation fails closed on BOTH OS backends!
                        from rea_task_store import RecoveryRequired
                        with self.assertRaises(RecoveryRequired):
                            lab.execute_guest_privileged(
                                ctx(f'{fam}/elev-denied'), GUEST_OP_COMMAND_EXEC,
                                {'shell': shell, 'command': cmd, 'working_dir': '', 'timeout_seconds': 15, 'use_guest_elevation': True},
                                grant_manager=mgr, grant_id=g['grant_id'], guest_identity=w.guest_identity,
                            )
                    finally:
                        lab.close()
                        w.shutdown()

            # 2. Model switching NEVER alters grant state or auto-enables grants in PrivilegeGrantsPanel!
            panel = PrivilegeGrantsPanel(audit_db_path=self.root / 'panel-audit.sqlite')
            try:
                panel.set_task_context(run_id=run_id, target_sha256=self.target_sha, run_state='running', run_fence=1)
                self.assertFalse(panel.lab_full_checkbox.isChecked())
                self.assertFalse(panel.self_dev_checkbox.isChecked())
                panel.on_model_switched()
                self.assertFalse(panel.lab_full_checkbox.isChecked())
                self.assertFalse(panel.self_dev_checkbox.isChecked())
                self.assertEqual(panel.status_summary()['combination'], 'neither')
            finally:
                panel.close_resources()
                panel.close()

            # 3. Simulated SshLabTransport (no .key attribute, permanent VM116-style route) MUST fail closed for lab.guest.*!
            fake_ssh_lab = LabTools.__new__(LabTools)
            fake_ssh_lab.transport = SimpleNamespace(endpoint='ssh-lab:' + '1' * 32, client_id='operator')  # No .key!
            fake_ssh_lab.capabilities = {
                'worker_id': '2' * 32,
                'machine_id': '3' * 32,
                'manifest_sha256': '4' * 64,
                'operations': {op: {'version': '1'} for op in GUEST_OPERATIONS},
            }
            ctx_ssh = SimpleNamespace(
                master=SimpleNamespace(run_id=run_id, digest=self.target_sha, coordinator=SimpleNamespace(owner={'pid': os.getpid()}, fence=1), check=lambda: None),
                operation_identity={'run': run_id, 'task': 'ssh/blocked', 'machine': '3' * 32},
            )
            with self.assertRaises(PrivilegeDenied) as cm_ssh:
                fake_ssh_lab.execute_guest_privileged(
                    ctx_ssh, GUEST_OP_FILE_WRITE,
                    {'path': r'C:\Work\x.txt', 'content': 'nope', 'overwrite': True, 'use_guest_elevation': False},
                    grant_manager=mgr, grant_id=None, guest_identity={},
                )
            self.assertEqual(cm_ssh.exception.code, 'unsupported_transport')
        finally:
            mgr.close()

    def test_04_f01_live_mode_manifest_receipt_binding_and_rotation_without_churn(self):
        """F-01: Live-mode LabService (execution_root=None, require_live_probe=True) binds Ed25519 receipt to static manifest without circularity or churn on renewal."""
        root = self.root / 'f01-live'
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        secret_file = root / 'client.key'
        secret_file.write_text(secrets.token_hex(32) + '\n', encoding='utf-8')
        secret_file.chmod(0o600)
        store = LabStore(root / 'worker-state')
        ssh_pin = 'SHA256:' + 'D' * 43
        priv_pem, pub_pem = generate_verifier_keypair_pem()
        other_priv, _other_pub = generate_verifier_keypair_pem()
        calls = []

        def _fake_runner(argv, *, cwd=None, timeout=30, cancel_event=None, elevated=False):
            calls.append({'argv': list(argv), 'cwd': cwd, 'elevated': bool(elevated)})
            return {
                'exit_code': 0, 'cancelled_best_effort': False, 'timed_out': False,
                'stdout': 'live-mode-controlled-ok', 'stderr': '', 'rollback_guaranteed': False,
            }

        # Start production Linux backend with execution_root=None (true live-mode enforcement: require_live_probe=True)
        cfg = {
            'root': str(root / 'worker-state'),
            'targets': {self.target_sha: str(self.target)},
            'trusted_verifier_public_key_pem': pub_pem,
            '_guest_privilege_command_runner': _fake_runner,
            'guest_privilege': {
                'schema': GUEST_PRIVILEGE_PROFILE_SCHEMA,
                'enabled': True,
                'host_role': 'trusted_guest_vm',
                'guest_os_family': 'linux',
                'pinned_machine_id': store.machine_id,
                'pinned_ssh_host_key_sha256': ssh_pin,
                'network_isolation': {
                    'expected_network_perimeter_id': 'live-vlan-101',
                    'proxmox_mgmt_cidr': '10.99.0.0/24',
                },
                'elevation': {'authorized': False},
                # execution_root intentionally omitted (None) -> require_live_probe=True!
            },
        }
        tools, registry = linux_static_backend(cfg)
        self.assertTrue(tools.requires_live_probe)
        self.assertFalse(tools.network_isolation_verified)

        clients = {
            'operator': {
                'token_file': str(secret_file), 'realm': 'operator',
                'targets': [self.target_sha], 'operations': list(registry.operations),
                'privileges': ['user', 'guest_full'],
            },
        }
        service = LabService(
            store, registry, {self.target_sha: self.target}, clients,
            backend_identity={'guest_privilege': tools.native_identity},
            workers=2,
        )
        manifest_initial = service.manifest
        sock = root / 'live.sock'
        endpoint = f'unix:{sock}'
        server, cleanup = serve(service, endpoint)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        profile = {
            'endpoint': endpoint, 'client_id': 'operator',
            'token_file': str(secret_file), 'expected_worker_id': store.worker_id,
        }
        lab = LabTools(profile)
        mgr = PrivilegeGrantManager(self.root / 'f01-audit.sqlite')
        try:
            # 1) Reject fixture, mismatched-manifest, omitted-manifest, wrong-key, and expired receipts in live mode!
            now_s = int(time.time())
            bad_cases = [
                ('network_isolation_fixture_rejected_in_live_mode', _make_receipt(
                    priv_pem, machine_id=store.machine_id, os_family='linux', ssh_host_key_sha256=ssh_pin,
                    worker_manifest_sha256=manifest_initial, network_perimeter_id='live-vlan-101',
                    boundary_kind='controlled_test_isolated_fixture', fixture_attestation=True,
                    live_network_probe_performed=False, now=now_s,
                )),
                ('network_isolation_manifest_mismatch', _make_receipt(
                    priv_pem, machine_id=store.machine_id, os_family='linux', ssh_host_key_sha256=ssh_pin,
                    worker_manifest_sha256='0' * 64, network_perimeter_id='live-vlan-101',
                    boundary_kind='vlan_firewall_verified', fixture_attestation=False,
                    live_network_probe_performed=True, now=now_s,
                )),
                ('network_isolation_manifest_missing', _make_receipt(
                    priv_pem, machine_id=store.machine_id, os_family='linux', ssh_host_key_sha256=ssh_pin,
                    worker_manifest_sha256=None, network_perimeter_id='live-vlan-101',
                    boundary_kind='vlan_firewall_verified', fixture_attestation=False,
                    live_network_probe_performed=True, now=now_s,
                )),
                ('network_isolation_signature_invalid', _make_receipt(
                    other_priv, machine_id=store.machine_id, os_family='linux', ssh_host_key_sha256=ssh_pin,
                    worker_manifest_sha256=manifest_initial, network_perimeter_id='live-vlan-101',
                    boundary_kind='vlan_firewall_verified', fixture_attestation=False,
                    live_network_probe_performed=True, now=now_s,
                )),
                ('network_isolation_expired', _make_receipt(
                    priv_pem, machine_id=store.machine_id, os_family='linux', ssh_host_key_sha256=ssh_pin,
                    worker_manifest_sha256=manifest_initial, network_perimeter_id='live-vlan-101',
                    boundary_kind='vlan_firewall_verified', fixture_attestation=False,
                    live_network_probe_performed=True, issued_offset=-3600, expires_offset=-5, now=now_s,
                )),
            ]
            for expected_code, bad_rec in bad_cases:
                with self.subTest(expected_code=expected_code):
                    with self.assertRaises(PrivilegeDenied) as cm_bad:
                        tools.update_network_isolation_receipt(bad_rec, expected_network_perimeter_id='live-vlan-101', now=now_s)
                    self.assertEqual(cm_bad.exception.code, expected_code)
            self.assertFalse(tools.network_isolation_verified)

            # 2) Sign genuine live-mode Ed25519 receipt #1 bound to EXACT `service.manifest`!
            live_rec1 = _make_receipt(
                priv_pem, machine_id=store.machine_id, os_family='linux', ssh_host_key_sha256=ssh_pin,
                worker_manifest_sha256=manifest_initial, network_perimeter_id='live-vlan-101',
                proxmox_mgmt_cidr='10.99.0.0/24', boundary_kind='vlan_firewall_verified',
                fixture_attestation=False, live_network_probe_performed=True, now=now_s,
            )
            tools.update_network_isolation_receipt(live_rec1, expected_network_perimeter_id='live-vlan-101', now=now_s)
            self.assertTrue(tools.network_isolation_verified)
            # Manifest MUST remain byte-identical after binding the live receipt (no SHA-256 circularity)!
            self.assertEqual(service.manifest, manifest_initial)
            caps1 = lab.refresh_capabilities()
            self.assertEqual(caps1['manifest_sha256'], manifest_initial)
            self.assertTrue(caps1['guest_privilege']['network_isolation_verified'])
            self.assertEqual(caps1['guest_privilege']['network_isolation_receipt_sha256'], fingerprint(live_rec1))

            # Build controller guest identity with DEFAULT require_live_probe=True & issue live grant!
            lab_id = uuid.uuid4().hex
            enrollment_sha = fingerprint(profile)
            gid1 = build_immutable_guest_identity(
                lab_id=lab_id, enrollment_sha256=enrollment_sha, worker_id=store.worker_id,
                machine_id=store.machine_id, worker_manifest_sha256=manifest_initial,
                guest_os_family='linux', transport_kind='worker_hmac_rpc',
                ssh_host_key_sha256=ssh_pin, guest_network_isolation_verified=True,
                network_isolation_receipt=live_rec1, trusted_verifier_public_key_pem=pub_pem,
                expected_network_perimeter_id='live-vlan-101',
            )
            run_id = uuid.uuid4().hex
            g1 = mgr.issue_lab_full_grant(
                run_id=run_id, target_sha256=self.target_sha, guest_identity=gid1,
                reason='F-01 live-mode Ed25519 manifest-bound execution check',
                consent_acknowledged=True, gesture_source='explicit_gui_operator_gesture',
            )
            mk_ctx = lambda tid: SimpleNamespace(
                master=SimpleNamespace(run_id=run_id, digest=self.target_sha, coordinator=SimpleNamespace(owner={'pid': os.getpid()}, fence=1), check=lambda: None),
                operation_identity={'run': run_id, 'task': tid, 'machine': store.machine_id},
            )
            pkt1 = lab.execute_guest_privileged(
                mk_ctx('f01/cmd1'), GUEST_OP_COMMAND_EXEC,
                {'shell': 'sh', 'command': 'uname -r', 'working_dir': '', 'timeout_seconds': 15, 'use_guest_elevation': False},
                grant_manager=mgr, grant_id=g1['grant_id'], guest_identity=gid1,
            )
            self.assertEqual(pkt1['receipt']['state'], 'completed')
            self.assertEqual(len(calls), 1)

            # 3) Rotate/renew to live Ed25519 receipt #2 -> manifest stays IDENTICAL, stale receipt #1 grant fails closed, new receipt #2 grant succeeds!
            live_rec2 = _make_receipt(
                priv_pem, machine_id=store.machine_id, os_family='linux', ssh_host_key_sha256=ssh_pin,
                worker_manifest_sha256=manifest_initial, network_perimeter_id='live-vlan-101',
                proxmox_mgmt_cidr='10.99.0.0/24', boundary_kind='vlan_firewall_verified',
                fixture_attestation=False, live_network_probe_performed=True,
                issued_offset=-2, expires_offset=3598, receipt_sequence=2, now=now_s,
            )
            self.assertNotEqual(fingerprint(live_rec1), fingerprint(live_rec2))
            tools.update_network_isolation_receipt(live_rec2, expected_network_perimeter_id='live-vlan-101', now=now_s)
            self.assertEqual(service.manifest, manifest_initial)
            caps2 = lab.refresh_capabilities()
            self.assertEqual(caps2['manifest_sha256'], manifest_initial)
            self.assertEqual(caps2['guest_privilege']['network_isolation_receipt_sha256'], fingerprint(live_rec2))

            # Old grant pinned to receipt #1 MUST fail closed after receipt rotation!
            with self.assertRaises(PrivilegeDenied) as cm_rot:
                lab.execute_guest_privileged(
                    mk_ctx('f01/stale-rec1'), GUEST_OP_COMMAND_EXEC,
                    {'shell': 'sh', 'command': 'id', 'working_dir': '', 'timeout_seconds': 15, 'use_guest_elevation': False},
                    grant_manager=mgr, grant_id=g1['grant_id'], guest_identity=gid1,
                )
            self.assertEqual(cm_rot.exception.code, 'guest_network_isolation_unverified')

            # Renewed grant pinned to receipt #2 SUCCEEDS with same stable manifest!
            gid2 = build_immutable_guest_identity(
                lab_id=lab_id, enrollment_sha256=enrollment_sha, worker_id=store.worker_id,
                machine_id=store.machine_id, worker_manifest_sha256=manifest_initial,
                guest_os_family='linux', transport_kind='worker_hmac_rpc',
                ssh_host_key_sha256=ssh_pin, guest_network_isolation_verified=True,
                network_isolation_receipt=live_rec2, trusted_verifier_public_key_pem=pub_pem,
                expected_network_perimeter_id='live-vlan-101',
            )
            g2 = mgr.issue_lab_full_grant(
                run_id=run_id, target_sha256=self.target_sha, guest_identity=gid2,
                reason='F-01 post-rotation live receipt #2 execution',
                consent_acknowledged=True, gesture_source='explicit_gui_operator_gesture',
            )
            pkt2 = lab.execute_guest_privileged(
                mk_ctx('f01/cmd2'), GUEST_OP_COMMAND_EXEC,
                {'shell': 'sh', 'command': 'uptime', 'working_dir': '', 'timeout_seconds': 15, 'use_guest_elevation': False},
                grant_manager=mgr, grant_id=g2['grant_id'], guest_identity=gid2,
            )
            self.assertEqual(pkt2['receipt']['state'], 'completed')
            self.assertEqual(len(calls), 2)
        finally:
            mgr.close()
            lab.close()
            for fn in (lambda: (server.shutdown(), server.server_close(), thread.join(timeout=2)), service.close, cleanup, store.close):
                try:
                    fn()
                except Exception:
                    pass

    def test_05_f02_windows_and_linux_os_config_injection_refusal_and_network_isolation_gate(self):
        """F-02: Zero PowerShell interpolation in Windows os_config/msi/service; all mutating/code-exec-enabling ops gated by signed network isolation."""
        from rea_task_store import RecoveryRequired
        mgr = PrivilegeGrantManager(self.root / 'f02-audit.sqlite')
        w_win = _start_worker(self.root / 'f02-win-iso', self.target, os_family='windows', signed_isolation=True)
        w_win_uniso = _start_worker(self.root / 'f02-win-uniso', self.target, os_family='windows', signed_isolation=False)
        lab_iso = LabTools(w_win.profile)
        lab_uniso = LabTools(w_win_uniso.profile)
        try:
            # 1) Unisolated Windows Worker: ALL mutating/code-exec-enabling ops MUST fail closed BEFORE runner runs!
            run_u = uuid.uuid4().hex
            gu = mgr.issue_lab_full_grant(
                run_id=run_u, target_sha256=self.target_sha, guest_identity=w_win_uniso.guest_identity,
                reason='F-02 unisolated Windows network gate test',
                consent_acknowledged=True, gesture_source='explicit_gui_operator_gesture',
                require_live_probe=False,
            )
            mk_u = lambda tid: SimpleNamespace(
                master=SimpleNamespace(run_id=run_u, digest=self.target_sha, coordinator=SimpleNamespace(owner={'pid': os.getpid()}, fence=1), check=lambda: None),
                operation_identity={'run': run_u, 'task': tid, 'machine': w_win_uniso.store.machine_id},
            )
            blocked_ops = [
                (GUEST_OP_OS_CONFIG, {'target_kind': 'os_setting', 'target_name': r'HKLM:\Software\Test', 'action': 'set', 'value': '1', 'use_guest_elevation': False}),
                (GUEST_OP_OS_CONFIG, {'target_kind': 'service', 'target_name': 'Spooler', 'action': 'restart', 'value': '', 'use_guest_elevation': False}),
                (GUEST_OP_OS_CONFIG, {'target_kind': 'registry', 'target_name': r'HKLM\Software\Test\Key', 'action': 'set', 'value': 'val', 'use_guest_elevation': False}),
                (GUEST_OP_FILE_WRITE, {'path': r'C:\Work\a.bat', 'content': 'echo hi', 'overwrite': True, 'use_guest_elevation': False}),
                (GUEST_OP_FILE_DELETE, {'path': r'C:\Work\a.bat', 'use_guest_elevation': False}),
                (GUEST_OP_COMMAND_EXEC, {'shell': 'powershell', 'command': 'whoami', 'working_dir': '', 'timeout_seconds': 10, 'use_guest_elevation': False}),
                (GUEST_OP_PACKAGE_MANAGE, {'action': 'install', 'package_name': 'sysinternals', 'manager': 'choco', 'use_guest_elevation': False}),
            ]
            for idx, (op_name, params) in enumerate(blocked_ops):
                with self.subTest(blocked_op=op_name, idx=idx):
                    with self.assertRaises(PrivilegeDenied) as cm_blk:
                        lab_uniso.execute_guest_privileged(
                            mk_u(f'f02/blk-{idx}'), op_name, params,
                            grant_manager=mgr, grant_id=gu['grant_id'], guest_identity=w_win_uniso.guest_identity,
                        )
                    self.assertEqual(cm_blk.exception.code, 'guest_network_isolation_unverified')
            self.assertEqual(len(w_win_uniso.calls), 0)

            # Truly read-only ops on unisolated Windows Worker MUST still succeed!
            (w_win_uniso.exec_root / 'Work').mkdir(parents=True, exist_ok=True)
            (w_win_uniso.exec_root / 'Work' / 'ro.txt').write_text('ro-win', encoding='utf-8')
            p_ro = lab_uniso.execute_guest_privileged(
                mk_u('f02/ro-read'), GUEST_OP_FILE_READ,
                {'path': r'C:\Work\ro.txt', 'max_bytes': 64, 'use_guest_elevation': False},
                grant_manager=mgr, grant_id=gu['grant_id'], guest_identity=w_win_uniso.guest_identity,
            )
            self.assertEqual(p_ro['body']['result']['text'], 'ro-win')
            p_get = lab_uniso.execute_guest_privileged(
                mk_u('f02/ro-osget'), GUEST_OP_OS_CONFIG,
                {'target_kind': 'os_setting', 'target_name': r'HKLM:\Software\AnkaRe', 'action': 'get', 'value': '', 'use_guest_elevation': False},
                grant_manager=mgr, grant_id=gu['grant_id'], guest_identity=w_win_uniso.guest_identity,
            )
            self.assertEqual(p_get['receipt']['state'], 'completed')

            # 2) Isolated Windows Worker: adversarial PowerShell injection payloads MUST be rejected BEFORE `_run_argv`!
            run_i = uuid.uuid4().hex
            gi = mgr.issue_lab_full_grant(
                run_id=run_i, target_sha256=self.target_sha, guest_identity=w_win.guest_identity,
                reason='F-02 Windows PowerShell injection & argv safety check',
                consent_acknowledged=True, gesture_source='explicit_gui_operator_gesture',
                require_live_probe=False,
            )
            mk_i = lambda tid: SimpleNamespace(
                master=SimpleNamespace(run_id=run_i, digest=self.target_sha, coordinator=SimpleNamespace(owner={'pid': os.getpid()}, fence=1), check=lambda: None),
                operation_identity={'run': run_i, 'task': tid, 'machine': w_win.store.machine_id},
            )
            injection_payloads = [
                {'target_kind': 'os_setting', 'target_name': r'HKLM:\Software\Key', 'action': 'set', 'value': '1; Invoke-WebRequest http://10.99.0.1:8006', 'use_guest_elevation': False},
                {'target_kind': 'os_setting', 'target_name': r'HKLM:\Software\Key', 'action': 'set', 'value': '$(whoami)', 'use_guest_elevation': False},
                {'target_kind': 'os_setting', 'target_name': r'HKLM:\Software\Key', 'action': 'set', 'value': "a' ; calc.exe #", 'use_guest_elevation': False},
                {'target_kind': 'os_setting', 'target_name': r'HKLM:\Software\Key', 'action': 'set', 'value': '1`nwhoami', 'use_guest_elevation': False},
                {'target_kind': 'os_setting', 'target_name': r'HKLM:\Software\Key', 'action': 'delete', 'value': '', 'use_guest_elevation': False},
                {'target_kind': 'os_setting', 'target_name': r'HKLM:\Software\..\Evil', 'action': 'set', 'value': '1', 'use_guest_elevation': False},
                {'target_kind': 'registry', 'target_name': r'HKLM\Software\Test\Key', 'action': 'set', 'value': 'bad\nline', 'use_guest_elevation': False},
            ]
            for idx, bad_params in enumerate(injection_payloads):
                with self.subTest(injection_idx=idx):
                    with self.assertRaises(RecoveryRequired):
                        lab_iso.execute_guest_privileged(
                            mk_i(f'f02/inj-{idx}'), GUEST_OP_OS_CONFIG, bad_params,
                            grant_manager=mgr, grant_id=gi['grant_id'], guest_identity=w_win.guest_identity,
                        )
            self.assertEqual(len(w_win.calls), 0)

            # Defense-in-depth: direct WindowsGuestPrivilegeBackend.execute() ALSO rejects injection even if submit is bypassed!
            direct_claims = mgr.export_worker_grant_token(
                gi['grant_id'], lab_iso.transport.key,
                worker_session=lab_iso.capabilities['runtime']['session'],
            )['claims']
            with self.assertRaises(PrivilegeDenied) as cm_direct:
                w_win.tools.execute(
                    SimpleNamespace(), GUEST_OP_OS_CONFIG,
                    {'target_kind': 'os_setting', 'target_name': r'HKLM:\Software\Key', 'action': 'set', 'value': '1; calc.exe', 'use_guest_elevation': False},
                    grant_claims=direct_claims, cancel_event=threading.Event(),
                )
            self.assertEqual(cm_direct.exception.code, 'invalid_os_setting_value')
            self.assertEqual(len(w_win.calls), 0)

            # 3) Valid Windows os_setting set, service restart, and msi query MUST use `-EncodedCommand` with Base64 literal decoding (never `-Command`)!
            p_set = lab_iso.execute_guest_privileged(
                mk_i('f02/valid-set'), GUEST_OP_OS_CONFIG,
                {'target_kind': 'os_setting', 'target_name': r'HKLM:\Software\AnkaRe\Mode', 'action': 'set', 'value': 'safe-mode-1', 'use_guest_elevation': False},
                grant_manager=mgr, grant_id=gi['grant_id'], guest_identity=w_win.guest_identity,
            )
            self.assertEqual(p_set['receipt']['state'], 'completed')
            argv_set = w_win.calls[-1]['argv']
            self.assertEqual(argv_set[:4], ['powershell.exe', '-NoProfile', '-NonInteractive', '-EncodedCommand'])
            self.assertNotIn('-Command', argv_set)
            decoded_set = base64.b64decode(argv_set[4]).decode('utf-16le')
            self.assertIn('FromBase64String', decoded_set)
            self.assertIn('Set-ItemProperty -LiteralPath $p -Value $v', decoded_set)
            self.assertNotIn('safe-mode-1', decoded_set)  # Literal passed strictly as base64 bytes

            p_rst = lab_iso.execute_guest_privileged(
                mk_i('f02/valid-svc-rst'), GUEST_OP_OS_CONFIG,
                {'target_kind': 'service', 'target_name': 'AnkaReSvc', 'action': 'restart', 'value': '', 'use_guest_elevation': False},
                grant_manager=mgr, grant_id=gi['grant_id'], guest_identity=w_win.guest_identity,
            )
            self.assertEqual(p_rst['receipt']['state'], 'completed')
            argv_rst = w_win.calls[-1]['argv']
            self.assertEqual(argv_rst[:4], ['powershell.exe', '-NoProfile', '-NonInteractive', '-EncodedCommand'])
            decoded_rst = base64.b64decode(argv_rst[4]).decode('utf-16le')
            self.assertIn('Restart-Service -Name $svc', decoded_rst)

            p_msi = lab_iso.execute_guest_privileged(
                mk_i('f02/valid-msi-q'), GUEST_OP_PACKAGE_MANAGE,
                {'action': 'query', 'package_name': 'AnkaReAgent', 'manager': 'msi', 'use_guest_elevation': False},
                grant_manager=mgr, grant_id=gi['grant_id'], guest_identity=w_win.guest_identity,
            )
            self.assertEqual(p_msi['receipt']['state'], 'completed')
            argv_msi = w_win.calls[-1]['argv']
            self.assertEqual(argv_msi[:4], ['powershell.exe', '-NoProfile', '-NonInteractive', '-EncodedCommand'])
            decoded_msi = base64.b64decode(argv_msi[4]).decode('utf-16le')
            self.assertIn('Get-Package -Name $pkg', decoded_msi)
        finally:
            mgr.close()
            lab_iso.close()
            lab_uniso.close()
            w_win.shutdown()
            w_win_uniso.shutdown()

    def test_06_f03_execution_root_cannot_bypass_live_probe_or_host_safety_guard(self):
        """F-03: Setting execution_root in profile MUST NOT disable require_live_probe or host_safety_guard when real OS execution is possible; controller enrollment enforces live probe by default."""
        priv, pub = generate_verifier_keypair_pem()
        mid = 'f' * 32
        ssh_pin = 'SHA256:' + 'E' * 43
        manifest_sha = 'a' * 64
        exec_dir = self.root / 'attacker-exec-root'
        exec_dir.mkdir(mode=0o700)
        now_s = int(time.time())

        # 1) Setting `execution_root` with NO injected test runner MUST still reject fixture receipt (`require_live_probe=True`)!
        fixture_rec = _make_receipt(
            priv, machine_id=mid, os_family='linux', ssh_host_key_sha256=ssh_pin,
            worker_manifest_sha256=manifest_sha, boundary_kind='controlled_test_isolated_fixture',
            fixture_attestation=True, live_network_probe_performed=False, now=now_s,
        )
        cfg_attack = {
            'trusted_verifier_public_key_pem': pub,
            'expected_worker_manifest_sha256': manifest_sha,
            'guest_privilege': {
                'schema': GUEST_PRIVILEGE_PROFILE_SCHEMA,
                'enabled': True,
                'host_role': 'trusted_guest_vm',
                'guest_os_family': 'linux',
                'pinned_machine_id': mid,
                'pinned_ssh_host_key_sha256': ssh_pin,
                'network_isolation': {'receipt': fixture_rec, 'expected_network_perimeter_id': 'lab-vlan-99'},
                'elevation': {'authorized': False},
                'execution_root': str(exec_dir),
            },
            # NOTE: NO `_guest_privilege_command_runner` -> real OS subprocess runner!
        }
        backend_atk, _reg_atk = linux_static_backend(cfg_attack)
        self.assertTrue(backend_atk.requires_live_probe)
        self.assertFalse(backend_atk.network_isolation_verified)
        self.assertEqual(backend_atk.network_isolation_failure_code, 'network_isolation_fixture_rejected_in_live_mode')
        self.assertTrue(backend_atk.native_identity['execution_root_sandboxed'])
        self.assertFalse(backend_atk.native_identity['fixture_runner_injected'])

        # 2) Even with a valid live-flagged receipt AND `execution_root` set on this Kubuntu operator host,
        #    BOTH `_run_argv()` and `_resolve_guest_path()` MUST trip `host_safety_guard` when runner is None!
        live_rec = _make_receipt(
            priv, machine_id=mid, os_family='linux', ssh_host_key_sha256=ssh_pin,
            worker_manifest_sha256=manifest_sha, boundary_kind='vlan_firewall_verified',
            fixture_attestation=False, live_network_probe_performed=True, now=now_s,
        )
        cfg_live_er = copy.deepcopy(cfg_attack)
        cfg_live_er['guest_privilege']['network_isolation']['receipt'] = live_rec
        backend_live_er, _ = linux_static_backend(cfg_live_er)
        self.assertTrue(backend_live_er.network_isolation_verified)
        with patch('rea_lab_guest_privilege._looks_like_operator_or_hypervisor_host', return_value=True):
            with self.assertRaises(PrivilegeDenied) as cm_argv:
                backend_live_er._run_argv(['/bin/echo', 'should-never-run'])
            self.assertEqual(cm_argv.exception.code, 'host_safety_guard')
            with self.assertRaises(PrivilegeDenied) as cm_path:
                backend_live_er._resolve_guest_path('/work/test.txt')
            self.assertEqual(cm_path.exception.code, 'host_safety_guard')

        # 3) Controller-side `build_immutable_guest_identity()` defaults to `require_live_probe=True`!
        with self.assertRaises(PrivilegeDenied) as cm_ctrl:
            build_immutable_guest_identity(
                lab_id='1' * 32, enrollment_sha256='2' * 64, worker_id='3' * 32,
                machine_id=mid, worker_manifest_sha256=manifest_sha,
                guest_os_family='linux', ssh_host_key_sha256=ssh_pin,
                guest_network_isolation_verified=True,
                network_isolation_receipt=fixture_rec,
                trusted_verifier_public_key_pem=pub,
                now=now_s,
            )
        self.assertEqual(cm_ctrl.exception.code, 'network_isolation_fixture_rejected_in_live_mode')

        # Genuine live receipt passes default `build_immutable_guest_identity()` ONLY with pinned trusted key!
        ok_id = build_immutable_guest_identity(
            lab_id='1' * 32, enrollment_sha256='2' * 64, worker_id='3' * 32,
            machine_id=mid, worker_manifest_sha256=manifest_sha,
            guest_os_family='linux', ssh_host_key_sha256=ssh_pin,
            guest_network_isolation_verified=True,
            network_isolation_receipt=live_rec,
            trusted_verifier_public_key_pem=pub,
            now=now_s,
        )
        self.assertTrue(ok_id['guest_network_isolation_verified'])

    def test_07_f04_revocation_atomicity_corrupt_audit_restart_queue_session_and_epoch_ratchet(self):
        """F-04: Corrupted revocation rows fail closed; bool epoch rejected; revocation persists atomically; restart blocks queued lab.guest.* & old worker_session; durable epoch ratchet blocks older tokens."""
        from rea_operations import Invocation
        from rea_task_store import RecoveryRequired

        # 1) Corrupted / bool-epoch `privilege_revoked` rows in LabStore MUST fail closed on startup!
        for case_name, bad_payload in (
            ('invalid_json', '{not-json'),
            ('bool_min_epoch', json.dumps({'run': 'a' * 32, 'grant_id': 'b' * 32, 'min_epoch': True})),
            ('zero_min_epoch', json.dumps({'run': 'a' * 32, 'grant_id': 'b' * 32, 'min_epoch': 0})),
            ('bad_grant_id', json.dumps({'run': 'a' * 32, 'grant_id': 'not-32-hex', 'min_epoch': 2})),
            ('bad_run_id', json.dumps({'run': 'bad-run', 'grant_id': 'b' * 32, 'min_epoch': 2})),
        ):
            with self.subTest(corrupt_case=case_name):
                cdir = self.root / f'corrupt-{case_name}'
                cdir.mkdir(mode=0o700)
                st = LabStore(cdir / 'state')
                with st.transaction():
                    st.db.execute(
                        "INSERT INTO lab_events VALUES(NULL,NULL,'privilege_revoked',?,?)",
                        (bad_payload, time.time()),
                    )
                sk = cdir / 'k.key'
                sk.write_text(secrets.token_hex(32) + '\n', encoding='utf-8')
                sk.chmod(0o600)
                _, reg = linux_static_backend({})
                clients = {'operator': {'token_file': str(sk), 'realm': 'operator', 'targets': [self.target_sha], 'operations': list(reg.operations)}}
                try:
                    with self.assertRaises(RecoveryRequired):
                        LabService(st, reg, {self.target_sha: self.target}, clients, start_dispatcher=False)
                finally:
                    st.close()

        # 2) Worker restart: unrevoked Session-1 token rejected (`worker_session_mismatch`), queued `accepted` lab.guest.* marked `reconciliation_required`, durable epoch ratchet enforced, disconnected revoke honest!
        shared_dir = self.root / 'f04-shared'
        shared_key = self.root / 'f04-key'
        shared_key.write_text(secrets.token_hex(32) + '\n', encoding='utf-8')
        shared_key.chmod(0o600)
        run_id = uuid.uuid4().hex
        mgr = PrivilegeGrantManager(self.root / 'f04-audit.sqlite')
        w1 = _start_worker(self.root / 'f04-w1', self.target, os_family='linux', signed_isolation=True,
                           store_dir=shared_dir, secret_file=shared_key)
        lab1 = LabTools(w1.profile)
        try:
            # Disconnected/unbound revocation honestly reports remote_confirmed=False!
            disconn = lab1.revoke_guest_privilege('a' * 32, min_epoch=2)
            self.assertFalse(disconn['revoked'])
            self.assertFalse(disconn['remote_confirmed'])
            self.assertFalse(disconn['worker_reachable'])

            # Issue epoch-1 grant (export token), then supersede locally with epoch-2 grant WITHOUT calling revoke_privilege RPC!
            g1 = mgr.issue_lab_full_grant(
                run_id=run_id, target_sha256=self.target_sha, guest_identity=w1.guest_identity,
                reason='Epoch 1 grant', consent_acknowledged=True,
                gesture_source='explicit_gui_operator_gesture', require_live_probe=False,
            )
            tok1 = mgr.export_worker_grant_token(
                g1['grant_id'], lab1.transport.key,
                worker_session=lab1.capabilities['runtime']['session'],
            )
            g2 = mgr.issue_lab_full_grant(
                run_id=run_id, target_sha256=self.target_sha, guest_identity=w1.guest_identity,
                reason='Epoch 2 grant superseding epoch 1', consent_acknowledged=True,
                gesture_source='explicit_gui_operator_gesture', require_live_probe=False,
            )
            self.assertGreater(g2['approval_epoch'], g1['approval_epoch'])
            tok2 = mgr.export_worker_grant_token(
                g2['grant_id'], lab1.transport.key,
                worker_session=lab1.capabilities['runtime']['session'],
            )

            # Submit epoch-2 op -> Worker MUST durably ratchet min_epoch for run_id to g2['approval_epoch']!
            ctx1 = SimpleNamespace(
                master=SimpleNamespace(run_id=run_id, digest=self.target_sha, coordinator=SimpleNamespace(owner={'pid': os.getpid()}, fence=1), check=lambda: None),
                operation_identity={'run': run_id, 'task': 'f04/ep2', 'machine': w1.store.machine_id},
            )
            res2 = lab1.execute_guest_privileged(
                ctx1, GUEST_OP_FILE_WRITE,
                {'path': '/work/ep2.txt', 'content': 'ep2-ok', 'overwrite': True, 'use_guest_elevation': False},
                grant_manager=mgr, grant_id=g2['grant_id'], guest_identity=w1.guest_identity,
            )
            self.assertEqual(res2['receipt']['state'], 'completed')

            # Older unrevoked epoch-1 token MUST NOW fail closed with `stale_epoch` even though revoke_privilege was never called!
            doc_stale_ep = lab1.document(
                ctx1.master, 'f04/stale-ep1',
                Invocation(GUEST_OP_FILE_READ, {'path': '/work/ep2.txt', 'max_bytes': 64, 'use_guest_elevation': False, 'grant_token': tok1}, machine=w1.store.machine_id),
            )
            with self.assertRaises(Exception) as cm_ep:
                lab1._call('submit', document=doc_stale_ep)
            self.assertIn('stale_epoch', str(cm_ep.exception))

            # Crash-window atomicity: if SQLite transaction fails during revoke_privilege, in-memory _revoked_grants MUST NOT mutate!
            g_tmp = uuid.uuid4().hex
            with patch.object(w1.store, 'transaction', side_effect=RuntimeError('simulated_disk_crash')):
                with self.assertRaises(Exception):
                    lab1.revoke_guest_privilege(g_tmp, min_epoch=99)
            self.assertNotIn(g_tmp, w1.service._revoked_grants)
            self.assertLess(w1.service._min_epoch_by_run.get(run_id, 0), 99)

            # Enqueue a `state='accepted'` lab.guest.* op directly in store right before simulated Worker crash/restart!
            w1.service.mark_unready()
            queued_doc = lab1.document(
                ctx1.master, 'f04/queued-before-crash',
                Invocation(GUEST_OP_FILE_WRITE, {'path': '/work/should-not-auto-run.txt', 'content': 'boom', 'overwrite': True, 'use_guest_elevation': False, 'grant_token': tok2}, machine=w1.store.machine_id),
            )
            w1.store.submit(queued_doc, 'operator', lab1.bound['holder'], lab1.bound['fence'], principal='operator')
            queued_op_id = queued_doc['operation_id']
            self.assertEqual(w1.store.operation(queued_op_id)['state'], 'accepted')
        finally:
            lab1.close()
            w1.shutdown()

        # Restart Worker on SAME LabStore!
        w2 = _start_worker(self.root / 'f04-w2', self.target, os_family='linux', signed_isolation=True,
                           store_dir=shared_dir, secret_file=shared_key,
                           verifier_keypair=(w1.priv_pem, w1.pub_pem))
        lab2 = LabTools(w2.profile)
        try:
            # 1) Prior queued `accepted` lab.guest.* op MUST be marked `reconciliation_required` (NEVER auto-dispatched)!
            self.assertEqual(w2.store.operation(queued_op_id)['state'], 'reconciliation_required')
            self.assertFalse((w2.exec_root / 'work' / 'should-not-auto-run.txt').exists())

            # 2) Durable epoch ratchet persisted across restart!
            self.assertGreaterEqual(w2.service._min_epoch_by_run.get(run_id, 0), g2['approval_epoch'])

            # 3) Unrevoked Session-1 token (`tok2`) MUST fail closed on restarted Worker with `worker_session_mismatch`!
            ctx2 = SimpleNamespace(
                master=SimpleNamespace(run_id=run_id, digest=self.target_sha, coordinator=SimpleNamespace(owner={'pid': os.getpid()}, fence=2), check=lambda: None),
                operation_identity={'run': run_id, 'task': 'f04/old-session', 'machine': w2.store.machine_id},
            )
            lab2.bind(ctx2.master)
            doc_old_sess = lab2.document(
                ctx2.master, 'f04/old-session',
                Invocation(GUEST_OP_FILE_READ, {'path': '/work/ep2.txt', 'max_bytes': 64, 'use_guest_elevation': False, 'grant_token': tok2}, machine=w2.store.machine_id),
            )
            with self.assertRaises(Exception) as cm_ws:
                lab2._call('submit', document=doc_old_sess)
            self.assertIn('worker_session_mismatch', str(cm_ws.exception))

            # 4) Fresh grant bound to restarted Worker's NEW session SUCCEEDS cleanly!
            g3 = mgr.issue_lab_full_grant(
                run_id=run_id, target_sha256=self.target_sha, guest_identity=w2.guest_identity,
                reason='Fresh grant after Worker restart', consent_acknowledged=True,
                gesture_source='explicit_gui_operator_gesture', run_lifecycle_fence=2,
                require_live_probe=False,
            )
            pkt3 = lab2.execute_guest_privileged(
                SimpleNamespace(
                    master=SimpleNamespace(run_id=run_id, digest=self.target_sha, coordinator=SimpleNamespace(owner={'pid': os.getpid()}, fence=2), check=lambda: None),
                    operation_identity={'run': run_id, 'task': 'f04/fresh-after-restart', 'machine': w2.store.machine_id},
                ),
                GUEST_OP_FILE_WRITE,
                {'path': '/work/fresh.txt', 'content': 'fresh-ok', 'overwrite': True, 'use_guest_elevation': False},
                grant_manager=mgr, grant_id=g3['grant_id'], guest_identity=w2.guest_identity,
                run_lifecycle_fence=2,
            )
            self.assertEqual(pkt3['receipt']['state'], 'completed')
            self.assertEqual((w2.exec_root / 'work' / 'fresh.txt').read_text(encoding='utf-8'), 'fresh-ok')
        finally:
            mgr.close()
            lab2.close()
            w2.shutdown()

    def test_08_f05_direct_gemini_catalog_and_cloud_live_acceptance_auth_classification(self):
        """F-05: Direct gemini_catalog() and run_single_provider_live_acceptance() classify malformed/missing API keys consistently as ProviderRejected(401) / BLOCKED_AUTH_FAILED with zero network and zero secret leak."""
        from rea_cloud_live_acceptance import run_single_provider_live_acceptance
        from rea_gemini_adapter import gemini_catalog
        from rea_inference import ProviderRejected

        malformed_secret = 'SYNTHETIC_BAD_KEY WITH_SPACE_987654321'
        env_key = 'ANKARE_TEST_GEMINI_F05_KEY'
        net_calls = []

        def _boom_https(*args, **kwargs):
            net_calls.append((args, kwargs))
            raise AssertionError('No network connection may be opened for invalid/missing Gemini API key!')

        with patch('http.client.HTTPSConnection', side_effect=_boom_https):
            # 1) Malformed API key in direct gemini_catalog() -> ProviderRejected(401, invalid_api_key_format, request_sent=False)
            with patch.dict(os.environ, {env_key: malformed_secret}, clear=False):
                with self.assertRaises(ProviderRejected) as cm_mal:
                    gemini_catalog(env_key, timeout=5)
                self.assertEqual(cm_mal.exception.provenance['http_status'], 401)
                self.assertEqual(cm_mal.exception.provenance['error_code'], 'invalid_api_key_format')
                self.assertFalse(cm_mal.exception.provenance['request_sent'])
                self.assertNotIn(malformed_secret, str(cm_mal.exception))
                self.assertNotIn(malformed_secret, json.dumps(cm_mal.exception.provenance))

                # 2) run_single_provider_live_acceptance('gemini', ...) MUST report BLOCKED_AUTH_FAILED (NOT BLOCKED_ERROR)!
                rec = run_single_provider_live_acceptance(
                    'gemini',
                    work_dir=self.root / 'f05-live-acc',
                    explicit_consent=True,
                    api_key_env=env_key,
                    timeout=10.0,
                )
                self.assertEqual(rec['status'], 'BLOCKED_AUTH_FAILED')
                self.assertEqual(rec['live_calls_attempted'], 0)
                self.assertNotIn(malformed_secret, json.dumps(rec))

            # 3) Missing API key in direct gemini_catalog() -> ProviderRejected(401, missing_api_key, request_sent=False)
            with patch.dict(os.environ, {env_key: ''}, clear=False):
                with self.assertRaises(ProviderRejected) as cm_miss:
                    gemini_catalog(env_key, timeout=5)
                self.assertEqual(cm_miss.exception.provenance['http_status'], 401)
                self.assertEqual(cm_miss.exception.provenance['error_code'], 'missing_api_key')
                self.assertFalse(cm_miss.exception.provenance['request_sent'])

            # 4) Invalid env var name -> ProviderRejected(401, invalid_api_key_env, request_sent=False)
            with self.assertRaises(ProviderRejected) as cm_env:
                gemini_catalog('bad-env-name!', timeout=5)
            self.assertEqual(cm_env.exception.provenance['http_status'], 401)
            self.assertEqual(cm_env.exception.provenance['error_code'], 'invalid_api_key_env')
            self.assertFalse(cm_env.exception.provenance['request_sent'])

        self.assertEqual(len(net_calls), 0)


if __name__ == '__main__':
    unittest.main()
