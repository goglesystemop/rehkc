"""Stage 6E / 6E-R1 offline adversarial tests: independent isolation verifier, GUI trust-root loader,
durable replay/rollback ledger, path/TOCTOU safety, Worker pin enforcement, and HTTPS TLS cert pinning.

Strictly offline / local-fixture only:
- ZERO Proxmox API/network calls, ZERO VM114/VM116/guest access, ZERO persistent production keys,
  ZERO real Worker enrollment/installation, ZERO billable model inference.
- Exercises real cryptographic Ed25519 signing/verification, real challenge-bound measurement
  validation, real durable SQLite replay/rollback/revocation persistence across restart, real
  dir_fd/O_NOFOLLOW/file-pin TOCTOU checks, real offscreen GoalDialog -> PrivilegeGrantsPanel ->
  RunPrivilegeBridge -> LabService RPC, real loopback HTTPS TLS cert-pinning in LabTransport,
  and strict offline trusted-guest-Worker schema validation.
"""
import base64
import copy
import datetime
import hashlib
import http.server
import ipaddress
import json
import os
from pathlib import Path
import secrets
import sqlite3
import ssl
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
import uuid

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'app'), str(ROOT / 'tests')]

from PyQt5.QtWidgets import QApplication

from rea_analysis import digest_file
from rea_lab_client import LabTools
from rea_lab_guest_privilege import (
    GUEST_OP_COMMAND_EXEC,
    GUEST_OP_FILE_READ,
    GUEST_PRIVILEGE_PROFILE_SCHEMA,
    MAX_LIVE_RECEIPT_TTL_SECONDS,
    NETWORK_ISOLATION_RECEIPT_SCHEMA,
    _load_trusted_verifier_pubkey,
    generate_verifier_keypair_pem,
    public_key_sha256_from_pem,
    sign_network_isolation_receipt,
    validate_guest_privilege_config,
    verify_network_isolation_receipt,
)
from rea_lab_isolation_verifier import (
    ATTESTATION_CLASS_FIXTURE,
    ATTESTATION_CLASS_LIVE,
    ATTESTATION_CLASS_UNVERIFIED,
    MEASUREMENT_EVIDENCE_SCHEMA,
    DurableReceiptLedger,
    EphemeralTestFixtureSigner,
    NetworkIsolationVerifierCore,
    ProductionIsolationVerifierAdapter,
    VerifierBlockedError,
    classify_receipt_attestation,
    load_signed_isolation_receipt_file,
    load_trusted_verifier_public_key_file,
    validate_measurement_evidence,
    verify_isolation_trust_files,
)
from rea_lab_protocol import LabTransport
from rea_lab_relay_policy import PERMANENT_SCHEMA
from rea_lab_store import LabStore
from rea_lab_trusted_worker_readiness import (
    REQUIRED_FUTURE_OPERATOR_APPROVALS,
    build_lab_transport_profile_from_trusted_enrollment,
    build_trusted_guest_worker_exemplar,
    validate_trusted_guest_worker_enrollment,
    validate_trusted_guest_worker_server_config,
)
from rea_lab_worker import LabService, linux_static_backend, serve
from rea_operations import canonical, fingerprint
from rea_orchestrator import EvidenceStore
from rea_privilege_grants import (
    GRANT_TYPE_LAB_FULL,
    PrivilegeDenied,
    PrivilegeGrantManager,
    build_immutable_guest_identity,
)
from rea_task_store import RecoveryRequired, TaskStore
from rehkc_goal_ui import GoalDialog


def _sign_test_measurement_evidence(
    measurer_priv_pem: str,
    challenge: dict,
    *,
    measurer_id: str = 'test-offline-hypervisor-sensor',
    measurement_source: str = 'hypervisor_firewall_and_drop_probe',
    boundary_kind: str = 'vlan_firewall_verified',
    probe_results: list | None = None,
    proxmox_mgmt_endpoints: list | None = None,
    guest_vantage: dict | None = None,
    firewall_ruleset_sha256: str | None = None,
    proxmox_mgmt_unreachable_verified: bool = True,
    all_mgmt_probes_blocked: bool = True,
    fixture_attestation: bool = False,
    live_network_probe_performed: bool = True,
    measured_utc: int | None = None,
    overrides: dict | None = None,
) -> dict:
    """Test-only helper signing an offline simulated MeasurementEvidence envelope (never in production app/)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv = serialization.load_pem_private_key(measurer_priv_pem.encode('ascii'), password=None)
    assert isinstance(priv, Ed25519PrivateKey)
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode('ascii')
    pub_sha = public_key_sha256_from_pem(pub_pem)
    endpoints = proxmox_mgmt_endpoints if proxmox_mgmt_endpoints is not None else ['10.99.0.1']
    claims = {
        'schema': MEASUREMENT_EVIDENCE_SCHEMA,
        'measurer_id': measurer_id,
        'measurer_public_key_sha256': pub_sha,
        'measurement_source': measurement_source,
        'challenge_id': challenge['challenge_id'],
        'challenge_nonce': challenge['challenge_nonce'],
        'challenge_sha256': challenge['challenge_sha256'],
        'guest_machine_id': challenge['guest_machine_id'],
        'guest_os_family': challenge['guest_os_family'],
        'worker_manifest_sha256': challenge['worker_manifest_sha256'],
        'network_perimeter_id': challenge['network_perimeter_id'],
        'proxmox_mgmt_cidr': challenge['proxmox_mgmt_cidr'],
        'proxmox_mgmt_endpoints': endpoints,
        'guest_vantage': (
            guest_vantage
            if guest_vantage is not None
            else {
                'guest_ip': '10.99.20.14',
                'guest_nic_or_tap': 'tap201i0',
                'vlan_or_bridge': 'vmbr99.99',
            }
        ),
        'firewall_ruleset_sha256': firewall_ruleset_sha256 if firewall_ruleset_sha256 is not None else ('f' * 64),
        'ssh_host_key_sha256': challenge.get('ssh_host_key_sha256'),
        'boundary_kind': boundary_kind,
        'proxmox_mgmt_unreachable_verified': proxmox_mgmt_unreachable_verified,
        'all_mgmt_probes_blocked': all_mgmt_probes_blocked,
        'fixture_attestation': fixture_attestation,
        'live_network_probe_performed': live_network_probe_performed,
        'measured_utc': challenge['issued_utc'] + 2 if measured_utc is None else measured_utc,
        'probe_results': (
            probe_results
            if probe_results is not None
            else [
                {'target_ip': '10.99.0.1', 'protocol': 'tcp', 'port': 8006, 'reachable': False, 'observed_outcome': 'firewall_rejected'},
                {'target_ip': '10.99.0.1', 'protocol': 'tcp', 'port': 22, 'reachable': False, 'observed_outcome': 'dropped_timeout'},
                {'target_ip': '10.99.0.1', 'protocol': 'icmp', 'port': None, 'reachable': False, 'observed_outcome': 'no_route_to_host'},
            ]
        ),
    }
    if overrides:
        claims.update(overrides)
    sig = priv.sign(canonical(claims).encode('utf-8'))
    return {
        'claims': claims,
        'signature_alg': 'ed25519',
        'signature_b64': base64.b64encode(sig).decode('ascii'),
    }


def _create_durable_active_run(job_dir: Path, target_file: Path, *, run_id: str | None = None) -> dict:
    """Create a real durable `state.sqlite` with an active `durable_runs` row (no fake draft run)."""
    job_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    state_path = job_dir / 'state.sqlite'
    target_sha = digest_file(target_file)
    rid = run_id or uuid.uuid4().hex
    ev_store = EvidenceStore(state_path)
    try:
        journal = TaskStore(ev_store)
        doc = {
            'path': str(target_file),
            'goal': 'Stage 6E GUI offline test run',
            'wall_seconds': 3600,
            'configuration': {'configuration': {'target': str(target_file)}},
        }
        journal.create(rid, target_sha, doc, fingerprint(doc), {})
        journal.acquire(rid, {'pid': os.getpid(), 'host': 'offline-test'})
        with journal.lock:
            journal.db.execute("UPDATE durable_runs SET state='running' WHERE id=?", (rid,))
            journal.db.commit()
    finally:
        ev_store.close()
    return {'job_dir': job_dir, 'state_path': state_path, 'run_id': rid, 'target_sha256': target_sha}


def _start_live_mode_linux_worker(
    root: Path,
    target: Path,
    *,
    verifier_pub_pem: str,
    verifier_pub_sha256: str | None = None,
    measurer_pub_sha256: str | None = None,
    perimeter_id: str = 'live-vlan-99',
    proxmox_mgmt_cidr: str = '10.99.0.0/24',
    store_dir: Path | None = None,
    secret_file: Path | None = None,
):
    """Start an offline Linux production Worker in TRUE live mode (`execution_root=None`, `require_live_probe=True`)."""
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if secret_file is None:
        secret_file = root / 'client.key'
        secret_file.write_text(secrets.token_hex(32) + '\n', encoding='utf-8')
        secret_file.chmod(0o600)
    target_sha = digest_file(target)
    sdir = store_dir or (root / 'worker-state')
    store = LabStore(sdir)
    calls = []

    def _fake_runner(argv, *, cwd=None, timeout=30, cancel_event=None, elevated=False):
        calls.append({'argv': list(argv), 'cwd': cwd, 'elevated': bool(elevated)})
        return {
            'exit_code': 0,
            'cancelled_best_effort': False,
            'timed_out': False,
            'stdout': 'stage6e-offline-controlled-ok: ' + ' '.join(argv[:2]),
            'stderr': '',
            'rollback_guaranteed': False,
        }

    net_iso = {
        'expected_network_perimeter_id': perimeter_id,
        'proxmox_mgmt_cidr': proxmox_mgmt_cidr,
    }
    cfg = {
        'root': str(sdir),
        'targets': {target_sha: str(target)},
        'trusted_verifier_public_key_pem': verifier_pub_pem,
        'trusted_verifier_public_key_sha256': verifier_pub_sha256 or public_key_sha256_from_pem(verifier_pub_pem),
        '_guest_privilege_command_runner': _fake_runner,
        'guest_privilege': {
            'schema': GUEST_PRIVILEGE_PROFILE_SCHEMA,
            'enabled': True,
            'host_role': 'trusted_guest_vm',
            'guest_os_family': 'linux',
            'pinned_machine_id': store.machine_id,
            'network_isolation': net_iso,
            'elevation': {'authorized': False},
            # execution_root intentionally None -> require_live_probe=True!
        },
    }
    if measurer_pub_sha256 is not None:
        cfg['trusted_measurer_public_key_sha256'] = measurer_pub_sha256
    tools, registry = linux_static_backend(cfg)
    clients = {
        'operator': {
            'token_file': str(secret_file),
            'realm': 'operator',
            'targets': [target_sha],
            'operations': list(registry.operations),
            'privileges': ['user', 'guest_full'],
        },
    }
    service = LabService(
        store,
        registry,
        {target_sha: target},
        clients,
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
    selection = {
        'label': 'stage6e-offline-linux-lab',
        'profile': str(root / 'profile.json'),
        'binding': {
            'lab_id': lab_id,
            'enrollment_sha256': enrollment_sha,
            'worker': {
                'worker_id': store.worker_id,
                'machine_id': store.machine_id,
                'manifest_sha256': service.manifest,
                'os': 'Linux',
                'architecture': 'x86_64',
            },
        },
    }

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
        service=service,
        store=store,
        tools=tools,
        profile=profile,
        selection=selection,
        lab_id=lab_id,
        enrollment_sha=enrollment_sha,
        secret_file=secret_file,
        calls=calls,
        shutdown=shutdown,
    )


def _generate_ephemeral_loopback_tls_cert(out_dir: Path, common_name: str = '127.0.0.1'):
    """Generate a self-signed ephemeral loopback cert+key PEM inside out_dir (for offline TLS pinning tests only)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now_dt = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now_dt - datetime.timedelta(minutes=5))
        .not_valid_after(now_dt + datetime.timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    cert_der_sha = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    cert_path = out_dir / f'cert-{uuid.uuid4().hex[:6]}.pem'
    key_path = out_dir / f'key-{uuid.uuid4().hex[:6]}.pem'
    cert_path.write_bytes(cert_pem)
    cert_path.chmod(0o600)
    key_path.write_bytes(key_pem)
    key_path.chmod(0o600)
    return cert_path, key_path, cert_der_sha


class Stage6EIsolationVerifierAndUIReadinessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication(['test_stage6e'])

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir='/tmp', prefix='s6e-verif-')
        self.root = Path(self.tmp.name)
        self.target = self.root / 'sample.elf'
        self.target.write_bytes(b'\x7fELF' + b'\x00' * 128)
        self.target_sha = digest_file(self.target)

    def tearDown(self):
        self.tmp.cleanup()

    def test_01_adversarial_measurement_evidence_and_blocked_production_adapter(self):
        """Production adapter fails closed (VerifierBlockedError); verifier core refuses all unmeasured/forged/replayed evidence."""
        prod = ProductionIsolationVerifierAdapter()
        st = prod.readiness_status()
        self.assertFalse(st['operational'])
        self.assertEqual(st['status'], 'BLOCKED_INFRA_UNPROVISIONED')
        self.assertFalse(st['live_probe_capable'])
        self.assertFalse(st['persistent_keypair_created'])

        v_priv, v_pub = generate_verifier_keypair_pem()
        m_priv, m_pub = generate_verifier_keypair_pem()
        other_m_priv, _other_m_pub = generate_verifier_keypair_pem()
        m_pub_sha = public_key_sha256_from_pem(m_pub)
        now_s = int(time.time())
        mid = 'a' * 32
        manifest_sha = 'b' * 64
        ssh_pin = 'SHA256:' + 'K' * 43

        # Verifier core with NO signer configured fails closed on both probe_and_mint_live_receipt & mint!
        no_signer_core = NetworkIsolationVerifierCore(
            verifier_id='stage6e-nosigner',
            trusted_public_key_pem=v_pub,
            expected_public_key_sha256=public_key_sha256_from_pem(v_pub),
            trusted_measurer_public_key_pem=m_pub,
            expected_measurer_public_key_sha256=m_pub_sha,
        )
        chal0 = no_signer_core.issue_challenge(
            guest_machine_id=mid,
            guest_os_family='linux',
            worker_manifest_sha256=manifest_sha,
            network_perimeter_id='vlan-99',
            proxmox_mgmt_cidr='10.99.0.0/24',
            ssh_host_key_sha256=ssh_pin,
            now=now_s,
        )
        with self.assertRaises(VerifierBlockedError) as cm_p1:
            prod.measure(chal0)
        self.assertEqual(cm_p1.exception.code, 'production_verifier_blocked_infra_unprovisioned')
        with self.assertRaises(VerifierBlockedError):
            prod.issue_live_receipt(chal0)
        with self.assertRaises(VerifierBlockedError) as cm_p3:
            prod.provision_production_keypair()
        self.assertEqual(cm_p3.exception.code, 'production_keypair_creation_blocked')

        # Default measurement channel on NetworkIsolationVerifierCore IS ProductionIsolationVerifierAdapter!
        with self.assertRaises(VerifierBlockedError) as cm_chan:
            no_signer_core.probe_and_mint_live_receipt(
                guest_machine_id=mid,
                guest_os_family='linux',
                worker_manifest_sha256=manifest_sha,
                network_perimeter_id='vlan-99',
                proxmox_mgmt_cidr='10.99.0.0/24',
                ssh_host_key_sha256=ssh_pin,
                now=now_s,
            )
        self.assertEqual(cm_chan.exception.code, 'production_verifier_blocked_infra_unprovisioned')

        ev0 = _sign_test_measurement_evidence(m_priv, chal0)
        with self.assertRaises(VerifierBlockedError) as cm_ns:
            no_signer_core.mint_measured_live_receipt(
                challenge=chal0, evidence=ev0, now=now_s + 3,
            )
        self.assertEqual(cm_ns.exception.code, 'verifier_signer_not_configured')

        # Verifier core with pre-pinned measurer key + in-memory test signer
        core = NetworkIsolationVerifierCore(
            verifier_id='stage6e-test-verifier',
            trusted_public_key_pem=v_pub,
            expected_public_key_sha256=public_key_sha256_from_pem(v_pub),
            trusted_measurer_public_key_pem=m_pub,
            expected_measurer_public_key_sha256=m_pub_sha,
            max_ttl_seconds=1800,
            signer_fn=lambda claims: sign_network_isolation_receipt(v_priv, claims),
        )

        def _new_chal(t=now_s):
            return core.issue_challenge(
                guest_machine_id=mid,
                guest_os_family='linux',
                worker_manifest_sha256=manifest_sha,
                network_perimeter_id='vlan-99',
                proxmox_mgmt_cidr='10.99.0.0/24',
                ssh_host_key_sha256=ssh_pin,
                now=t,
            )

        hostile_cases = [
            ('measurement_evidence_missing', None),
            ('untrusted_measurement_source', lambda c: _sign_test_measurement_evidence(m_priv, c, measurement_source='guest_self_report')),
            ('untrusted_measurement_source', lambda c: _sign_test_measurement_evidence(m_priv, c, measurement_source='cli_flag')),
            ('untrusted_measurement_source', lambda c: _sign_test_measurement_evidence(m_priv, c, measurement_source='fixture_mock')),
            ('fixture_evidence_rejected_for_live_receipt', lambda c: _sign_test_measurement_evidence(m_priv, c, fixture_attestation=True)),
            ('live_probe_not_performed', lambda c: _sign_test_measurement_evidence(m_priv, c, live_network_probe_performed=False)),
            ('network_isolation_boundary_invalid', lambda c: _sign_test_measurement_evidence(m_priv, c, boundary_kind='controlled_test_isolated_fixture')),
            ('network_isolation_unverified', lambda c: _sign_test_measurement_evidence(m_priv, c, proxmox_mgmt_unreachable_verified=False)),
            ('network_isolation_unverified', lambda c: _sign_test_measurement_evidence(m_priv, c, all_mgmt_probes_blocked=False)),
            ('measurement_probes_missing', lambda c: _sign_test_measurement_evidence(m_priv, c, probe_results=[])),
            ('proxmox_mgmt_reachable_detected', lambda c: _sign_test_measurement_evidence(m_priv, c, probe_results=[
                {'target_ip': '10.99.0.1', 'protocol': 'tcp', 'port': 8006, 'reachable': True, 'observed_outcome': 'firewall_rejected'},
                {'target_ip': '10.99.0.1', 'protocol': 'tcp', 'port': 22, 'reachable': False, 'observed_outcome': 'dropped_timeout'},
                {'target_ip': '10.99.0.1', 'protocol': 'icmp', 'port': None, 'reachable': False, 'observed_outcome': 'no_route_to_host'},
            ])),
            ('measurement_probe_outside_mgmt_cidr', lambda c: _sign_test_measurement_evidence(m_priv, c, probe_results=[
                {'target_ip': '192.168.1.50', 'protocol': 'tcp', 'port': 8006, 'reachable': False, 'observed_outcome': 'dropped_timeout'},
                {'target_ip': '10.99.0.1', 'protocol': 'tcp', 'port': 22, 'reachable': False, 'observed_outcome': 'dropped_timeout'},
                {'target_ip': '10.99.0.1', 'protocol': 'icmp', 'port': None, 'reachable': False, 'observed_outcome': 'no_route_to_host'},
            ])),
            ('measurement_signature_invalid', lambda c: _sign_test_measurement_evidence(other_m_priv, c)),
            ('measurement_predates_challenge', lambda c: _sign_test_measurement_evidence(m_priv, c, measured_utc=now_s - 60)),
            ('measurement_future_dated', lambda c: _sign_test_measurement_evidence(m_priv, c, measured_utc=now_s + 100)),
            ('measurement_challenge_mismatch', lambda c: _sign_test_measurement_evidence(m_priv, c, overrides={'challenge_nonce': '0' * 32})),
            ('network_isolation_machine_mismatch', lambda c: _sign_test_measurement_evidence(m_priv, c, overrides={'guest_machine_id': 'f' * 32})),
            ('network_isolation_manifest_mismatch', lambda c: _sign_test_measurement_evidence(m_priv, c, overrides={'worker_manifest_sha256': '9' * 64})),
            ('network_isolation_cidr_mismatch', lambda c: _sign_test_measurement_evidence(m_priv, c, overrides={'proxmox_mgmt_cidr': '10.88.0.0/24'})),
        ]
        for expected_code, ev_builder in hostile_cases:
            with self.subTest(expected_code=expected_code):
                c = _new_chal()
                ev = ev_builder(c) if callable(ev_builder) else ev_builder
                with self.assertRaises(PrivilegeDenied) as cm:
                    core.mint_measured_live_receipt(challenge=c, evidence=ev, now=now_s + 5)
                self.assertEqual(cm.exception.code, expected_code)

        # Expired challenge & stale measurement rejected
        c_exp = _new_chal(now_s - 200)
        ev_exp = _sign_test_measurement_evidence(m_priv, c_exp, measured_utc=now_s - 195)
        with self.assertRaises(PrivilegeDenied) as cm_exp:
            core.mint_measured_live_receipt(challenge=c_exp, evidence=ev_exp, now=now_s)
        self.assertEqual(cm_exp.exception.code, 'measurement_challenge_expired')

        # Valid independent measurement succeeds, AND replaying the exact same challenge fails!
        c_ok = _new_chal()
        ev_ok = _sign_test_measurement_evidence(m_priv, c_ok)
        live_receipt = core.mint_measured_live_receipt(
            challenge=c_ok, evidence=ev_ok, ttl_seconds=900, now=now_s + 5,
        )
        ver = core.verify_receipt(
            live_receipt,
            expected_machine_id=mid,
            expected_os_family='linux',
            expected_ssh_host_key_sha256=ssh_pin,
            expected_worker_manifest_sha256=manifest_sha,
            expected_network_perimeter_id='vlan-99',
            expected_proxmox_mgmt_cidr='10.99.0.0/24',
            require_live_probe=True,
            require_measurement_binding=True,
            enforce_replay_protection=True,
            now=now_s + 10,
        )
        self.assertTrue(ver['verified'])
        self.assertEqual(ver['attestation_classification'], ATTESTATION_CLASS_LIVE)
        self.assertTrue(ver['live_eligible'])
        self.assertEqual(ver['receipt_sequence'], 1)

        # Challenge is single-use: attempting to mint again with the same challenge fails closed!
        with self.assertRaises(PrivilegeDenied) as cm_rep:
            core.mint_measured_live_receipt(challenge=c_ok, evidence=ev_ok, now=now_s + 6)
        self.assertIn(cm_rep.exception.code, ('unknown_or_unissued_challenge', 'measurement_challenge_replayed'))

    def test_02_ephemeral_fixture_signer_isolation_and_receipt_tampering(self):
        """EphemeralTestFixtureSigner cannot mint live receipts; all tampered/mismatched/injected-key receipts fail closed."""
        fixture_signer = EphemeralTestFixtureSigner()
        mid = 'c' * 32
        manifest_sha = 'd' * 64
        ssh_pin = 'SHA256:' + 'M' * 43
        now_s = int(time.time())

        for bad_kwargs in (
            {'fixture_attestation': False},
            {'live_network_probe_performed': True},
            {'boundary_kind': 'vlan_firewall_verified'},
        ):
            with self.subTest(bad_kwargs=bad_kwargs):
                with self.assertRaises(PrivilegeDenied) as cm:
                    fixture_signer.sign_fixture_receipt(
                        guest_machine_id=mid, guest_os_family='linux',
                        worker_manifest_sha256=manifest_sha, now=now_s, **bad_kwargs,
                    )
                self.assertEqual(cm.exception.code, 'fixture_signer_cannot_mint_live_receipt')

        fix_rec = fixture_signer.sign_fixture_receipt(
            guest_machine_id=mid,
            guest_os_family='linux',
            ssh_host_key_sha256=ssh_pin,
            worker_manifest_sha256=manifest_sha,
            network_perimeter_id='fixture-vlan-1',
            proxmox_mgmt_cidr='10.99.0.0/24',
            ttl_seconds=600,
            now=now_s,
        )
        core = NetworkIsolationVerifierCore(
            trusted_public_key_pem=fixture_signer.public_key_pem,
            expected_public_key_sha256=fixture_signer.public_key_sha256,
            max_ttl_seconds=1800,
        )
        with self.assertRaises(PrivilegeDenied) as cm_live:
            core.verify_receipt(
                fix_rec, expected_machine_id=mid, expected_os_family='linux',
                expected_ssh_host_key_sha256=ssh_pin, expected_worker_manifest_sha256=manifest_sha,
                expected_network_perimeter_id='fixture-vlan-1', expected_proxmox_mgmt_cidr='10.99.0.0/24',
                require_live_probe=True, now=now_s + 5,
            )
        self.assertEqual(cm_live.exception.code, 'network_isolation_fixture_rejected_in_live_mode')

        ver_fix = core.verify_receipt(
            fix_rec, expected_machine_id=mid, expected_os_family='linux',
            expected_ssh_host_key_sha256=ssh_pin, expected_worker_manifest_sha256=manifest_sha,
            expected_network_perimeter_id='fixture-vlan-1', expected_proxmox_mgmt_cidr='10.99.0.0/24',
            require_live_probe=False, enforce_replay_protection=False, now=now_s + 5,
        )
        self.assertEqual(ver_fix['attestation_classification'], ATTESTATION_CLASS_FIXTURE)
        self.assertFalse(ver_fix['live_eligible'])

        v_priv, v_pub = generate_verifier_keypair_pem()
        m_priv, m_pub = generate_verifier_keypair_pem()
        live_core = NetworkIsolationVerifierCore(
            trusted_public_key_pem=v_pub,
            expected_public_key_sha256=public_key_sha256_from_pem(v_pub),
            trusted_measurer_public_key_pem=m_pub,
            expected_measurer_public_key_sha256=public_key_sha256_from_pem(m_pub),
            max_ttl_seconds=1800,
            signer_fn=lambda c: sign_network_isolation_receipt(v_priv, c),
        )
        chal = live_core.issue_challenge(
            guest_machine_id=mid, guest_os_family='linux', worker_manifest_sha256=manifest_sha,
            network_perimeter_id='live-vlan-1', proxmox_mgmt_cidr='10.99.0.0/24',
            ssh_host_key_sha256=ssh_pin, now=now_s,
        )
        live_rec = live_core.mint_measured_live_receipt(
            challenge=chal, evidence=_sign_test_measurement_evidence(m_priv, chal),
            ttl_seconds=900, now=now_s + 2,
        )

        with self.assertRaises(PrivilegeDenied) as cm_priv:
            NetworkIsolationVerifierCore(trusted_public_key_pem=v_priv)
        self.assertEqual(cm_priv.exception.code, 'private_key_in_public_slot')

        with self.assertRaises(PrivilegeDenied) as cm_pin:
            NetworkIsolationVerifierCore(trusted_public_key_pem=v_pub, expected_public_key_sha256='0' * 64)
        self.assertEqual(cm_pin.exception.code, 'network_isolation_pubkey_pin_mismatch')

        tampered = copy.deepcopy(live_rec)
        tampered['claims']['network_perimeter_id'] = 'evil-vlan'
        with self.assertRaises(PrivilegeDenied) as cm_tamp:
            live_core.verify_receipt(
                tampered, expected_machine_id=mid, expected_os_family='linux',
                expected_worker_manifest_sha256=manifest_sha, require_live_probe=True,
                enforce_replay_protection=False, now=now_s + 5,
            )
        self.assertEqual(cm_tamp.exception.code, 'network_isolation_signature_invalid')

        bad_verify_cases = [
            ('network_isolation_machine_mismatch', {'expected_machine_id': 'e' * 32}),
            ('network_isolation_machine_mismatch', {'expected_machine_id': 'local'}),
            ('network_isolation_os_mismatch', {'expected_os_family': 'windows'}),
            ('network_isolation_manifest_mismatch', {'expected_worker_manifest_sha256': '1' * 64}),
            ('network_isolation_ssh_key_mismatch', {'expected_ssh_host_key_sha256': 'SHA256:' + 'Z' * 43}),
            ('network_isolation_perimeter_mismatch', {'expected_network_perimeter_id': 'other-vlan'}),
            ('network_isolation_cidr_mismatch', {'expected_proxmox_mgmt_cidr': '10.77.0.0/24'}),
            ('network_isolation_expired', {'now': now_s + 1000}),
            ('network_isolation_future_dated', {'now': now_s - 200}),
        ]
        for code, kw in bad_verify_cases:
            with self.subTest(expected_code=code, kw=kw):
                base_kw = {
                    'expected_machine_id': mid,
                    'expected_os_family': 'linux',
                    'expected_ssh_host_key_sha256': ssh_pin,
                    'expected_worker_manifest_sha256': manifest_sha,
                    'expected_network_perimeter_id': 'live-vlan-1',
                    'expected_proxmox_mgmt_cidr': '10.99.0.0/24',
                    'require_live_probe': True,
                    'enforce_replay_protection': False,
                    'now': now_s + 5,
                }
                base_kw.update(kw)
                with self.assertRaises(PrivilegeDenied) as cm_v:
                    live_core.verify_receipt(live_rec, **base_kw)
                self.assertEqual(cm_v.exception.code, code)

    def test_03_replay_toctou_revocation_and_static_manifest_worker_renewal(self):
        """Verifier replay/rollback/revocation controls + real live-mode LabService renewal without manifest churn (F-01)."""
        v_priv, v_pub = generate_verifier_keypair_pem()
        m_priv, m_pub = generate_verifier_keypair_pem()
        w = _start_live_mode_linux_worker(self.root / 'w-s6e', self.target, verifier_pub_pem=v_pub, perimeter_id='live-vlan-99')
        lab = LabTools(w.profile)
        mgr = PrivilegeGrantManager(self.root / 's6e-audit.sqlite')
        try:
            manifest_0 = w.service.manifest
            core = NetworkIsolationVerifierCore(
                verifier_id='stage6e-renewal-verifier',
                trusted_public_key_pem=v_pub,
                expected_public_key_sha256=public_key_sha256_from_pem(v_pub),
                trusted_measurer_public_key_pem=m_pub,
                expected_measurer_public_key_sha256=public_key_sha256_from_pem(m_pub),
                max_ttl_seconds=1800,
                signer_fn=lambda c: sign_network_isolation_receipt(v_priv, c),
            )
            now_s = int(time.time())

            c1 = core.issue_challenge(
                guest_machine_id=w.store.machine_id, guest_os_family='linux',
                worker_manifest_sha256=manifest_0, network_perimeter_id='live-vlan-99',
                proxmox_mgmt_cidr='10.99.0.0/24', now=now_s,
            )
            r1 = core.mint_measured_live_receipt(
                challenge=c1, evidence=_sign_test_measurement_evidence(m_priv, c1),
                ttl_seconds=600, now=now_s + 2,
            )
            # First acceptance with default enforce_replay_protection=True succeeds; exact duplicate install fails!
            core.verify_receipt(
                r1, expected_machine_id=w.store.machine_id, expected_os_family='linux',
                expected_worker_manifest_sha256=manifest_0, expected_network_perimeter_id='live-vlan-99',
                expected_proxmox_mgmt_cidr='10.99.0.0/24', require_live_probe=True, now=now_s + 3,
            )
            with self.assertRaises(PrivilegeDenied) as cm_replay:
                core.verify_receipt(
                    r1, expected_machine_id=w.store.machine_id, expected_os_family='linux',
                    expected_worker_manifest_sha256=manifest_0, expected_network_perimeter_id='live-vlan-99',
                    expected_proxmox_mgmt_cidr='10.99.0.0/24', require_live_probe=True, now=now_s + 4,
                )
            self.assertEqual(cm_replay.exception.code, 'network_isolation_receipt_replayed')

            # Install receipt #1 on live-mode Worker -> static manifest UNCHANGED (F-01)!
            w.tools.update_network_isolation_receipt(r1, expected_network_perimeter_id='live-vlan-99', now=now_s + 4)
            self.assertEqual(w.service.manifest, manifest_0)
            lab.refresh_capabilities()

            gid1 = build_immutable_guest_identity(
                lab_id=w.lab_id, enrollment_sha256=w.enrollment_sha, worker_id=w.store.worker_id,
                machine_id=w.store.machine_id, worker_manifest_sha256=manifest_0,
                guest_os_family='linux', transport_kind='worker_hmac_rpc',
                guest_network_isolation_verified=True, network_isolation_receipt=r1,
                trusted_verifier_public_key_pem=v_pub, expected_network_perimeter_id='live-vlan-99',
                expected_proxmox_mgmt_cidr='10.99.0.0/24',
                expected_verifier_pubkey_sha256=public_key_sha256_from_pem(v_pub),
                require_live_probe=True, now=now_s + 4,
            )
            run_id = uuid.uuid4().hex
            g1 = mgr.issue_lab_full_grant(
                run_id=run_id, target_sha256=self.target_sha, guest_identity=gid1,
                reason='Stage 6E live receipt #1 test', consent_acknowledged=True,
                gesture_source='explicit_gui_operator_gesture', now=now_s + 4,
            )
            mk_ctx = lambda tid: SimpleNamespace(
                master=SimpleNamespace(run_id=run_id, digest=self.target_sha, coordinator=SimpleNamespace(owner={'pid': os.getpid()}, fence=1), check=lambda: None),
                operation_identity={'run': run_id, 'task': tid, 'machine': w.store.machine_id},
            )
            # Multiple operations under the SAME active receipt #1 MUST succeed!
            pkt1 = lab.execute_guest_privileged(
                mk_ctx('s6e/cmd1'), GUEST_OP_COMMAND_EXEC,
                {'shell': 'sh', 'command': 'uname -a', 'working_dir': '', 'timeout_seconds': 15, 'use_guest_elevation': False},
                grant_manager=mgr, grant_id=g1['grant_id'], guest_identity=gid1,
            )
            self.assertEqual(pkt1['receipt']['state'], 'completed')
            pkt1b = lab.execute_guest_privileged(
                mk_ctx('s6e/cmd1b'), GUEST_OP_COMMAND_EXEC,
                {'shell': 'sh', 'command': 'id', 'working_dir': '', 'timeout_seconds': 15, 'use_guest_elevation': False},
                grant_manager=mgr, grant_id=g1['grant_id'], guest_identity=gid1,
            )
            self.assertEqual(pkt1b['receipt']['state'], 'completed')

            # TOCTOU expiry check at controller grant boundary!
            with self.assertRaises(PrivilegeDenied) as cm_toctou:
                mgr.verify_lab_full_grant(
                    g1['grant_id'], run_id=run_id, target_sha256=self.target_sha,
                    guest_identity=gid1, now=now_s + 700,
                )
            self.assertEqual(cm_toctou.exception.code, 'guest_network_isolation_unverified')

            # Renew to receipt #2 -> manifest STILL byte-identical, rollback to older receipt rejected, revocation works!
            c2 = core.issue_challenge(
                guest_machine_id=w.store.machine_id, guest_os_family='linux',
                worker_manifest_sha256=manifest_0, network_perimeter_id='live-vlan-99',
                proxmox_mgmt_cidr='10.99.0.0/24', now=now_s + 10,
            )
            r2 = core.mint_measured_live_receipt(
                challenge=c2, evidence=_sign_test_measurement_evidence(m_priv, c2, measured_utc=now_s + 11),
                ttl_seconds=900, now=now_s + 12,
            )
            self.assertEqual(r2['claims']['receipt_sequence'], 2)
            core.verify_receipt(
                r2, expected_machine_id=w.store.machine_id, expected_os_family='linux',
                expected_worker_manifest_sha256=manifest_0, expected_network_perimeter_id='live-vlan-99',
                expected_proxmox_mgmt_cidr='10.99.0.0/24', require_live_probe=True, now=now_s + 13,
            )
            r_old = copy.deepcopy(r1)
            r_old['claims']['receipt_id'] = uuid.uuid4().hex
            r_old = sign_network_isolation_receipt(v_priv, r_old['claims'])
            with self.assertRaises(PrivilegeDenied) as cm_rb:
                core.verify_receipt(
                    r_old, expected_machine_id=w.store.machine_id, expected_os_family='linux',
                    expected_worker_manifest_sha256=manifest_0, expected_network_perimeter_id='live-vlan-99',
                    expected_proxmox_mgmt_cidr='10.99.0.0/24', require_live_probe=True, now=now_s + 14,
                )
            self.assertEqual(cm_rb.exception.code, 'network_isolation_receipt_rollback')

            core.revoke_receipt(r2['claims']['receipt_id'])
            with self.assertRaises(PrivilegeDenied) as cm_rev:
                core.verify_receipt(
                    r2, expected_machine_id=w.store.machine_id, expected_os_family='linux',
                    expected_worker_manifest_sha256=manifest_0, require_live_probe=True, now=now_s + 14,
                )
            self.assertEqual(cm_rev.exception.code, 'network_isolation_receipt_revoked')

            w.tools.update_network_isolation_receipt(r2, expected_network_perimeter_id='live-vlan-99', now=now_s + 14)
            self.assertEqual(w.service.manifest, manifest_0)
            lab.refresh_capabilities()
            with self.assertRaises(PrivilegeDenied) as cm_oldg:
                lab.execute_guest_privileged(
                    mk_ctx('s6e/stale-g1'), GUEST_OP_COMMAND_EXEC,
                    {'shell': 'sh', 'command': 'id', 'working_dir': '', 'timeout_seconds': 15, 'use_guest_elevation': False},
                    grant_manager=mgr, grant_id=g1['grant_id'], guest_identity=gid1,
                )
            self.assertEqual(cm_oldg.exception.code, 'guest_network_isolation_unverified')
        finally:
            mgr.close()
            lab.close()
            w.shutdown()

    def test_04_gui_goal_dialog_opt_in_trust_root_loading_and_lifecycle(self):
        """GoalDialog -> PrivilegeGrantsPanel.set_lab_context loads pinned PEM+receipt read-only without auto-enabling; distinguishes live vs fixture; resets OFF on new/reopen/resume."""
        v_priv, v_pub = generate_verifier_keypair_pem()
        v_pub_sha = public_key_sha256_from_pem(v_pub)
        m_priv, m_pub = generate_verifier_keypair_pem()
        m_pub_sha = public_key_sha256_from_pem(m_pub)
        w = _start_live_mode_linux_worker(
            self.root / 'w-gui', self.target, verifier_pub_pem=v_pub,
            verifier_pub_sha256=v_pub_sha, measurer_pub_sha256=m_pub_sha, perimeter_id='gui-vlan-55',
        )
        lab = LabTools(w.profile)
        run_info = _create_durable_active_run(self.root / 'job-gui', self.target)
        dlg = GoalDialog()
        try:
            now_s = int(time.time())
            core = NetworkIsolationVerifierCore(
                verifier_id='stage6e-gui-verifier',
                trusted_public_key_pem=v_pub,
                expected_public_key_sha256=v_pub_sha,
                trusted_measurer_public_key_pem=m_pub,
                expected_measurer_public_key_sha256=m_pub_sha,
                signer_fn=lambda c: sign_network_isolation_receipt(v_priv, c),
            )
            chal = core.issue_challenge(
                guest_machine_id=w.store.machine_id, guest_os_family='linux',
                worker_manifest_sha256=w.service.manifest, network_perimeter_id='gui-vlan-55',
                proxmox_mgmt_cidr='10.99.0.0/24', now=now_s,
            )
            live_rec = core.mint_measured_live_receipt(
                challenge=chal, evidence=_sign_test_measurement_evidence(m_priv, chal),
                ttl_seconds=1200, now=now_s + 2,
            )
            w.tools.update_network_isolation_receipt(live_rec, expected_network_perimeter_id='gui-vlan-55', now=now_s + 3)
            lab.refresh_capabilities()

            trust_dir = self.root / 'trust-root'
            trust_dir.mkdir(mode=0o700)
            pem_path = trust_dir / 'verifier.pub.pem'
            pem_path.write_text(v_pub, encoding='utf-8')
            pem_path.chmod(0o600)
            rec_path = trust_dir / 'live-receipt.json'
            rec_path.write_text(json.dumps(live_rec, indent=2), encoding='utf-8')
            rec_path.chmod(0o600)

            dlg.target_edit.setText(str(self.target))
            dlg._set_lab(w.selection, guest_os={'family': 'linux', 'trusted': True, 'os': 'Linux', 'architecture': 'x86_64'})
            dlg.privilege_panel.bind_durable_run(
                job_dir=run_info['job_dir'], state_path=run_info['state_path'],
                run_id=run_info['run_id'], target_sha256=run_info['target_sha256'],
                run_state='running', run_fence=1,
            )
            dlg.attach_lab_client(lab)

            self.assertFalse(dlg.privilege_panel.lab_full_checkbox.isChecked())
            self.assertFalse(dlg.privilege_panel.status_summary()['lab_network_isolation']['verified'])

            loaded = dlg.load_lab_network_isolation_artifacts(
                public_key_path=pem_path,
                receipt_path=rec_path,
                expected_pubkey_sha256=v_pub_sha,
                expected_network_perimeter_id='gui-vlan-55',
                expected_proxmox_mgmt_cidr='10.99.0.0/24',
                now=now_s + 5,
            )
            self.assertTrue(loaded['loaded'])
            self.assertTrue(loaded['verified'])
            self.assertEqual(loaded['attestation_classification'], ATTESTATION_CLASS_LIVE)
            self.assertTrue(loaded['live_eligible'])
            self.assertFalse(dlg.privilege_panel.lab_full_checkbox.isChecked())
            self.assertEqual(dlg.privilege_panel.status_summary()['combination'], 'neither')
            self.assertIn('CANLI BAĞIMSIZ ÖLÇÜM', dlg.privilege_panel.lab_isolation_status_label.text())
            self.assertNotIn('BEGIN PUBLIC KEY', dlg.privilege_panel.lab_isolation_status_label.text())
            self.assertNotIn('BEGIN PRIVATE KEY', dlg.privilege_panel.lab_isolation_status_label.text())

            modal_seen = []

            def _confirm(kind, payload):
                modal_seen.append((kind, payload))
                return {'confirmed': True, 'consent_acknowledged': True, 'reason': 'Stage 6E operator confirmed live receipt'}

            dlg.privilege_panel._confirm_callback = _confirm
            dlg.privilege_panel.lab_full_checkbox.setChecked(True)
            self.assertTrue(dlg.privilege_panel.lab_full_checkbox.isChecked())
            self.assertEqual(len(modal_seen), 1)
            self.assertTrue(any('CANLI BAĞIMSIZ ÖLÇÜM DOĞRULANDI' in line for line in modal_seen[0][1]['summary_lines']))

            pkt = dlg.execute_authorized_lab_guest_action(
                GUEST_OP_COMMAND_EXEC,
                {'shell': 'sh', 'command': 'uname -s', 'working_dir': '', 'timeout_seconds': 15, 'use_guest_elevation': False},
                task_id='s6e-gui/cmd1',
            )
            self.assertEqual(pkt['receipt']['state'], 'completed')
            self.assertEqual(len(w.calls), 1)

            req = dlg.submit_engineer_dev_request(
                proposed_feature_or_fix='Add helper',
                reason='Stage 6E separate per-action approval check',
                intended_workspace=str(self.root / 'iso-ws'),
                proposed_files=['app/helper.py'],
                scope_summary='Offline check only',
            )
            self.assertEqual(req['status'], 'pending_operator')
            self.assertFalse(dlg.privilege_panel.self_dev_checkbox.isChecked())
            self.assertFalse(dlg.privilege_panel.dev_request_container.isHidden())

            dlg.clear_lab_network_isolation_artifacts()
            self.assertFalse(dlg.privilege_panel.lab_full_checkbox.isChecked())
            self.assertFalse(dlg.privilege_panel.status_summary()['lab_network_isolation']['verified'])

            # Reloading the SAME active non-revoked receipt via UI button click succeeds!
            dlg.privilege_panel.lab_verifier_pubkey_edit.setText(str(pem_path))
            dlg.privilege_panel.lab_verifier_pubkey_pin_edit.setText(v_pub_sha)
            dlg.privilege_panel.lab_isolation_receipt_edit.setText(str(rec_path))
            dlg.privilege_panel.lab_perimeter_id_edit.setText('gui-vlan-55')
            dlg.privilege_panel.lab_mgmt_cidr_edit.setText('10.99.0.0/24')
            dlg.privilege_panel.lab_isolation_load_button.click()
            self.assertTrue(dlg.privilege_panel.status_summary()['lab_network_isolation']['verified'])
            self.assertFalse(dlg.privilege_panel.lab_full_checkbox.isChecked())

            dlg.privilege_panel.lab_full_checkbox.setChecked(True)
            self.assertTrue(dlg.privilege_panel.lab_full_checkbox.isChecked())

            dlg.privilege_panel.load_reopened_run(
                run_info['state_path'], run_info['run_id'],
                target_sha256=run_info['target_sha256'], run_state='paused',
            )
            self.assertFalse(dlg.privilege_panel.lab_full_checkbox.isChecked())
            self.assertFalse(dlg.privilege_panel.status_summary()['lab_network_isolation']['verified'])

            dlg.privilege_panel.bind_durable_run(
                job_dir=run_info['job_dir'], state_path=run_info['state_path'],
                run_id=run_info['run_id'], target_sha256=run_info['target_sha256'],
                run_state='running', run_fence=2,
            )
            self.assertFalse(dlg.privilege_panel.lab_full_checkbox.isChecked())

            dlg.new()
            self.assertFalse(dlg.privilege_panel.lab_full_checkbox.isChecked())
            self.assertFalse(dlg.privilege_panel.status_summary()['lab_network_isolation']['verified'])

            # Explicit distinction: offline test mode (require_live_probe=False) marks fixture receipt clearly as TEST FIXTURE!
            dlg.detach_lab_client()
            fix_signer = EphemeralTestFixtureSigner()
            fix_pem = trust_dir / 'fixture.pub.pem'
            fix_pem.write_text(fix_signer.public_key_pem, encoding='utf-8')
            fix_pem.chmod(0o600)
            fix_rec = fix_signer.sign_fixture_receipt(
                guest_machine_id=w.store.machine_id, guest_os_family='linux',
                worker_manifest_sha256=w.service.manifest, network_perimeter_id='fix-vlan-1',
                proxmox_mgmt_cidr='10.99.0.0/24', now=now_s,
            )
            fix_rec_path = trust_dir / 'fixture-receipt.json'
            fix_rec_path.write_text(json.dumps(fix_rec), encoding='utf-8')
            fix_rec_path.chmod(0o600)

            dlg._set_lab(w.selection, guest_os={'family': 'linux', 'trusted': True, 'os': 'Linux', 'architecture': 'x86_64'})
            # Default live mode REJECTS fixture receipt even when pins are supplied!
            rej_fix = dlg.load_lab_network_isolation_artifacts(
                public_key_path=fix_pem, receipt_path=fix_rec_path,
                expected_pubkey_sha256=fix_signer.public_key_sha256,
                expected_network_perimeter_id='fix-vlan-1',
                expected_proxmox_mgmt_cidr='10.99.0.0/24',
                now=now_s + 2,
            )
            self.assertFalse(rej_fix['verified'])
            self.assertEqual(rej_fix['code'], 'network_isolation_fixture_rejected_in_live_mode')

            ok_fix = dlg.load_lab_network_isolation_artifacts(
                public_key_path=fix_pem, receipt_path=fix_rec_path, require_live_probe=False, now=now_s + 2,
            )
            self.assertTrue(ok_fix['verified'])
            self.assertEqual(ok_fix['attestation_classification'], ATTESTATION_CLASS_FIXTURE)
            self.assertFalse(ok_fix['live_eligible'])
            self.assertIn('YALNIZ TEST FİXTURE', dlg.privilege_panel.lab_isolation_status_label.text())
            self.assertFalse(dlg.privilege_panel.lab_full_checkbox.isChecked())
        finally:
            dlg.privilege_panel.close_resources()
            dlg.close()
            lab.close()
            w.shutdown()

    def test_05_gui_negative_hostile_files_crypto_and_no_secret_disclosure(self):
        """GUI loader rejects symlinks, bad permissions, oversize, private key in pub slot, pin/schema/identity/CIDR mismatches, and leaks zero secrets."""
        v_priv, v_pub = generate_verifier_keypair_pem()
        v_pub_sha = public_key_sha256_from_pem(v_pub)
        other_priv, _other_pub = generate_verifier_keypair_pem()
        m_priv, m_pub = generate_verifier_keypair_pem()
        m_pub_sha = public_key_sha256_from_pem(m_pub)
        now_s = int(time.time())
        w = _start_live_mode_linux_worker(self.root / 'w-neg', self.target, verifier_pub_pem=v_pub, perimeter_id='neg-vlan-1')
        dlg = GoalDialog()
        try:
            core = NetworkIsolationVerifierCore(
                verifier_id='stage6e-neg-verifier',
                trusted_public_key_pem=v_pub,
                expected_public_key_sha256=v_pub_sha,
                trusted_measurer_public_key_pem=m_pub,
                expected_measurer_public_key_sha256=m_pub_sha,
                signer_fn=lambda c: sign_network_isolation_receipt(v_priv, c),
            )
            chal = core.issue_challenge(
                guest_machine_id=w.store.machine_id, guest_os_family='linux',
                worker_manifest_sha256=w.service.manifest, network_perimeter_id='neg-vlan-1',
                proxmox_mgmt_cidr='10.99.0.0/24', now=now_s,
            )
            good_rec = core.mint_measured_live_receipt(
                challenge=chal, evidence=_sign_test_measurement_evidence(m_priv, chal),
                ttl_seconds=900, now=now_s + 2,
            )

            d = self.root / 'hostile'
            d.mkdir(mode=0o700)
            good_pem = d / 'good.pub.pem'
            good_pem.write_text(v_pub, encoding='utf-8')
            good_pem.chmod(0o600)
            good_rec_p = d / 'good.json'
            good_rec_p.write_text(json.dumps(good_rec), encoding='utf-8')
            good_rec_p.chmod(0o600)

            r_nolab = dlg.load_lab_network_isolation_artifacts(
                public_key_path=good_pem, receipt_path=good_rec_p,
                expected_pubkey_sha256=v_pub_sha, expected_network_perimeter_id='neg-vlan-1',
                expected_proxmox_mgmt_cidr='10.99.0.0/24', now=now_s + 3,
            )
            self.assertFalse(r_nolab['verified'])
            self.assertEqual(r_nolab['code'], 'no_selected_lab')

            dlg._set_lab(w.selection, guest_os={'family': 'linux', 'trusted': True, 'os': 'Linux', 'architecture': 'x86_64'})

            sym_pem = d / 'sym.pub.pem'
            sym_pem.symlink_to(good_pem)
            sym_rec = d / 'sym.json'
            sym_rec.symlink_to(good_rec_p)
            sym_dir = self.root / 'sym-parent'
            sym_dir.symlink_to(d)

            perm_pem = d / 'world_read.pub.pem'
            perm_pem.write_text(v_pub, encoding='utf-8')
            perm_pem.chmod(0o644)

            perm_rec = d / 'world_write.json'
            perm_rec.write_text(json.dumps(good_rec), encoding='utf-8')
            perm_rec.chmod(0o666)

            big_pem = d / 'big.pub.pem'
            big_pem.write_text('A' * 9000, encoding='utf-8')
            big_pem.chmod(0o600)

            big_rec = d / 'big.json'
            big_rec.write_text('{"x":"' + ('B' * 34000) + '"}', encoding='utf-8')
            big_rec.chmod(0o600)

            priv_in_pub = d / 'priv_accident.pem'
            priv_in_pub.write_text(v_priv, encoding='utf-8')
            priv_in_pub.chmod(0o600)

            bad_schema_rec = d / 'bad_schema.json'
            bad_doc = copy.deepcopy(good_rec)
            bad_doc['claims']['schema'] = 'rea.network-isolation-receipt/99'
            bad_schema_rec.write_text(json.dumps(bad_doc), encoding='utf-8')
            bad_schema_rec.chmod(0o600)

            secret_rec = d / 'secret_leak.json'
            sec_doc = copy.deepcopy(good_rec)
            sec_doc['claims']['note'] = 'PVEAPIToken=root@pam!leak=deadbeef-secret-token sk-antigravitysecret123456'
            secret_rec.write_text(json.dumps(sec_doc), encoding='utf-8')
            secret_rec.chmod(0o600)

            self_signed_rec = d / 'self_signed.json'
            ss_doc = sign_network_isolation_receipt(other_priv, copy.deepcopy(good_rec['claims']))
            self_signed_rec.write_text(json.dumps(ss_doc), encoding='utf-8')
            self_signed_rec.chmod(0o600)

            expired_rec = d / 'expired.json'
            exp_claims = copy.deepcopy(good_rec['claims'])
            exp_claims['issued_utc'] = now_s - 3600
            exp_claims['expires_utc'] = now_s - 60
            expired_rec.write_text(json.dumps(sign_network_isolation_receipt(v_priv, exp_claims)), encoding='utf-8')
            expired_rec.chmod(0o600)

            wrong_machine_rec = d / 'wrong_mid.json'
            wm_claims = copy.deepcopy(good_rec['claims'])
            wm_claims['guest_machine_id'] = 'f' * 32
            wrong_machine_rec.write_text(json.dumps(sign_network_isolation_receipt(v_priv, wm_claims)), encoding='utf-8')
            wrong_machine_rec.chmod(0o600)

            wrong_manifest_rec = d / 'wrong_manifest.json'
            wman_claims = copy.deepcopy(good_rec['claims'])
            wman_claims['worker_manifest_sha256'] = '9' * 64
            wrong_manifest_rec.write_text(json.dumps(sign_network_isolation_receipt(v_priv, wman_claims)), encoding='utf-8')
            wrong_manifest_rec.chmod(0o600)

            base_pins = {
                'expected_pubkey_sha256': v_pub_sha,
                'expected_network_perimeter_id': 'neg-vlan-1',
                'expected_proxmox_mgmt_cidr': '10.99.0.0/24',
            }
            cases = [
                ('symlink_escape', {**base_pins, 'public_key_path': sym_pem, 'receipt_path': good_rec_p}),
                ('symlink_escape', {**base_pins, 'public_key_path': sym_dir / 'good.pub.pem', 'receipt_path': good_rec_p}),
                ('symlink_escape', {**base_pins, 'public_key_path': good_pem, 'receipt_path': sym_rec}),
                ('path_traversal', {**base_pins, 'public_key_path': str(d) + '/../hostile/good.pub.pem', 'receipt_path': good_rec_p}),
                ('invalid_path', {**base_pins, 'public_key_path': 'relative/good.pub.pem', 'receipt_path': good_rec_p}),
                ('unsafe_verifier_key_file', {**base_pins, 'public_key_path': perm_pem, 'receipt_path': good_rec_p}),
                ('unsafe_receipt_file', {**base_pins, 'public_key_path': good_pem, 'receipt_path': perm_rec}),
                ('verifier_key_file_size_invalid', {**base_pins, 'public_key_path': big_pem, 'receipt_path': good_rec_p}),
                ('receipt_file_size_invalid', {**base_pins, 'public_key_path': good_pem, 'receipt_path': big_rec}),
                ('private_key_in_public_slot', {**base_pins, 'public_key_path': priv_in_pub, 'receipt_path': good_rec_p}),
                ('network_isolation_pubkey_pin_mismatch', {**base_pins, 'public_key_path': good_pem, 'receipt_path': good_rec_p, 'expected_pubkey_sha256': '0' * 64}),
                ('network_isolation_receipt_invalid', {**base_pins, 'public_key_path': good_pem, 'receipt_path': bad_schema_rec}),
                ('receipt_contains_secret', {**base_pins, 'public_key_path': good_pem, 'receipt_path': secret_rec}),
                ('network_isolation_signature_invalid', {**base_pins, 'public_key_path': good_pem, 'receipt_path': self_signed_rec}),
                ('network_isolation_expired', {**base_pins, 'public_key_path': good_pem, 'receipt_path': expired_rec}),
                ('network_isolation_machine_mismatch', {**base_pins, 'public_key_path': good_pem, 'receipt_path': wrong_machine_rec}),
                ('network_isolation_manifest_mismatch', {**base_pins, 'public_key_path': good_pem, 'receipt_path': wrong_manifest_rec}),
                ('network_isolation_perimeter_mismatch', {**base_pins, 'public_key_path': good_pem, 'receipt_path': good_rec_p, 'expected_network_perimeter_id': 'wrong-vlan'}),
                ('network_isolation_cidr_mismatch', {**base_pins, 'public_key_path': good_pem, 'receipt_path': good_rec_p, 'expected_proxmox_mgmt_cidr': '10.44.0.0/24'}),
            ]
            for expected_code, kw in cases:
                with self.subTest(expected_code=expected_code, kw={k: str(v) for k, v in kw.items()}):
                    res = dlg.load_lab_network_isolation_artifacts(now=now_s + 5, **kw)
                    self.assertFalse(res['verified'])
                    self.assertEqual(res['code'], expected_code)
                    self.assertFalse(dlg.privilege_panel.lab_full_checkbox.isChecked())
                    self.assertFalse(dlg.privilege_panel.status_summary()['lab_network_isolation']['verified'])
                    combined_ui = (
                        dlg.privilege_panel.lab_isolation_status_label.text()
                        + '\n'
                        + dlg.privilege_panel.audit_status_label.text()
                        + '\n'
                        + json.dumps(dlg.privilege_panel.status_summary())
                    )
                    for secret_tok in ('BEGIN PRIVATE KEY', 'deadbeef-secret-token', 'sk-antigravitysecret123456'):
                        self.assertNotIn(secret_tok, combined_ui)
        finally:
            dlg.privilege_panel.close_resources()
            dlg.close()
            w.shutdown()

    def test_06_trusted_guest_worker_offline_readiness_validator_and_exemplars(self):
        """Offline trusted guest Worker readiness validator accepts secret-free Linux/Windows exemplars and rejects VM116 legacy SSH, VM114, bad TLS/CIDR/secrets, and execution_root."""
        for fam in ('linux', 'windows'):
            with self.subTest(family=fam):
                ex = build_trusted_guest_worker_exemplar(fam)
                self.assertEqual(ex['guest_os_family'], fam)
                self.assertTrue(ex['enrollment']['exemplar_only'])
                self.assertFalse(ex['enrollment']['deployed'])
                self.assertFalse(ex['enrollment']['target_vm_guard']['rollback_guaranteed'])
                self.assertIsNone(ex['server_config']['guest_privilege']['execution_root'])
                self.assertTrue(ex['server_config']['receipt_renewal_policy']['static_manifest_invariant'])
                self.assertEqual(ex['server_config']['revocation_and_audit_policy']['durable_sqlite_synchronous'], 'FULL')
                self.assertFalse(ex['server_config']['revocation_and_audit_policy']['rollback_guaranteed'])
                self.assertEqual(len(ex['required_operator_approvals']), len(REQUIRED_FUTURE_OPERATOR_APPROVALS))
                for appr in ex['required_operator_approvals']:
                    self.assertTrue(appr['requires_explicit_operator_approval'])
                    self.assertFalse(appr['snapshot_or_rollback_promised'])

        with self.assertRaises(PrivilegeDenied) as cm_leg:
            validate_trusted_guest_worker_enrollment({'schema': PERMANENT_SCHEMA, 'worker_id': '1' * 32})
        self.assertEqual(cm_leg.exception.code, 'legacy_ssh_profile_not_trusted_worker')

        base_enr = build_trusted_guest_worker_exemplar('linux')['enrollment']
        base_srv = build_trusted_guest_worker_exemplar('windows')['server_config']

        # Protected VM114 & VM116 permanently refused (no bypass parameter exists!)
        for bad_vmid in (114, 116):
            vm = copy.deepcopy(base_enr)
            vm['target_vm_guard']['vmid'] = bad_vmid
            with self.assertRaises(PrivilegeDenied) as cm_vm:
                validate_trusted_guest_worker_enrollment(vm)
            self.assertEqual(cm_vm.exception.code, 'protected_vm_forbidden')

        bad_ep_cidr = copy.deepcopy(base_enr)
        bad_ep_cidr['endpoint'] = 'https://10.10.0.55:8443/rpc'
        with self.assertRaises(PrivilegeDenied) as cm_epc:
            validate_trusted_guest_worker_enrollment(bad_ep_cidr)
        self.assertEqual(cm_epc.exception.code, 'worker_endpoint_in_proxmox_mgmt_cidr')

        for bad_ep in ('http://10.99.20.14:8443/rpc', 'unix:/tmp/w.sock', 'https://127.0.0.1:8443/rpc'):
            be = copy.deepcopy(base_enr)
            be['endpoint'] = bad_ep
            with self.assertRaises(PrivilegeDenied) as cm_ep:
                validate_trusted_guest_worker_enrollment(be)
            self.assertEqual(cm_ep.exception.code, 'invalid_worker_endpoint')

        bad_rb = copy.deepcopy(base_enr)
        bad_rb['target_vm_guard']['rollback_guaranteed'] = True
        with self.assertRaises(PrivilegeDenied) as cm_rb:
            validate_trusted_guest_worker_enrollment(bad_rb)
        self.assertEqual(cm_rb.exception.code, 'invalid_rollback_claim')

        bad_sec = copy.deepcopy(base_enr)
        bad_sec['hmac_auth']['hmac_secret'] = 'deadbeef'
        with self.assertRaises(PrivilegeDenied) as cm_sec:
            validate_trusted_guest_worker_enrollment(bad_sec)
        self.assertEqual(cm_sec.exception.code, 'secret_in_worker_config')

        bad_er = copy.deepcopy(base_srv)
        bad_er['guest_privilege']['execution_root'] = r'C:\Temp\sandbox'
        with self.assertRaises(PrivilegeDenied) as cm_er:
            validate_trusted_guest_worker_server_config(bad_er)
        self.assertEqual(cm_er.exception.code, 'execution_root_forbidden_in_live_server_config')

        bad_hr = copy.deepcopy(base_srv)
        bad_hr['guest_privilege']['host_role'] = 'proxmox_host'
        with self.assertRaises(PrivilegeDenied) as cm_hr:
            validate_trusted_guest_worker_server_config(bad_hr)
        self.assertEqual(cm_hr.exception.code, 'untrusted_host_role')

        bad_vk = copy.deepcopy(base_srv)
        bad_vk['guest_privilege']['trusted_verifier_public_key_pem'] = 'not-allowed-here'
        with self.assertRaises(PrivilegeDenied) as cm_vk:
            validate_trusted_guest_worker_server_config(bad_vk)
        self.assertEqual(cm_vk.exception.code, 'verifier_key_inside_untrusted_profile')

    # =========================================================================
    # STAGE 6E-R1 ADVERSARIAL REMEDIATION TESTS (ARGON FINDINGS S6E-F01..F07)
    # =========================================================================

    def test_07_s6e_f01_forged_live_flags_rejected_across_all_paths(self):
        """S6E-F01: Forged self-reported live receipts (cli_flag/guest_self_report/missing nonce/evidence/sequence/TTL 86000s) fail closed everywhere."""
        v_priv, v_pub = generate_verifier_keypair_pem()
        v_pub_sha = public_key_sha256_from_pem(v_pub)
        m_priv, m_pub = generate_verifier_keypair_pem()
        m_pub_sha = public_key_sha256_from_pem(m_pub)
        mid = 'a' * 32
        manifest_sha = 'b' * 64
        now_s = int(time.time())

        def _base_live_claims(**over):
            c = {
                'schema': NETWORK_ISOLATION_RECEIPT_SCHEMA,
                'receipt_id': uuid.uuid4().hex,
                'verifier_id': 'forged-verifier',
                'guest_machine_id': mid,
                'guest_os_family': 'linux',
                'ssh_host_key_sha256': None,
                'worker_manifest_sha256': manifest_sha,
                'network_perimeter_id': 'live-vlan-99',
                'proxmox_mgmt_cidr': '10.99.0.0/24',
                'proxmox_mgmt_unreachable_verified': True,
                'boundary_kind': 'vlan_firewall_verified',
                'issued_utc': now_s - 5,
                'expires_utc': now_s + 1800,
                'fixture_attestation': False,
                'live_network_probe_performed': True,
                'challenge_nonce': secrets.token_hex(16),
                'measurement_evidence_sha256': secrets.token_hex(32),
                'measurer_public_key_sha256': m_pub_sha,
                'measurement_source': 'hypervisor_firewall_and_drop_probe',
                'measured_utc': now_s - 6,
                'receipt_sequence': 1,
            }
            c.update(over)
            return c

        # Argon S6E-F01 exact PoCs:
        forged_cases = [
            ('cli_flag_source', {'measurement_source': 'cli_flag'}, 'untrusted_measurement_source'),
            ('guest_self_report_source', {'measurement_source': 'guest_self_report'}, 'untrusted_measurement_source'),
            ('missing_challenge_nonce', {'challenge_nonce': None}, 'network_isolation_measurement_binding_missing'),
            ('missing_evidence_sha256', {'measurement_evidence_sha256': None}, 'network_isolation_measurement_binding_missing'),
            ('missing_measurer_pubkey_sha', {'measurer_public_key_sha256': None}, 'network_isolation_measurement_binding_missing'),
            ('missing_measured_utc', {'measured_utc': None}, 'measurement_stale'),
            ('stale_measured_utc', {'measured_utc': now_s - 600}, 'measurement_stale'),
            ('zero_receipt_sequence', {'receipt_sequence': 0}, 'network_isolation_sequence_invalid'),
            ('missing_receipt_sequence', {'receipt_sequence': None}, 'network_isolation_sequence_invalid'),
            ('ttl_86000s_exceeds_3600s', {'issued_utc': now_s - 10, 'expires_utc': now_s + 86000}, 'network_isolation_ttl_invalid'),
        ]
        for label, overrides, expected_code in forged_cases:
            with self.subTest(case=label):
                forged_claims = _base_live_claims(**overrides)
                forged_rec = sign_network_isolation_receipt(v_priv, forged_claims)
                # 1. classify_receipt_attestation NEVER returns independently_measured_live!
                cls_res = classify_receipt_attestation(forged_rec)
                self.assertEqual(cls_res['classification'], ATTESTATION_CLASS_UNVERIFIED)
                self.assertFalse(cls_res['live_eligible'])
                # 2. verify_network_isolation_receipt fails closed!
                with self.assertRaises(PrivilegeDenied) as cm_v:
                    verify_network_isolation_receipt(
                        forged_rec, trusted_public_key_pem=v_pub, expected_machine_id=mid,
                        expected_os_family='linux', expected_worker_manifest_sha256=manifest_sha,
                        expected_network_perimeter_id='live-vlan-99', expected_proxmox_mgmt_cidr='10.99.0.0/24',
                        expected_public_key_sha256=v_pub_sha, expected_measurer_public_key_sha256=m_pub_sha,
                        require_live_probe=True, now=now_s,
                    )
                self.assertEqual(cm_v.exception.code, expected_code)
                # 3. NetworkIsolationVerifierCore fails closed!
                core = NetworkIsolationVerifierCore(
                    trusted_public_key_pem=v_pub, expected_public_key_sha256=v_pub_sha,
                    expected_measurer_public_key_sha256=m_pub_sha,
                )
                with self.assertRaises(PrivilegeDenied) as cm_c:
                    core.verify_receipt(
                        forged_rec, expected_machine_id=mid, expected_os_family='linux',
                        expected_worker_manifest_sha256=manifest_sha,
                        expected_network_perimeter_id='live-vlan-99', expected_proxmox_mgmt_cidr='10.99.0.0/24',
                        require_live_probe=True, now=now_s,
                    )
                self.assertEqual(cm_c.exception.code, expected_code)

        # Unpinned sensor key CANNOT mint live receipts even with a signer configured!
        no_sensor_core = NetworkIsolationVerifierCore(
            trusted_public_key_pem=v_pub,
            expected_public_key_sha256=v_pub_sha,
            signer_fn=lambda c: sign_network_isolation_receipt(v_priv, c),
        )
        ch = no_sensor_core.issue_challenge(
            guest_machine_id=mid, guest_os_family='linux', worker_manifest_sha256=manifest_sha,
            network_perimeter_id='live-vlan-99', proxmox_mgmt_cidr='10.99.0.0/24', now=now_s,
        )
        with self.assertRaises(PrivilegeDenied) as cm_nosensor:
            no_sensor_core.mint_measured_live_receipt(
                challenge=ch, evidence=_sign_test_measurement_evidence(m_priv, ch), now=now_s + 2,
            )
        self.assertEqual(cm_nosensor.exception.code, 'measurer_pubkey_missing')

    def test_08_s6e_f02_worker_pins_immutable_and_enforced_at_every_site(self):
        """S6E-F02: Worker rejects startup pubkey pin mismatch, preserves perimeter/CIDR pins on receipt-free startup, and blocks runtime overwrite."""
        v_priv, v_pub = generate_verifier_keypair_pem()
        v_pub_sha = public_key_sha256_from_pem(v_pub)
        rogue_priv, rogue_pub = generate_verifier_keypair_pem()
        m_priv, m_pub = generate_verifier_keypair_pem()
        m_pub_sha = public_key_sha256_from_pem(m_pub)
        now_s = int(time.time())

        # 1. Startup rejects mismatched trusted_verifier_public_key_sha256!
        with self.assertRaises(PrivilegeDenied) as cm_pin:
            validate_guest_privilege_config(
                {
                    'schema': GUEST_PRIVILEGE_PROFILE_SCHEMA, 'enabled': True,
                    'host_role': 'trusted_guest_vm', 'guest_os_family': 'linux',
                    'pinned_machine_id': 'a' * 32,
                    'network_isolation': {'expected_network_perimeter_id': 'vlan-99', 'proxmox_mgmt_cidr': '10.99.0.0/24'},
                    'elevation': {'authorized': False},
                },
                expected_os_family='linux',
                trusted_verifier_public_key_pem=v_pub,
                expected_verifier_pubkey_sha256='0' * 64,
            )
        self.assertEqual(cm_pin.exception.code, 'network_isolation_pubkey_pin_mismatch')

        # 2. Receipt-free live-mode startup persists immutable verifier SHA, measurer SHA, perimeter & CIDR pins!
        w = _start_live_mode_linux_worker(
            self.root / 'w-f02', self.target,
            verifier_pub_pem=v_pub, verifier_pub_sha256=v_pub_sha,
            measurer_pub_sha256=m_pub_sha,
            perimeter_id='vlan-99', proxmox_mgmt_cidr='10.99.0.0/24',
        )
        try:
            manifest_0 = w.service.manifest
            ident = w.tools.native_identity
            self.assertEqual(ident['pinned_verifier_pubkey_sha256'], v_pub_sha)
            self.assertEqual(ident['pinned_measurer_pubkey_sha256'], m_pub_sha)
            self.assertEqual(ident['pinned_network_perimeter_id'], 'vlan-99')
            self.assertEqual(ident['pinned_proxmox_mgmt_cidr'], '10.99.0.0/24')

            # Argon S6E-F02 exact PoC: attempting to overwrite trusted key or perimeter at runtime MUST fail closed!
            core_evil = NetworkIsolationVerifierCore(
                trusted_public_key_pem=rogue_pub, expected_public_key_sha256=public_key_sha256_from_pem(rogue_pub),
                trusted_measurer_public_key_pem=m_pub, expected_measurer_public_key_sha256=m_pub_sha,
                signer_fn=lambda c: sign_network_isolation_receipt(rogue_priv, c),
            )
            ch_evil = core_evil.issue_challenge(
                guest_machine_id=w.store.machine_id, guest_os_family='linux',
                worker_manifest_sha256=manifest_0, network_perimeter_id='evil-vlan',
                proxmox_mgmt_cidr='10.77.0.0/24', now=now_s,
            )
            ev_evil = _sign_test_measurement_evidence(
                m_priv, ch_evil, proxmox_mgmt_endpoints=['10.77.0.1'],
                probe_results=[
                    {'target_ip': '10.77.0.1', 'protocol': 'tcp', 'port': 8006, 'reachable': False, 'observed_outcome': 'firewall_rejected'},
                    {'target_ip': '10.77.0.1', 'protocol': 'tcp', 'port': 22, 'reachable': False, 'observed_outcome': 'dropped_timeout'},
                    {'target_ip': '10.77.0.1', 'protocol': 'icmp', 'port': None, 'reachable': False, 'observed_outcome': 'no_route_to_host'},
                ],
            )
            rec_evil = core_evil.mint_measured_live_receipt(challenge=ch_evil, evidence=ev_evil, now=now_s + 2)

            with self.assertRaises(PrivilegeDenied) as cm_ow_key:
                w.tools.update_network_isolation_receipt(rec_evil, trusted_verifier_public_key_pem=rogue_pub, now=now_s + 3)
            self.assertEqual(cm_ow_key.exception.code, 'trust_root_overwrite_forbidden')

            with self.assertRaises(PrivilegeDenied) as cm_ow_perim:
                w.tools.update_network_isolation_receipt(rec_evil, expected_network_perimeter_id='evil-vlan', now=now_s + 3)
            self.assertEqual(cm_ow_perim.exception.code, 'perimeter_pin_overwrite_forbidden')

            with self.assertRaises(PrivilegeDenied) as cm_ow_cidr:
                w.tools.update_network_isolation_receipt(rec_evil, expected_proxmox_mgmt_cidr='10.77.0.0/24', now=now_s + 3)
            self.assertEqual(cm_ow_cidr.exception.code, 'cidr_pin_overwrite_forbidden')

            # Even a receipt signed by the REAL verifier key for a WRONG CIDR MUST be rejected by Worker's pinned CIDR!
            core_real = NetworkIsolationVerifierCore(
                trusted_public_key_pem=v_pub, expected_public_key_sha256=v_pub_sha,
                trusted_measurer_public_key_pem=m_pub, expected_measurer_public_key_sha256=m_pub_sha,
                signer_fn=lambda c: sign_network_isolation_receipt(v_priv, c),
            )
            ch_wrong_cidr = core_real.issue_challenge(
                guest_machine_id=w.store.machine_id, guest_os_family='linux',
                worker_manifest_sha256=manifest_0, network_perimeter_id='vlan-99',
                proxmox_mgmt_cidr='10.88.0.0/24', now=now_s,
            )
            ev_wrong_cidr = _sign_test_measurement_evidence(
                m_priv, ch_wrong_cidr, proxmox_mgmt_endpoints=['10.88.0.1'],
                probe_results=[
                    {'target_ip': '10.88.0.1', 'protocol': 'tcp', 'port': 8006, 'reachable': False, 'observed_outcome': 'firewall_rejected'},
                    {'target_ip': '10.88.0.1', 'protocol': 'tcp', 'port': 22, 'reachable': False, 'observed_outcome': 'dropped_timeout'},
                    {'target_ip': '10.88.0.1', 'protocol': 'icmp', 'port': None, 'reachable': False, 'observed_outcome': 'no_route_to_host'},
                ],
            )
            rec_wrong_cidr = core_real.mint_measured_live_receipt(challenge=ch_wrong_cidr, evidence=ev_wrong_cidr, now=now_s + 2)
            with self.assertRaises(PrivilegeDenied) as cm_wc:
                w.tools.update_network_isolation_receipt(rec_wrong_cidr, now=now_s + 3)
            self.assertEqual(cm_wc.exception.code, 'network_isolation_cidr_mismatch')
            self.assertFalse(w.tools.network_isolation_verified)
            self.assertEqual(w.service.manifest, manifest_0)
        finally:
            w.shutdown()

    def test_09_s6e_f03_gui_and_file_loader_block_tofu_self_pinning(self):
        """S6E-F03: verify_isolation_trust_files and GUI require independent pins in live mode and reject rogue PEM+receipt conflicting with Worker capabilities."""
        v_priv, v_pub = generate_verifier_keypair_pem()
        v_pub_sha = public_key_sha256_from_pem(v_pub)
        rogue_priv, rogue_pub = generate_verifier_keypair_pem()
        rogue_pub_sha = public_key_sha256_from_pem(rogue_pub)
        m_priv, m_pub = generate_verifier_keypair_pem()
        m_pub_sha = public_key_sha256_from_pem(m_pub)
        now_s = int(time.time())

        w = _start_live_mode_linux_worker(
            self.root / 'w-f03', self.target,
            verifier_pub_pem=v_pub, verifier_pub_sha256=v_pub_sha,
            measurer_pub_sha256=m_pub_sha, perimeter_id='vlan-99', proxmox_mgmt_cidr='10.99.0.0/24',
        )
        lab = LabTools(w.profile)
        dlg = GoalDialog()
        try:
            # Create rogue attacker-controlled PEM + matching signed live receipt
            rogue_core = NetworkIsolationVerifierCore(
                trusted_public_key_pem=rogue_pub, expected_public_key_sha256=rogue_pub_sha,
                trusted_measurer_public_key_pem=m_pub, expected_measurer_public_key_sha256=m_pub_sha,
                signer_fn=lambda c: sign_network_isolation_receipt(rogue_priv, c),
            )
            ch_r = rogue_core.issue_challenge(
                guest_machine_id=w.store.machine_id, guest_os_family='linux',
                worker_manifest_sha256=w.service.manifest, network_perimeter_id='vlan-99',
                proxmox_mgmt_cidr='10.99.0.0/24', now=now_s,
            )
            rogue_rec = rogue_core.mint_measured_live_receipt(
                challenge=ch_r, evidence=_sign_test_measurement_evidence(m_priv, ch_r), now=now_s + 2,
            )
            td = self.root / 'tofu-dir'
            td.mkdir(mode=0o700)
            rogue_pem_p = td / 'rogue.pub.pem'
            rogue_pem_p.write_text(rogue_pub, encoding='utf-8')
            rogue_pem_p.chmod(0o600)
            rogue_rec_p = td / 'rogue.json'
            rogue_rec_p.write_text(json.dumps(rogue_rec), encoding='utf-8')
            rogue_rec_p.chmod(0o600)

            # 1. Argon S6E-F03 PoC: verify_isolation_trust_files with omitted pins MUST fail closed (no TOFU!)
            for missing_kw, expected_code in (
                ({'expected_network_perimeter_id': 'vlan-99', 'expected_proxmox_mgmt_cidr': '10.99.0.0/24'}, 'network_isolation_pubkey_pin_required'),
                ({'expected_pubkey_sha256': rogue_pub_sha, 'expected_proxmox_mgmt_cidr': '10.99.0.0/24'}, 'network_isolation_perimeter_pin_required'),
                ({'expected_pubkey_sha256': rogue_pub_sha, 'expected_network_perimeter_id': 'vlan-99'}, 'network_isolation_cidr_pin_required'),
            ):
                with self.subTest(expected_code=expected_code):
                    with self.assertRaises(PrivilegeDenied) as cm_tofu:
                        verify_isolation_trust_files(
                            public_key_path=rogue_pem_p, receipt_path=rogue_rec_p,
                            expected_machine_id=w.store.machine_id, expected_os_family='linux',
                            expected_worker_manifest_sha256=w.service.manifest,
                            require_live_probe=True, now=now_s + 3, **missing_kw,
                        )
                    self.assertEqual(cm_tofu.exception.code, expected_code)

            # 2. GUI with attached LabTools: even if operator types rogue_pub_sha, Worker capabilities pin blocks it!
            dlg._set_lab(w.selection, guest_os={'family': 'linux', 'trusted': True, 'os': 'Linux', 'architecture': 'x86_64'})
            dlg.attach_lab_client(lab)
            res_rogue = dlg.load_lab_network_isolation_artifacts(
                public_key_path=rogue_pem_p, receipt_path=rogue_rec_p,
                expected_pubkey_sha256=rogue_pub_sha,
                expected_network_perimeter_id='vlan-99',
                expected_proxmox_mgmt_cidr='10.99.0.0/24',
                now=now_s + 3,
            )
            self.assertFalse(res_rogue['verified'])
            self.assertEqual(res_rogue['code'], 'trust_pin_mismatch_with_worker_capabilities')
            self.assertFalse(dlg.privilege_panel.lab_full_checkbox.isChecked())
        finally:
            dlg.privilege_panel.close_resources()
            dlg.close()
            lab.close()
            w.shutdown()

    def test_10_s6e_f04_durable_ledger_across_worker_restart_corrupt_fail_closed_and_challenge_capacity(self):
        """S6E-F04: Durable SQLite receipt ledger persists across Worker restart, blocks rollback/revoked receipts, fails closed on corruption, and preserves active challenges on overflow."""
        v_priv, v_pub = generate_verifier_keypair_pem()
        v_pub_sha = public_key_sha256_from_pem(v_pub)
        m_priv, m_pub = generate_verifier_keypair_pem()
        m_pub_sha = public_key_sha256_from_pem(m_pub)
        now_s = int(time.time())
        shared_store = self.root / 'shared-f04-store'
        shared_key = self.root / 'shared-f04.key'
        shared_key.write_text(secrets.token_hex(32) + '\n', encoding='utf-8')
        shared_key.chmod(0o600)

        w1 = _start_live_mode_linux_worker(
            self.root / 'w-f04-1', self.target, verifier_pub_pem=v_pub,
            verifier_pub_sha256=v_pub_sha, measurer_pub_sha256=m_pub_sha,
            store_dir=shared_store, secret_file=shared_key,
        )
        manifest_0 = w1.service.manifest
        mid = w1.store.machine_id
        core = NetworkIsolationVerifierCore(
            trusted_public_key_pem=v_pub, expected_public_key_sha256=v_pub_sha,
            trusted_measurer_public_key_pem=m_pub, expected_measurer_public_key_sha256=m_pub_sha,
            signer_fn=lambda c: sign_network_isolation_receipt(v_priv, c),
        )
        try:
            c1 = core.issue_challenge(
                guest_machine_id=mid, guest_os_family='linux', worker_manifest_sha256=manifest_0,
                network_perimeter_id='live-vlan-99', proxmox_mgmt_cidr='10.99.0.0/24', now=now_s,
            )
            r1 = core.mint_measured_live_receipt(challenge=c1, evidence=_sign_test_measurement_evidence(m_priv, c1), now=now_s + 2)
            c2 = core.issue_challenge(
                guest_machine_id=mid, guest_os_family='linux', worker_manifest_sha256=manifest_0,
                network_perimeter_id='live-vlan-99', proxmox_mgmt_cidr='10.99.0.0/24', now=now_s + 5,
            )
            r2 = core.mint_measured_live_receipt(challenge=c2, evidence=_sign_test_measurement_evidence(m_priv, c2, measured_utc=now_s + 6), now=now_s + 7)
            c3 = core.issue_challenge(
                guest_machine_id=mid, guest_os_family='linux', worker_manifest_sha256=manifest_0,
                network_perimeter_id='live-vlan-99', proxmox_mgmt_cidr='10.99.0.0/24', now=now_s + 10,
            )
            r3 = core.mint_measured_live_receipt(challenge=c3, evidence=_sign_test_measurement_evidence(m_priv, c3, measured_utc=now_s + 11), now=now_s + 12)

            w1.tools.update_network_isolation_receipt(r1, now=now_s + 3)
            w1.tools.update_network_isolation_receipt(r2, now=now_s + 8)
            # Ledger SQLite exists with 0o600 permissions!
            ledger_file = shared_store / 'isolation-receipt-ledger.sqlite'
            self.assertTrue(ledger_file.exists())
            self.assertEqual(ledger_file.stat().st_mode & 0o777, 0o600)

            # Revoke r3 proactively before restart
            w1.tools.revoke_network_isolation_receipt(r3['claims']['receipt_id'], reason='test_pre_revoke')
        finally:
            w1.shutdown()

        # Restart Worker #2 on SAME store_dir -> rollback to r1 AND installing revoked r3 MUST fail across restart!
        w2 = _start_live_mode_linux_worker(
            self.root / 'w-f04-2', self.target, verifier_pub_pem=v_pub,
            verifier_pub_sha256=v_pub_sha, measurer_pub_sha256=m_pub_sha,
            store_dir=shared_store, secret_file=shared_key,
        )
        try:
            self.assertEqual(w2.service.manifest, manifest_0)
            with self.assertRaises(PrivilegeDenied) as cm_rb:
                w2.tools.update_network_isolation_receipt(r1, now=now_s + 15)
            self.assertIn(cm_rb.exception.code, ('network_isolation_receipt_replayed', 'network_isolation_receipt_rollback'))

            with self.assertRaises(PrivilegeDenied) as cm_rev:
                w2.tools.update_network_isolation_receipt(r3, now=now_s + 15)
            self.assertEqual(cm_rev.exception.code, 'network_isolation_receipt_revoked')

            # Re-installing the SAME still-active r2 after restart succeeds cleanly!
            w2.tools.update_network_isolation_receipt(r2, now=now_s + 15)
            self.assertTrue(w2.tools.network_isolation_verified)
        finally:
            w2.shutdown()

        # Corrupt ledger row -> DurableReceiptLedger fails closed on startup!
        corrupt_db = self.root / 'corrupt-ledger.sqlite'
        led = DurableReceiptLedger(corrupt_db)
        led.record_install(
            binding_key='k', receipt_id=uuid.uuid4().hex, receipt_sha256='a' * 64,
            issued_utc=now_s, receipt_sequence=1, require_sequence=True,
        )
        led.close()
        conn = sqlite3.connect(str(corrupt_db))
        conn.execute('UPDATE isolation_receipt_watermarks SET last_sequence = -5 WHERE binding_key = ?', ('k',))
        conn.commit()
        conn.close()
        with self.assertRaises(PrivilegeDenied) as cm_cor:
            DurableReceiptLedger(corrupt_db)
        self.assertEqual(cm_cor.exception.code, 'corrupt_receipt_ledger')

        # Challenge capacity: overflow prunes expired challenges ONLY and fails closed without wiping live challenges!
        cap_core = NetworkIsolationVerifierCore(
            trusted_public_key_pem=v_pub, expected_public_key_sha256=v_pub_sha,
            trusted_measurer_public_key_pem=m_pub, expected_measurer_public_key_sha256=m_pub_sha,
            max_outstanding_challenges=2,
            signer_fn=lambda c: sign_network_isolation_receipt(v_priv, c),
        )
        ch_a = cap_core.issue_challenge(
            guest_machine_id=mid, guest_os_family='linux', worker_manifest_sha256=manifest_0,
            network_perimeter_id='live-vlan-99', proxmox_mgmt_cidr='10.99.0.0/24', ttl_seconds=30, now=now_s,
        )
        ch_b = cap_core.issue_challenge(
            guest_machine_id=mid, guest_os_family='linux', worker_manifest_sha256=manifest_0,
            network_perimeter_id='live-vlan-99', proxmox_mgmt_cidr='10.99.0.0/24', ttl_seconds=60, now=now_s,
        )
        with self.assertRaises(PrivilegeDenied) as cm_full:
            cap_core.issue_challenge(
                guest_machine_id=mid, guest_os_family='linux', worker_manifest_sha256=manifest_0,
                network_perimeter_id='live-vlan-99', proxmox_mgmt_cidr='10.99.0.0/24', ttl_seconds=60, now=now_s + 5,
            )
        self.assertEqual(cm_full.exception.code, 'challenge_capacity_exhausted')
        # Existing active ch_a MUST still be valid (NOT wiped!)
        rec_a = cap_core.mint_measured_live_receipt(
            challenge=ch_a, evidence=_sign_test_measurement_evidence(m_priv, ch_a), now=now_s + 6,
        )
        self.assertEqual(rec_a['claims']['challenge_nonce'], ch_a['challenge_nonce'])
        # After ch_b expires, a new challenge succeeds!
        ch_c = cap_core.issue_challenge(
            guest_machine_id=mid, guest_os_family='linux', worker_manifest_sha256=manifest_0,
            network_perimeter_id='live-vlan-99', proxmox_mgmt_cidr='10.99.0.0/24', ttl_seconds=60, now=now_s + 65,
        )
        self.assertIn('challenge_nonce', ch_c)

    def test_11_s6e_f05_dirfd_nofollow_strict_0600_and_toctou_file_pin_mutation(self):
        """S6E-F05: _load_trusted_verifier_pubkey rejects relative paths, symlinked parents, and 0644 perms; mutating pinned PEM on disk fails grant issuance."""
        v_priv, v_pub = generate_verifier_keypair_pem()
        v_pub_sha = public_key_sha256_from_pem(v_pub)
        other_priv, other_pub = generate_verifier_keypair_pem()
        m_priv, m_pub = generate_verifier_keypair_pem()
        m_pub_sha = public_key_sha256_from_pem(m_pub)
        now_s = int(time.time())

        real_dir = self.root / 'real-keys'
        real_dir.mkdir(mode=0o700)
        good_pem = real_dir / 'k.pem'
        good_pem.write_text(v_pub, encoding='utf-8')
        good_pem.chmod(0o600)

        perm644 = real_dir / 'k644.pem'
        perm644.write_text(v_pub, encoding='utf-8')
        perm644.chmod(0o644)

        sym_dir = self.root / 'sym-keys'
        sym_dir.symlink_to(real_dir)

        # Argon S6E-F05 exact PoC #1: relative path via symlinked parent rejected!
        old_cwd = os.getcwd()
        try:
            os.chdir(self.root)
            with self.assertRaises(PrivilegeDenied) as cm_rel:
                _load_trusted_verifier_pubkey(None, 'sym-keys/k.pem')
            self.assertEqual(cm_rel.exception.code, 'invalid_path')
        finally:
            os.chdir(old_cwd)

        # Argon S6E-F05 PoC #2: absolute path through symlinked parent rejected via dir_fd O_NOFOLLOW!
        with self.assertRaises(PrivilegeDenied) as cm_sym:
            _load_trusted_verifier_pubkey(None, str(sym_dir / 'k.pem'))
        self.assertEqual(cm_sym.exception.code, 'symlink_escape')

        # Argon S6E-F05 PoC #3: 0o644 key file rejected by strict 0o600 policy!
        with self.assertRaises(PrivilegeDenied) as cm_perm:
            _load_trusted_verifier_pubkey(None, str(perm644))
        self.assertEqual(cm_perm.exception.code, 'unsafe_verifier_key_file')

        # Argon S6E-F05 TOCTOU PoC #4: mutating pinned PEM file after build_immutable_guest_identity fails grant issuance!
        mid = 'a' * 32
        manifest_sha = 'b' * 64
        core = NetworkIsolationVerifierCore(
            trusted_public_key_pem=v_pub, expected_public_key_sha256=v_pub_sha,
            trusted_measurer_public_key_pem=m_pub, expected_measurer_public_key_sha256=m_pub_sha,
            signer_fn=lambda c: sign_network_isolation_receipt(v_priv, c),
        )
        ch = core.issue_challenge(
            guest_machine_id=mid, guest_os_family='linux', worker_manifest_sha256=manifest_sha,
            network_perimeter_id='vlan-99', proxmox_mgmt_cidr='10.99.0.0/24', now=now_s,
        )
        rec = core.mint_measured_live_receipt(challenge=ch, evidence=_sign_test_measurement_evidence(m_priv, ch), now=now_s + 2)
        gid = build_immutable_guest_identity(
            lab_id=uuid.uuid4().hex, enrollment_sha256='e' * 64, worker_id='1' * 32,
            machine_id=mid, worker_manifest_sha256=manifest_sha, guest_os_family='linux',
            transport_kind='worker_hmac_rpc', guest_network_isolation_verified=True,
            network_isolation_receipt=rec, trusted_verifier_public_key_path=str(good_pem),
            expected_network_perimeter_id='vlan-99', expected_proxmox_mgmt_cidr='10.99.0.0/24',
            expected_verifier_pubkey_sha256=v_pub_sha, expected_measurer_pubkey_sha256=m_pub_sha,
            require_live_probe=True, now=now_s + 3,
        )
        # Swap file on disk (atomic rename to new inode with different key!)
        swapped = real_dir / 'k.pem.new'
        swapped.write_text(other_pub, encoding='utf-8')
        swapped.chmod(0o600)
        os.replace(swapped, good_pem)

        mgr = PrivilegeGrantManager(self.root / 'f05-audit.sqlite')
        try:
            with self.assertRaises(PrivilegeDenied) as cm_mut:
                mgr.issue_lab_full_grant(
                    run_id=uuid.uuid4().hex, target_sha256=self.target_sha, guest_identity=gid,
                    reason='TOCTOU key swap check', consent_acknowledged=True,
                    gesture_source='explicit_gui_operator_gesture', now=now_s + 4,
                )
            self.assertEqual(cm_mut.exception.code, 'verifier_key_file_mutated')
        finally:
            mgr.close()

    def test_12_s6e_f06_endpoint_obfuscation_identity_denylist_and_real_runtime_tls_pinning(self):
        """S6E-F06: Reject obfuscated IPs/DNS/protected VM identities/forbidden paths, and enforce REAL runtime TLS CA & leaf cert SHA-256 pinning in LabTransport."""
        base_enr = build_trusted_guest_worker_exemplar('linux')['enrollment']
        base_srv = build_trusted_guest_worker_exemplar('linux')['server_config']

        # 1. Argon S6E-F06 exact obfuscated endpoint PoCs MUST all fail closed!
        obfuscated_eps = [
            'https://127.1:8443/rpc',
            'https://2130706433:8443/rpc',
            'https://168427575:8443/rpc',
            'https://012.012.0.55:8443/rpc',
            'https://localhost.:8443/rpc',
            'https://worker.internal.lan:8443/rpc',
            'https://169.254.10.5:8443/rpc',
        ]
        for ep in obfuscated_eps:
            with self.subTest(endpoint=ep):
                e = copy.deepcopy(base_enr)
                e['endpoint'] = ep
                with self.assertRaises(PrivilegeDenied) as cm:
                    validate_trusted_guest_worker_enrollment(e)
                self.assertEqual(cm.exception.code, 'invalid_worker_endpoint')

        # 2. Protected VM114/VM116 identity denylist blocks disguised VM even when vmid=214!
        disguised = copy.deepcopy(base_enr)
        disguised['target_vm_guard']['vmid'] = 214
        disguised['target_vm_guard']['vm_name'] = 'remnux-codex-clone'
        with self.assertRaises(PrivilegeDenied) as cm_lbl:
            validate_trusted_guest_worker_enrollment(disguised)
        self.assertEqual(cm_lbl.exception.code, 'protected_vm_identity_forbidden')

        disguised_ip = copy.deepcopy(base_enr)
        disguised_ip['endpoint'] = 'https://10.99.20.114:8443/rpc'
        with self.assertRaises(PrivilegeDenied) as cm_dip:
            validate_trusted_guest_worker_enrollment(
                disguised_ip, protected_identities={'ips': ('10.99.20.114',)},
            )
        self.assertEqual(cm_dip.exception.code, 'protected_vm_identity_forbidden')

        # 3. Forbidden Proxmox/stable-REHKC/Codex server paths rejected!
        for bad_path in ('/etc/pve/local/worker', '/home/user/.local/share/rehkc/state', '/home/user/.codex/worker'):
            with self.subTest(bad_path=bad_path):
                s = copy.deepcopy(base_srv)
                s['root'] = bad_path
                with self.assertRaises(PrivilegeDenied) as cm_bp:
                    validate_trusted_guest_worker_server_config(s)
                self.assertEqual(cm_bp.exception.code, 'forbidden_protected_path')

        # 4. Bridge helper builds real LabTransport profile with TLS pins!
        tp = build_lab_transport_profile_from_trusted_enrollment(base_enr)
        self.assertEqual(tp['expected_ca_cert_sha256'], base_enr['tls_pinning']['ca_cert_sha256'])
        self.assertEqual(tp['expected_server_cert_sha256'], base_enr['tls_pinning']['server_cert_sha256'])
        self.assertEqual(tp['min_tls_version'], 'TLSv1.3')

        # 5. REAL runtime HTTPS loopback test verifying LabTransport enforces CA & server cert SHA-256 BEFORE HTTP POST!
        from rea_lab_protocol import decode as proto_decode, private_secret as proto_load_secret, sign as proto_sign
        cert_path, key_path, cert_sha = _generate_ephemeral_loopback_tls_cert(self.root)
        raw_hmac_secret = secrets.token_hex(32)
        token_file = self.root / 'tls-client.key'
        token_file.write_text(raw_hmac_secret + '\n', encoding='utf-8')
        token_file.chmod(0o600)
        key_bytes = proto_load_secret(token_file)
        requests_received = []

        class _PinCheckHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get('Content-Length') or 0)
                body = self.rfile.read(length)
                req_env = proto_decode(body)
                req_content = req_env['content']
                requests_received.append(self.path)
                resp_content = {
                    'protocol': 'rea.lab/1',
                    'nonce': req_content['nonce'],
                    'worker_id': req_content['worker_id'],
                    'ok': True,
                    'result': {'pong': True},
                }
                wire = canonical({'content': resp_content, 'mac': proto_sign(key_bytes, resp_content)}).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(wire)))
                self.end_headers()
                self.wfile.write(wire)

            def log_message(self, fmt, *args):
                return

        srv = http.server.HTTPServer(('127.0.0.1', 0), _PinCheckHandler)
        port = srv.server_address[1]
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        srv.socket = sctx.wrap_socket(srv.socket, server_side=True)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            wid = '1' * 32
            # 5a. Wrong CA cert SHA-256 rejected immediately at LabTransport init!
            with self.assertRaises(ValueError) as cm_ca:
                LabTransport(
                    f'https://127.0.0.1:{port}/rpc', 'operator', token_file, wid,
                    ca_file=str(cert_path), expected_ca_cert_sha256='0' * 64,
                    expected_server_cert_sha256=cert_sha,
                )
            self.assertIn('CA', str(cm_ca.exception))

            # 5b. Wrong leaf server cert SHA-256 fails closed AFTER TLS handshake and BEFORE sending HTTP POST!
            bad_tr = LabTransport(
                f'https://127.0.0.1:{port}/rpc', 'operator', token_file, wid,
                ca_file=str(cert_path), expected_ca_cert_sha256=cert_sha,
                expected_server_cert_sha256='f' * 64, min_tls_version='TLSv1.2',
            )
            with self.assertRaises(RecoveryRequired) as cm_leaf:
                bad_tr.call('ping', {})
            self.assertIn('certificate SHA-256 pin mismatch', str(cm_leaf.exception))
            self.assertEqual(len(requests_received), 0)

            # 5c. Exact matching CA + server leaf cert SHA-256 succeeds!
            good_tr = LabTransport(
                f'https://127.0.0.1:{port}/rpc', 'operator', token_file, wid,
                ca_file=str(cert_path), expected_ca_cert_sha256=cert_sha,
                expected_server_cert_sha256=cert_sha, min_tls_version='TLSv1.2',
            )
            out = good_tr.call('ping', {})
            self.assertEqual(out, {'pong': True})
            self.assertEqual(len(requests_received), 1)
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2)

    def test_13_s6e_f07_gui_transactional_failure_evidence_coverage_and_secret_scanner(self):
        """S6E-F07: Failed candidate load preserves existing verified state/grant, mid-grant swap requires revoke, evidence requires full port/vantage/ruleset coverage, secret scanner catches Bearer/password."""
        v_priv, v_pub = generate_verifier_keypair_pem()
        v_pub_sha = public_key_sha256_from_pem(v_pub)
        m_priv, m_pub = generate_verifier_keypair_pem()
        m_pub_sha = public_key_sha256_from_pem(m_pub)
        now_s = int(time.time())

        # 1. MeasurementEvidence coverage checks: single port, missing :8006/:22/icmp, missing guest_vantage, broadcast IP, missing ruleset SHA!
        core = NetworkIsolationVerifierCore(
            trusted_public_key_pem=v_pub, expected_public_key_sha256=v_pub_sha,
            trusted_measurer_public_key_pem=m_pub, expected_measurer_public_key_sha256=m_pub_sha,
            signer_fn=lambda c: sign_network_isolation_receipt(v_priv, c),
        )
        mid = 'a' * 32
        manifest_sha = 'b' * 64
        ch = core.issue_challenge(
            guest_machine_id=mid, guest_os_family='linux', worker_manifest_sha256=manifest_sha,
            network_perimeter_id='vlan-99', proxmox_mgmt_cidr='10.99.0.0/24', now=now_s,
        )
        coverage_cases = [
            ('single_port_8006_only', _sign_test_measurement_evidence(m_priv, ch, probe_results=[
                {'target_ip': '10.99.0.1', 'protocol': 'tcp', 'port': 8006, 'reachable': False, 'observed_outcome': 'firewall_rejected'},
            ]), 'measurement_probe_coverage_incomplete'),
            ('missing_icmp', _sign_test_measurement_evidence(m_priv, ch, probe_results=[
                {'target_ip': '10.99.0.1', 'protocol': 'tcp', 'port': 8006, 'reachable': False, 'observed_outcome': 'firewall_rejected'},
                {'target_ip': '10.99.0.1', 'protocol': 'tcp', 'port': 22, 'reachable': False, 'observed_outcome': 'dropped_timeout'},
            ]), 'measurement_probe_coverage_incomplete'),
            ('broadcast_endpoint', _sign_test_measurement_evidence(m_priv, ch, proxmox_mgmt_endpoints=['10.99.0.255']), 'measurement_probe_outside_mgmt_cidr'),
            ('guest_ip_inside_mgmt_cidr', _sign_test_measurement_evidence(
                m_priv, ch, guest_vantage={'guest_ip': '10.99.0.50', 'guest_nic_or_tap': 'tap201i0', 'vlan_or_bridge': 'vmbr99'},
            ), 'measurement_vantage_invalid'),
            ('missing_firewall_ruleset_sha', _sign_test_measurement_evidence(m_priv, ch, firewall_ruleset_sha256=''), 'measurement_firewall_digest_missing'),
        ]
        for label, ev, code in coverage_cases:
            with self.subTest(case=label):
                with self.assertRaises(PrivilegeDenied) as cm:
                    validate_measurement_evidence(
                        ev, challenge=ch, expected_measurer_pubkey_pem=m_pub,
                        expected_measurer_pubkey_sha256=m_pub_sha, now=now_s + 3,
                    )
                self.assertEqual(cm.exception.code, code)

        # 2. Expanded secret scanner catches Bearer / Authorization / password= / secret= in receipt JSON!
        w = _start_live_mode_linux_worker(
            self.root / 'w-f07', self.target, verifier_pub_pem=v_pub,
            verifier_pub_sha256=v_pub_sha, measurer_pub_sha256=m_pub_sha, perimeter_id='f07-vlan',
        )
        lab = LabTools(w.profile)
        run_info = _create_durable_active_run(self.root / 'job-f07', self.target)
        dlg = GoalDialog()
        try:
            ch_w = core.issue_challenge(
                guest_machine_id=w.store.machine_id, guest_os_family='linux',
                worker_manifest_sha256=w.service.manifest, network_perimeter_id='f07-vlan',
                proxmox_mgmt_cidr='10.99.0.0/24', now=now_s,
            )
            good_rec = core.mint_measured_live_receipt(
                challenge=ch_w, evidence=_sign_test_measurement_evidence(m_priv, ch_w),
                ttl_seconds=600, now=now_s + 2,
            )
            w.tools.update_network_isolation_receipt(good_rec, now=now_s + 3)
            lab.refresh_capabilities()

            td = self.root / 'f07-trust'
            td.mkdir(mode=0o700)
            pem_p = td / 'v.pub.pem'
            pem_p.write_text(v_pub, encoding='utf-8')
            pem_p.chmod(0o600)
            rec_p = td / 'good.json'
            rec_p.write_text(json.dumps(good_rec), encoding='utf-8')
            rec_p.chmod(0o600)

            for tok in ('Bearer supersecretjwt123456', 'Authorization: Basic dXNlcjpwYXNz', 'password=hunter2secret'):
                bad_sec = copy.deepcopy(good_rec)
                bad_sec['claims']['note'] = tok
                sp = td / f'sec-{uuid.uuid4().hex[:4]}.json'
                sp.write_text(json.dumps(bad_sec), encoding='utf-8')
                sp.chmod(0o600)
                with self.assertRaises(PrivilegeDenied) as cm_s:
                    load_signed_isolation_receipt_file(sp)
                self.assertEqual(cm_s.exception.code, 'receipt_contains_secret')

            # 3. GUI transactional failure preservation + mid-grant swap policy!
            dlg.target_edit.setText(str(self.target))
            dlg._set_lab(w.selection, guest_os={'family': 'linux', 'trusted': True, 'os': 'Linux', 'architecture': 'x86_64'})
            dlg.privilege_panel.bind_durable_run(
                job_dir=run_info['job_dir'], state_path=run_info['state_path'],
                run_id=run_info['run_id'], target_sha256=run_info['target_sha256'],
                run_state='running', run_fence=1,
            )
            dlg.attach_lab_client(lab)
            ok = dlg.load_lab_network_isolation_artifacts(
                public_key_path=pem_p, receipt_path=rec_p,
                expected_pubkey_sha256=v_pub_sha, expected_network_perimeter_id='f07-vlan',
                expected_proxmox_mgmt_cidr='10.99.0.0/24', now=now_s + 4,
            )
            self.assertTrue(ok['verified'])

            # Failed candidate load (typo path) MUST preserve existing verified state!
            typo = dlg.load_lab_network_isolation_artifacts(
                public_key_path=td / 'nonexistent.pem', receipt_path=rec_p,
                expected_pubkey_sha256=v_pub_sha, expected_network_perimeter_id='f07-vlan',
                expected_proxmox_mgmt_cidr='10.99.0.0/24', now=now_s + 5,
            )
            self.assertFalse(typo['verified'])
            self.assertTrue(typo['preserved_existing_state'])
            self.assertTrue(dlg.privilege_panel.status_summary()['lab_network_isolation']['verified'])
            self.assertIn('önceki doğrulanmış makbuz korundu', dlg.privilege_panel.lab_isolation_status_label.text())

            # Enable LAB grant, then try mid-grant swap -> blocked cleanly while active grant stays intact!
            dlg.privilege_panel._confirm_callback = lambda k, p: {
                'confirmed': True, 'consent_acknowledged': True, 'reason': 'F07 transactional test',
            }
            dlg.privilege_panel.lab_full_checkbox.setChecked(True)
            self.assertTrue(dlg.privilege_panel.lab_full_checkbox.isChecked())
            self.assertIn('önce yetkiyi iptal edip yeniden onaylayın', dlg.privilege_panel.lab_isolation_status_label.text())

            swap = dlg.load_lab_network_isolation_artifacts(
                public_key_path=pem_p, receipt_path=rec_p,
                expected_pubkey_sha256=v_pub_sha, expected_network_perimeter_id='f07-vlan',
                expected_proxmox_mgmt_cidr='10.99.0.0/24', now=now_s + 6,
            )
            self.assertFalse(swap['verified'])
            self.assertEqual(swap['code'], 'active_grant_requires_revoke_before_receipt_renewal')
            self.assertTrue(swap['preserved_existing_state'])
            self.assertTrue(dlg.privilege_panel.lab_full_checkbox.isChecked())

            # When active grant's receipt HAS EXPIRED, attempting load revokes active grant fail-closed!
            exp_swap = dlg.load_lab_network_isolation_artifacts(
                public_key_path=pem_p, receipt_path=rec_p,
                expected_pubkey_sha256=v_pub_sha, expected_network_perimeter_id='f07-vlan',
                expected_proxmox_mgmt_cidr='10.99.0.0/24', now=now_s + 700,
            )
            self.assertFalse(exp_swap['verified'])
            self.assertEqual(exp_swap['code'], 'network_isolation_expired')
            self.assertFalse(dlg.privilege_panel.lab_full_checkbox.isChecked())
        finally:
            dlg.privilege_panel.close_resources()
            dlg.close()
            lab.close()
            w.shutdown()


if __name__ == '__main__':
    unittest.main(verbosity=2)
