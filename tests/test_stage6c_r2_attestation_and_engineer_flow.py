"""Stage 6C-R2 tests: Independent Ed25519 Network-Isolation Attestation & Real Engineer Privileged Flow.

Closes both independently re-audited Stage 6C-R1 blockers:
1) BLOCKER 1 — Forged Network-Isolation Attestation Rejected Fail-Closed:
   - Bare self-declared booleans (`verified: True`, `proxmox_mgmt_unreachable_verified: True`)
     and arbitrary 64-hex SHA strings (`attestation_sha256: 'b'*64`) are NEVER accepted.
   - Untrusted public keys embedded inside the profile are NEVER accepted.
   - Only an Ed25519-signed, time-bounded (`<=24h`) `rea.network-isolation-receipt/1`
     pinned to `guest_machine_id`, `guest_os_family`, `ssh_host_key_sha256`,
     `worker_manifest_sha256`, and `network_perimeter_id` verified against an
     INDEPENDENTLY provisioned trusted Ed25519 public key unlocks network-capable
     `lab.guest.command_exec` and networked `lab.guest.package_manage`.
   - Local signed verifier fixtures are explicitly marked `fixture_attestation=True`,
     `live_network_probe_performed=False` (NOT live Proxmox/VM network measurements).
2) BLOCKER 2 — Real Production Yardımcı Mühendis Privileged Action Orchestration Flow:
   - Deterministic loopback LM Studio HTTP server -> real `invoke_engineer(coordinator, ..., privilege_bridge=...)`
     (ZERO ambient tools, `auto_fallback=False`, zero billable/Ollama calls) -> immutable `engineer_proposal` ->
     separate explicit operator approval (`record_engineer_action_decision`) -> active GUI grant
     (`GoalDialog.privilege_panel` + `RunPrivilegeBridge`) -> real `admit_engineer_action` &
     `execute_engineer_action` via `RunCoordinator.execute('engineer.execute_privileged')` ->
     real Worker HMAC RPC (`LabClient.execute_guest_privileged` -> production `LinuxGuestPrivilegeBackend`)
     AND real `SelfDevExecutor` (`O_NOFOLLOW` + kernel `bubblewrap`), with durable `state.sqlite` +
     `0o600` redacted `privilege-audit.sqlite` evidence & audit.
"""
import copy
import http.server
import json
import os
from pathlib import Path
import secrets
import sqlite3
import stat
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

from rea_agent_tools import AgentTools, validate_action
from rea_analysis import digest_file
from rea_durable_analysis import configuration_for, local_authority, registry_for
from rea_engineer_gateway import (
    ENGINEER_PRIVILEGED_OPERATIONS,
    ENGINEER_ROLE,
    MODE_BOUNDED_ACTION,
    admit_engineer_action,
    default_engineer_policy,
    execute_engineer_action,
    invoke_engineer,
    record_engineer_action_decision,
    register_engineer_privilege_operations,
    validate_engineer_action,
)
from rea_lab_client import LabTools
from rea_lab_guest_privilege import (
    GUEST_OP_COMMAND_EXEC,
    GUEST_OP_FILE_WRITE,
    GUEST_OP_PACKAGE_MANAGE,
    GUEST_PRIVILEGE_PROFILE_SCHEMA,
    NETWORK_ISOLATION_RECEIPT_SCHEMA,
    generate_verifier_keypair_pem,
    sign_network_isolation_receipt,
    validate_guest_privilege_config,
    verify_network_isolation_receipt,
)
from rea_lab_store import LabStore
from rea_lab_worker import LabService, linux_static_backend, serve
from rea_model_adapter import LocalModelAdapter
from rea_model_capabilities import local_snapshot
from rea_operations import fingerprint
from rea_orchestrator import EvidenceStore
from rea_privilege_grants import (
    GRANT_TYPE_LAB_FULL,
    GRANT_TYPE_SELF_DEV,
    PrivilegeDenied,
    PrivilegeGrantManager,
    build_immutable_guest_identity,
    durable_privilege_audit_path,
)
from rea_quality_routing import register_routing_operations
from rea_run_coordinator import RunCoordinator
from rea_self_dev_executor import probe_os_sandbox_capability
from rea_task_store import RecoveryRequired, cancel_run
from rehkc_goal_state import read_privilege_audit_summary, read_state, summarize_engineer_activity
from rehkc_goal_ui import GoalDialog, SCHEMA as GOAL_SCHEMA


def _lm_profile(model, base, loaded_context=32768):
    snap = local_snapshot(
        model,
        dict(id=model, config=dict(context_length=loaded_context)),
        quantization=dict(name='Q4_K_M', bits_per_weight=4),
        maximum=131072,
        reasoning={'allowed_options': ['off', 'on'], 'default': 'off'},
    )
    return dict(
        provider='lmstudio',
        base=base,
        model=model,
        context=min(loaded_context, 16384),
        runtime=dict(id=model, config=dict(context_length=loaded_context)),
        transport=snap['transport'],
        capability_snapshot=snap,
        capability_sha256=fingerprint(snap),
    )


class _LoopbackLMStudio:
    """Deterministic local loopback LM Studio server (zero billable calls, zero Ollama)."""

    def __init__(self, model_name, responder):
        self.model_name = model_name
        self.responder = responder
        self.requests = []
        self.lock = threading.Lock()
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path == '/api/v1/models':
                    payload = {
                        'models': [{
                            'key': parent.model_name,
                            'type': 'llm',
                            'max_context_length': 131072,
                            'quantization': {'name': 'Q4_K_M', 'bits_per_weight': 4},
                            'capabilities': {'reasoning': {'allowed_options': ['off', 'on'], 'default': 'off'}},
                            'loaded_instances': [{'id': parent.model_name, 'config': {'context_length': 32768}}],
                        }],
                    }
                    raw = json.dumps(payload).encode('utf-8')
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.send_header('Content-Length', str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self):
                length = int(self.headers.get('Content-Length', '0'))
                body = json.loads(self.rfile.read(length).decode('utf-8'))
                with parent.lock:
                    parent.requests.append(copy.deepcopy(body))
                status, resp_obj = parent.responder(body)
                raw = json.dumps(resp_obj, ensure_ascii=False).encode('utf-8')
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.httpd = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.base = f'http://127.0.0.1:{self.httpd.server_address[1]}'
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def _signed_fixture_receipt(
    priv_pem: str,
    *,
    machine_id: str,
    os_family: str = 'linux',
    ssh_host_key_sha256: str | None = None,
    worker_manifest_sha256: str | None = None,
    network_perimeter_id: str = 'fixture-vlan-42',
    proxmox_mgmt_cidr: str = '10.99.0.0/24',
    issued_offset: int = -10,
    expires_offset: int = 3600,
    proxmox_unreachable: bool = True,
    boundary_kind: str = 'controlled_test_isolated_fixture',
    now: int | None = None,
) -> dict:
    """Create a locally signed Ed25519 verifier test fixture receipt (NOT a live network measurement)."""
    base_ts = int(time.time()) if now is None else int(now)
    return sign_network_isolation_receipt(
        priv_pem,
        {
            'schema': NETWORK_ISOLATION_RECEIPT_SCHEMA,
            'receipt_id': uuid.uuid4().hex,
            'verifier_id': 'ankare-local-signed-test-fixture',
            'guest_machine_id': machine_id,
            'guest_os_family': os_family,
            'ssh_host_key_sha256': ssh_host_key_sha256,
            'worker_manifest_sha256': worker_manifest_sha256,
            'network_perimeter_id': network_perimeter_id,
            'proxmox_mgmt_cidr': proxmox_mgmt_cidr,
            'proxmox_mgmt_unreachable_verified': proxmox_unreachable,
            'boundary_kind': boundary_kind,
            'issued_utc': base_ts + issued_offset,
            'expires_utc': base_ts + expires_offset,
            'fixture_attestation': True,
            'live_network_probe_performed': False,
        },
    )


def _start_linux_prod_worker(root: Path, target_file: Path, *, signed_isolation: bool = True):
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    secret_file = root / 'client.key'
    secret_file.write_text(secrets.token_hex(32) + '\n', encoding='utf-8')
    secret_file.chmod(0o600)
    target_sha = digest_file(target_file)
    store = LabStore(root / 'worker-state')
    exec_root = root / 'guest-linux-fs'
    exec_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    recorded_calls = []

    def _runner(argv, *, cwd=None, timeout=30, cancel_event=None, elevated=False):
        recorded_calls.append({'argv': list(argv), 'cwd': cwd, 'elevated': bool(elevated)})
        return {
            'exit_code': 0,
            'cancelled_best_effort': False,
            'timed_out': False,
            'stdout': 'prod-guest-ok: ' + ' '.join(argv[:4]),
            'stderr': '',
            'rollback_guaranteed': False,
        }

    priv_pem = pub_pem = receipt = None
    cfg = {
        'root': str(root / 'worker-state'),
        'targets': {target_sha: str(target_file)},
        '_guest_privilege_command_runner': _runner,
    }
    if signed_isolation:
        priv_pem, pub_pem = generate_verifier_keypair_pem()
        receipt = _signed_fixture_receipt(priv_pem, machine_id=store.machine_id, os_family='linux')
        net_iso = {'receipt': receipt, 'expected_network_perimeter_id': 'fixture-vlan-42'}
        cfg['trusted_verifier_public_key_pem'] = pub_pem
    else:
        # Exact forged payload that independent auditor tested in Stage 6C-R1!
        net_iso = {
            'verified': True,
            'proxmox_mgmt_unreachable_verified': True,
            'boundary_kind': 'vlan_firewall_verified',
            'attestation_sha256': 'b' * 64,
        }

    cfg['guest_privilege'] = {
        'schema': GUEST_PRIVILEGE_PROFILE_SCHEMA,
        'enabled': True,
        'host_role': 'trusted_guest_vm',
        'guest_os_family': 'linux',
        'pinned_machine_id': store.machine_id,
        'network_isolation': net_iso,
        'elevation': {'authorized': False},
        'execution_root': str(exec_root),
    }

    tools, registry = linux_static_backend(cfg)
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
        store, registry, {target_sha: target_file}, clients,
        backend_identity={'guest_privilege': tools.native_identity},
        workers=2,
    )
    sock_path = root / 'worker.sock'
    endpoint = f'unix:{sock_path}'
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
        guest_os_family='linux',
        transport_kind='worker_hmac_rpc',
        guest_network_isolation_verified=signed_isolation,
        network_isolation_receipt=receipt,
        trusted_verifier_public_key_pem=pub_pem,
        require_live_probe=False,
        display_label='stage6cr2-linux-guest',
    )
    selection = {
        'profile': str(root / 'lab-enrollment.json'),
        'binding': {
            'lab_id': lab_id,
            'enrollment_sha256': enrollment_sha,
            'worker': {
                'worker_id': store.worker_id,
                'machine_id': store.machine_id,
                'manifest_sha256': service.manifest,
                'os': 'Linux',
                'architecture': 'x86_64',
                'operations': ops,
                'operations_sha256': fingerprint(sorted(ops)),
                'guest_privilege': service.identity.get('guest_privilege'),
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
        guest_identity=guest_identity,
        receipt=receipt,
        pub_pem=pub_pem,
        priv_pem=priv_pem,
        exec_root=exec_root,
        recorded_calls=recorded_calls,
        shutdown=shutdown,
    )


class Stage6CR2Blocker1AttestationTests(unittest.TestCase):
    """Blocker 1: Cryptographic Ed25519 signed & time-bounded network-isolation attestation."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir='/tmp', prefix='s6cr2-att-')
        self.root = Path(self.tmp.name)
        self.target = self.root / 'sample.elf'
        self.target.write_bytes(b'\x7fELF' + b'\x00' * 128)
        self.target_sha = digest_file(self.target)

    def tearDown(self):
        self.tmp.cleanup()

    def test_blocker1_exact_forged_audit_profile_rejected_fail_closed(self):
        """Exact fake profile tested by independent auditor MUST return network_isolation_verified=False and block execution."""
        forged_profile = {
            'schema': GUEST_PRIVILEGE_PROFILE_SCHEMA,
            'enabled': True,
            'host_role': 'trusted_guest_vm',
            'guest_os_family': 'linux',
            'pinned_machine_id': 'a' * 32,
            'network_isolation': {
                'verified': True,
                'proxmox_mgmt_unreachable_verified': True,
                'boundary_kind': 'vlan_firewall_verified',
                'attestation_sha256': 'b' * 64,
            },
            'elevation': {'authorized': False},
        }
        validated = validate_guest_privilege_config(forged_profile, expected_os_family='linux')
        self.assertFalse(validated['network_isolation_verified'])
        self.assertEqual(validated['network_isolation_boundary'], 'unverified')
        self.assertEqual(validated['network_isolation_failure_code'], 'network_isolation_receipt_missing')

        # Even if attacker embeds their OWN freshly generated keypair + signed receipt INSIDE the profile,
        # without an out-of-band trusted verifier public key it MUST STILL FAIL CLOSED!
        atk_priv, atk_pub = generate_verifier_keypair_pem()
        self_signed_receipt = _signed_fixture_receipt(atk_priv, machine_id='a' * 32, os_family='linux')
        forged_embedded_key = copy.deepcopy(forged_profile)
        forged_embedded_key['network_isolation'] = {
            'receipt': self_signed_receipt,
            'trusted_verifier_public_key_pem': atk_pub,
        }
        validated_emb = validate_guest_privilege_config(forged_embedded_key, expected_os_family='linux')
        self.assertFalse(validated_emb['network_isolation_verified'])
        self.assertEqual(validated_emb['network_isolation_failure_code'], 'network_isolation_verifier_key_missing')

        # build_immutable_guest_identity MUST also reject bare guest_network_isolation_verified=True without signed receipt!
        with self.assertRaises(PrivilegeDenied) as cm_id:
            build_immutable_guest_identity(
                lab_id='c' * 32,
                enrollment_sha256='d' * 64,
                worker_id='e' * 32,
                machine_id='a' * 32,
                worker_manifest_sha256='f' * 64,
                guest_os_family='linux',
                guest_network_isolation_verified=True,
            )
        self.assertEqual(cm_id.exception.code, 'network_isolation_verifier_key_missing')

        # Real Worker with forged profile MUST fail closed on command_exec and package install!
        w_forged = _start_linux_prod_worker(self.root / 'w-forged', self.target, signed_isolation=False)
        lab = LabTools(w_forged.profile)
        mgr = PrivilegeGrantManager(self.root / 'audit.sqlite')
        try:
            self.assertFalse(w_forged.tools.network_isolation_verified)
            run_id = uuid.uuid4().hex
            g = mgr.issue_lab_full_grant(
                run_id=run_id, target_sha256=self.target_sha,
                guest_identity=w_forged.guest_identity,
                reason='Test forged attestation fails closed',
                consent_acknowledged=True, gesture_source='explicit_gui_operator_gesture',
            )
            ctx = SimpleNamespace(
                master=SimpleNamespace(run_id=run_id, digest=self.target_sha, coordinator=SimpleNamespace(owner={'pid': os.getpid()}, fence=1), check=lambda: None),
                operation_identity={'run': run_id, 'task': 'forged/cmd', 'machine': w_forged.store.machine_id},
            )
            with self.assertRaises(PrivilegeDenied) as cm_cmd:
                lab.execute_guest_privileged(
                    ctx, GUEST_OP_COMMAND_EXEC,
                    {'shell': 'sh', 'command': 'id', 'working_dir': '/work', 'timeout_seconds': 10, 'use_guest_elevation': False},
                    grant_manager=mgr, grant_id=g['grant_id'], guest_identity=w_forged.guest_identity,
                )
            self.assertEqual(cm_cmd.exception.code, 'guest_network_isolation_unverified')
            with self.assertRaises(PrivilegeDenied) as cm_pkg:
                lab.execute_guest_privileged(
                    ctx, GUEST_OP_PACKAGE_MANAGE,
                    {'action': 'install', 'package_name': 'gdb', 'manager': 'apt', 'use_guest_elevation': False},
                    grant_manager=mgr, grant_id=g['grant_id'], guest_identity=w_forged.guest_identity,
                )
            self.assertEqual(cm_pkg.exception.code, 'guest_network_isolation_unverified')
        finally:
            mgr.close()
            lab.close()
            w_forged.shutdown()

    def test_blocker1_negative_crypto_replay_binding_and_positive_signed_fixture(self):
        """Wrong key, tampered receipt, expired/stale, future, over-TTL, machine/SSH/manifest/perimeter mismatch, symlink/world-writable key fail closed; valid signed fixture passes."""
        priv_ok, pub_ok = generate_verifier_keypair_pem()
        priv_wrong, _pub_wrong = generate_verifier_keypair_pem()
        mid = '1' * 32
        ssh_pin = 'SHA256:' + 'A' * 43
        manifest_sha = '2' * 64
        now_s = int(time.time())

        valid_receipt = _signed_fixture_receipt(
            priv_ok,
            machine_id=mid,
            os_family='linux',
            ssh_host_key_sha256=ssh_pin,
            worker_manifest_sha256=manifest_sha,
            network_perimeter_id='vlan-isolated-99',
            now=now_s,
        )

        # Positive signed fixture (explicitly marked NOT a live network probe!)
        ver = verify_network_isolation_receipt(
            valid_receipt,
            trusted_public_key_pem=pub_ok,
            expected_machine_id=mid,
            expected_os_family='linux',
            expected_ssh_host_key_sha256=ssh_pin,
            expected_worker_manifest_sha256=manifest_sha,
            expected_network_perimeter_id='vlan-isolated-99',
            now=now_s,
        )
        self.assertTrue(ver['verified'])
        self.assertTrue(ver['fixture_attestation'])
        self.assertFalse(ver['live_network_probe_performed'])

        # 1) Wrong signing key
        wrong_key_receipt = _signed_fixture_receipt(priv_wrong, machine_id=mid, os_family='linux', now=now_s)
        with self.assertRaises(PrivilegeDenied) as cm:
            verify_network_isolation_receipt(wrong_key_receipt, trusted_public_key_pem=pub_ok, expected_machine_id=mid, expected_os_family='linux', now=now_s)
        self.assertEqual(cm.exception.code, 'network_isolation_signature_invalid')

        # 2) Tampered claims after signing
        tampered = copy.deepcopy(valid_receipt)
        tampered['claims']['network_perimeter_id'] = 'vlan-other'
        with self.assertRaises(PrivilegeDenied) as cm:
            verify_network_isolation_receipt(tampered, trusted_public_key_pem=pub_ok, expected_machine_id=mid, expected_os_family='linux', now=now_s)
        self.assertEqual(cm.exception.code, 'network_isolation_signature_invalid')

        # 3) Expired / stale replay
        expired = _signed_fixture_receipt(priv_ok, machine_id=mid, issued_offset=-7200, expires_offset=-5, now=now_s)
        with self.assertRaises(PrivilegeDenied) as cm:
            verify_network_isolation_receipt(expired, trusted_public_key_pem=pub_ok, expected_machine_id=mid, expected_os_family='linux', now=now_s)
        self.assertEqual(cm.exception.code, 'network_isolation_expired')

        # 4) Future-dated receipt
        future = _signed_fixture_receipt(priv_ok, machine_id=mid, issued_offset=3600, expires_offset=7200, now=now_s)
        with self.assertRaises(PrivilegeDenied) as cm:
            verify_network_isolation_receipt(future, trusted_public_key_pem=pub_ok, expected_machine_id=mid, expected_os_family='linux', now=now_s)
        self.assertEqual(cm.exception.code, 'network_isolation_future_dated')

        # 5) Over-long TTL (> 24h)
        over_ttl = _signed_fixture_receipt(priv_ok, machine_id=mid, issued_offset=-10, expires_offset=100000, now=now_s)
        with self.assertRaises(PrivilegeDenied) as cm:
            verify_network_isolation_receipt(over_ttl, trusted_public_key_pem=pub_ok, expected_machine_id=mid, expected_os_family='linux', now=now_s)
        self.assertEqual(cm.exception.code, 'network_isolation_ttl_invalid')

        # 6) Guest machine_id changed
        with self.assertRaises(PrivilegeDenied) as cm:
            verify_network_isolation_receipt(valid_receipt, trusted_public_key_pem=pub_ok, expected_machine_id='9' * 32, expected_os_family='linux', now=now_s)
        self.assertEqual(cm.exception.code, 'network_isolation_machine_mismatch')

        # 7) SSH host key pin changed
        with self.assertRaises(PrivilegeDenied) as cm:
            verify_network_isolation_receipt(valid_receipt, trusted_public_key_pem=pub_ok, expected_machine_id=mid, expected_os_family='linux', expected_ssh_host_key_sha256='SHA256:' + 'Z' * 43, now=now_s)
        self.assertEqual(cm.exception.code, 'network_isolation_ssh_key_mismatch')

        # 8) Worker manifest changed
        with self.assertRaises(PrivilegeDenied) as cm:
            verify_network_isolation_receipt(valid_receipt, trusted_public_key_pem=pub_ok, expected_machine_id=mid, expected_os_family='linux', expected_worker_manifest_sha256='3' * 64, now=now_s)
        self.assertEqual(cm.exception.code, 'network_isolation_manifest_mismatch')

        # 9) Network perimeter changed
        with self.assertRaises(PrivilegeDenied) as cm:
            verify_network_isolation_receipt(valid_receipt, trusted_public_key_pem=pub_ok, expected_machine_id=mid, expected_os_family='linux', expected_network_perimeter_id='vlan-other', now=now_s)
        self.assertEqual(cm.exception.code, 'network_isolation_perimeter_mismatch')

        # 10) Absent key / symlinked key / world-writable key file
        with self.assertRaises(PrivilegeDenied) as cm:
            verify_network_isolation_receipt(valid_receipt, expected_machine_id=mid, expected_os_family='linux', now=now_s)
        self.assertEqual(cm.exception.code, 'network_isolation_verifier_key_missing')

        key_file = self.root / 'trusted.pub'
        key_file.write_text(pub_ok, encoding='utf-8')
        key_file.chmod(0o666)
        with self.assertRaises(PrivilegeDenied) as cm:
            verify_network_isolation_receipt(valid_receipt, trusted_public_key_path=key_file, expected_machine_id=mid, expected_os_family='linux', now=now_s)
        self.assertEqual(cm.exception.code, 'unsafe_verifier_key_file')

        key_file.chmod(0o600)
        sym_key = self.root / 'sym.pub'
        sym_key.symlink_to(key_file)
        with self.assertRaises(PrivilegeDenied) as cm:
            verify_network_isolation_receipt(valid_receipt, trusted_public_key_path=sym_key, expected_machine_id=mid, expected_os_family='linux', now=now_s)
        self.assertEqual(cm.exception.code, 'symlink_escape')

        # Proper 0o600 key file works cleanly!
        ver_file = verify_network_isolation_receipt(
            valid_receipt, trusted_public_key_path=key_file,
            expected_machine_id=mid, expected_os_family='linux',
            expected_ssh_host_key_sha256=ssh_pin, expected_worker_manifest_sha256=manifest_sha,
            expected_network_perimeter_id='vlan-isolated-99', now=now_s,
        )
        self.assertTrue(ver_file['verified'])


class Stage6CR2Blocker2RealEngineerFlowTests(unittest.TestCase):
    """Blocker 2: Real model -> Yardımcı Mühendis -> operator approval -> GUI grant -> Worker / bubblewrap flow."""

    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication(['test_stage6c_r2'])

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir='/tmp', prefix='s6cr2-eng-')
        self.root = Path(self.tmp.name)
        self.target = self.root / 'sample.elf'
        self.target.write_bytes(b'\x7fELF' + b'\x00' * 128)
        self.target_sha = digest_file(self.target)
        self.fake_engine = self.root / 'fake-engine.sh'
        self.fake_engine.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
        self.fake_engine.chmod(0o700)
        self.isolated_ws = self.root / 'isolated-dev-copy'
        self.isolated_ws.mkdir(mode=0o700)
        (self.isolated_ws / 'calc.py').write_text('def val():\n    return 1\n', encoding='utf-8')
        self.fake_main = self.root / 'protected-main'
        self.fake_main.mkdir(mode=0o700)
        self._old_cfg = os.environ.get('REHKC_CONFIG_DIR')
        self._old_data = os.environ.get('REHKC_DATA_DIR')
        os.environ['REHKC_CONFIG_DIR'] = str(self.root / 'cfg')
        os.environ['REHKC_DATA_DIR'] = str(self.root / 'data')

    def tearDown(self):
        if self._old_cfg is None:
            os.environ.pop('REHKC_CONFIG_DIR', None)
        else:
            os.environ['REHKC_CONFIG_DIR'] = self._old_cfg
        if self._old_data is None:
            os.environ.pop('REHKC_DATA_DIR', None)
        else:
            os.environ['REHKC_DATA_DIR'] = self._old_data
        self.tmp.cleanup()

    def _create_engineer_run(self, job_dir: Path, lm_base: str, model_name: str, *, lab_selection=None):
        job_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        state_path = job_dir / 'state.sqlite'
        eng_profile = _lm_profile(model_name, lm_base)
        eng_policy = default_engineer_policy(
            self.target_sha,
            mode=MODE_BOUNDED_ACTION,
            profile=eng_profile,
            allowed_operations=['functions'],
            max_invocations=6,
            max_executed_actions=4,
        )
        tools = AgentTools(str(self.fake_engine))
        model = LocalModelAdapter('lmstudio', lm_base, model_name, context=16384, output_tokens=1024)
        reg = registry_for(tools, model)
        register_routing_operations(reg)
        register_engineer_privilege_operations(reg)
        auth = local_authority(reg)
        cfg = configuration_for(tools, model, 'Stage 6C-R2 real engineer privileged flow test', rounds=2)
        cfg['workflow'] = GOAL_SCHEMA
        cfg['engineer_policy'] = eng_policy
        if lab_selection is not None:
            cfg['lab_selection'] = lab_selection['binding']
        store = EvidenceStore(state_path)
        coord = RunCoordinator(self.target, store, reg, auth, configuration=cfg, window_seconds=180)
        # Seed one visible evidence row so proposals can cite a real evidence_ref
        seed_ref = coord.master.record('header', 'header_observation', {'format': 'ELF', 'sha256': self.target_sha})

        # Write matching run.json + engineer-policy.json so GoalDialog._refresh() works identically to production
        ep_path = job_dir / 'engineer-policy.json'
        ep_path.write_text(json.dumps(eng_policy, indent=2) + '\n', encoding='utf-8')
        ep_path.chmod(0o600)
        rec = {
            'schema': GOAL_SCHEMA,
            'target': str(self.target.resolve()),
            'engine': str(self.fake_engine.resolve()),
            'goal': 'Stage 6C-R2 real engineer privileged flow test',
            'provider': 'lmstudio',
            'base': lm_base,
            'model': model_name,
            'cloud_model': '',
            'run_id': coord.run_id,
            'engineer_policy': eng_policy,
            'engineer_policy_sha256': fingerprint(eng_policy),
        }
        (job_dir / 'run.json').write_text(json.dumps(rec, indent=2) + '\n', encoding='utf-8')
        (job_dir / 'run.json').chmod(0o600)
        return store, coord, tools, state_path, seed_ref, rec

    def test_blocker2_real_model_engineer_lab_and_self_dev_end_to_end_via_privilege_bridge(self):
        """ACTUAL invoke_engineer -> immutable proposal -> separate operator approval -> GUI grant -> execute_engineer_action -> real Worker RPC & real bubblewrap."""
        model_name = 's6cr2-det-engineer'
        next_response = {'payload': None}

        def responder(body):
            # Verify ZERO ambient tools are ever sent on the wire!
            self.assertNotIn('tools', body)
            self.assertIn('response_format', body)
            content = json.dumps(next_response['payload'], ensure_ascii=False)
            return 200, {
                'id': 'chatcmpl-s6cr2',
                'model': model_name,
                'choices': [{'index': 0, 'message': {'role': 'assistant', 'content': content}, 'finish_reason': 'stop'}],
                'usage': {'prompt_tokens': 120, 'completion_tokens': 80, 'total_tokens': 200},
            }

        lm = _LoopbackLMStudio(model_name, responder)
        w_lin = _start_linux_prod_worker(self.root / 'w-lin', self.target, signed_isolation=True)
        lab_client = LabTools(w_lin.profile)
        job_dir = self.root / 'eng-job-1'
        store, coord, tools, state_path, seed_ref, rec = self._create_engineer_run(
            job_dir, lm.base, model_name,
        )
        dlg = GoalDialog(None, str(self.target), str(self.fake_engine), {})
        try:
            dlg.job_dir = job_dir
            dlg.state_path = state_path
            dlg.run_id = coord.run_id
            dlg.record = rec
            dlg.attach_lab_client(lab_client)
            pp = dlg.privilege_panel
            pp.protected_main_roots = (str(self.fake_main),)
            pp._confirm_callback = lambda kind, ctx: {
                'confirmed': True,
                'consent_acknowledged': True,
                'reason': f'Operator GUI approved {kind} for real engineer orchestration',
            }
            pp.bind_durable_run(
                job_dir=job_dir, state_path=state_path, run_id=coord.run_id,
                target_sha256=self.target_sha, run_state='running', run_fence=coord.fence,
            )
            pp.set_lab_context(
                w_lin.selection,
                guest_os={'family': 'linux', 'trusted': True},
                guest_network_isolation_verified=True,
                network_isolation_receipt=w_lin.receipt,
                trusted_verifier_public_key_pem=w_lin.pub_pem,
                require_live_probe=False,
            )

            # 1) DEFAULT OFF: Both grants OFF -> model schema must NOT include lab.guest.* or self_dev.*!
            next_response['payload'] = {
                'diagnosis': 'Grants are currently OFF; proposing only static read-only functions.',
                'critique': 'No privileged action requested while grants are OFF.',
                'evidence_refs': [seed_ref],
                'proposed_actions': [{
                    'action': {'operation': 'functions', 'procedure': ''},
                    'purpose': 'Inspect symbols',
                    'expected_evidence': 'Function list',
                    'evidence_refs': [seed_ref],
                }],
                'recommended_next_steps': ['Await operator privilege grant if guest intervention needed.'],
                'limitations': ['No ambient tools.'],
            }
            r_off = invoke_engineer(coord, 'Check default OFF schema', focus_refs=[seed_ref], request_nonce='n-off', privilege_bridge=dlg.privilege_bridge)
            schema_sent_off = json.dumps(lm.requests[-1]['response_format'])
            self.assertNotIn('lab.guest.', schema_sent_off)
            self.assertNotIn('self_dev.', schema_sent_off)
            self.assertEqual(r_off['proposal']['proposed_actions'][0]['action']['operation'], 'functions')

            # 2) Operator enables LAB Full Authority in GUI -> REAL invoke_engineer proposes lab.guest.file_write + lab.guest.command_exec!
            pp.lab_full_checkbox.setChecked(True)
            self.assertTrue(pp.lab_full_checkbox.isChecked())
            self.assertFalse(pp.self_dev_checkbox.isChecked())

            next_response['payload'] = {
                'diagnosis': 'Need to write diagnostic script and run uname inside isolated Linux guest.',
                'critique': 'Requires separate per-action operator approval before execution.',
                'evidence_refs': [seed_ref],
                'proposed_actions': [
                    {
                        'action': {
                            'operation': GUEST_OP_FILE_WRITE,
                            'path': '/work/eng-note.txt',
                            'content': 'ENGINEER_REAL_FLOW_OK',
                            'overwrite': True,
                            'use_guest_elevation': False,
                        },
                        'purpose': 'Write diagnostic marker inside isolated guest',
                        'expected_evidence': 'File written in guest execution root',
                        'evidence_refs': [seed_ref],
                    },
                    {
                        'action': {
                            'operation': GUEST_OP_COMMAND_EXEC,
                            'shell': 'sh',
                            'command': 'uname -a',
                            'working_dir': '/work',
                            'timeout_seconds': 15,
                            'use_guest_elevation': False,
                        },
                        'purpose': 'Collect guest kernel version inside isolated guest',
                        'expected_evidence': 'Command exit 0 + stdout',
                        'evidence_refs': [seed_ref],
                    },
                ],
                'recommended_next_steps': ['Operator reviews and approves each action separately.'],
                'limitations': ['Remote rollback not guaranteed.'],
            }
            r_lab = dlg.invoke_assistant_engineer_in_session(
                coord, 'Propose Linux guest file write and diagnostic command', focus_refs=[seed_ref], request_nonce='n-lab',
            )
            lab_prop_ref = r_lab['proposal_ref']
            # invoke_engineer MUST NOT execute anything!
            self.assertFalse((w_lin.exec_root / 'work' / 'eng-note.txt').exists())
            self.assertEqual(len(w_lin.recorded_calls), 0)
            schema_sent_lab = json.dumps(lm.requests[-1]['response_format'])
            self.assertIn('lab.guest.file_write', schema_sent_lab)
            self.assertNotIn('self_dev.', schema_sent_lab)  # Self-Dev is still OFF!

            # GUI proposals table reflects the [LAB Tam Yetki] badge honestly
            self.assertGreaterEqual(dlg.engineer_proposals_table.rowCount(), 2)
            self.assertIn('[LAB Tam Yetki]', dlg.engineer_proposals_table.item(1, 2).text())

            # Without separate operator approval -> execute_engineer_action MUST FAIL CLOSED even though GUI grant IS ON!
            with self.assertRaises(RecoveryRequired):
                execute_engineer_action(coord, tools, lab_prop_ref, 0, privilege_bridge=dlg.privilege_bridge)
            self.assertFalse((w_lin.exec_root / 'work' / 'eng-note.txt').exists())

            # Missing privilege_bridge -> MUST FAIL CLOSED even after separate operator approval!
            dec0 = record_engineer_action_decision(
                state_path, coord.run_id, lab_prop_ref, 0, 'approved',
                reason='Operator approved guest file write', coordinator=coord,
            )
            with self.assertRaises(PrivilegeDenied) as cm_nobridge:
                execute_engineer_action(coord, tools, lab_prop_ref, 0, approval_ref=dec0['decision_ref'], privilege_bridge=None)
            self.assertEqual(cm_nobridge.exception.code, 'missing_privilege_bridge')

            # REAL execution via execute_engineer_action -> RunCoordinator.execute('engineer.execute_privileged') -> Worker HMAC RPC!
            exec_fw = execute_engineer_action(
                coord, tools, lab_prop_ref, 0, approval_ref=dec0['decision_ref'], privilege_bridge=dlg.privilege_bridge,
            )
            self.assertEqual(exec_fw['status'], 'executed')
            self.assertEqual(exec_fw['privileged_grant_type'], GRANT_TYPE_LAB_FULL)
            self.assertEqual((w_lin.exec_root / 'work' / 'eng-note.txt').read_text(encoding='utf-8'), 'ENGINEER_REAL_FLOW_OK')

            # Also approve & execute action 1 (lab.guest.command_exec) via GoalDialog in-session production method!
            exec_cmd = dlg.execute_privileged_engineer_action_in_session(
                lab_prop_ref, 1, reason='Operator approved guest command via GUI', coordinator=coord, tools=tools,
            )
            self.assertEqual(exec_cmd['status'], 'executed')
            self.assertEqual(len(w_lin.recorded_calls), 1)
            self.assertEqual(w_lin.recorded_calls[0]['argv'], ['/bin/sh', '-c', 'uname -a'])

            # 3) Operator enables Self-Dev in GUI on isolated workspace -> REAL invoke_engineer proposes self_dev.file_write + self_dev.command_exec!
            pp.self_dev_workspace_edit.setText(str(self.isolated_ws))
            pp.self_dev_checkbox.setChecked(True)
            self.assertTrue(pp.self_dev_checkbox.isChecked())

            next_response['payload'] = {
                'diagnosis': 'Update calc.py in isolated dev copy and verify inside bubblewrap sandbox.',
                'critique': 'Requires separate per-action operator approval; never promotes to main.',
                'evidence_refs': [seed_ref],
                'proposed_actions': [
                    {
                        'action': {
                            'operation': 'self_dev.file_write',
                            'rel_path': 'calc.py',
                            'content': 'def val():\n    return 42\n',
                        },
                        'purpose': 'Update calc.py return value in isolated dev workspace',
                        'expected_evidence': 'Isolated file hash updated',
                        'evidence_refs': [seed_ref],
                    },
                    {
                        'action': {
                            'operation': 'self_dev.command_exec',
                            'argv': ['/usr/bin/python3', '-c', 'import calc; assert calc.val() == 42; print("ENG_BWRAP_OK")'],
                        },
                        'purpose': 'Run verification test inside bubblewrap sandbox',
                        'expected_evidence': 'Exit 0 + ENG_BWRAP_OK',
                        'evidence_refs': [seed_ref],
                    },
                ],
                'recommended_next_steps': ['Review diff before any separate promotion workflow.'],
                'limitations': ['Does not promote to main.'],
            }
            r_sd = dlg.invoke_assistant_engineer_in_session(
                coord, 'Propose isolated self-dev edit and bubblewrap test', focus_refs=[seed_ref], request_nonce='n-sd',
            )
            sd_prop_ref = r_sd['proposal_ref']
            # Nothing written before operator approval!
            self.assertIn('return 1', (self.isolated_ws / 'calc.py').read_text(encoding='utf-8'))

            exec_sd_w = dlg.execute_privileged_engineer_action_in_session(
                sd_prop_ref, 0, reason='Operator approved self-dev file write', coordinator=coord, tools=tools,
            )
            self.assertEqual(exec_sd_w['status'], 'executed')
            self.assertEqual(exec_sd_w['privileged_grant_type'], GRANT_TYPE_SELF_DEV)
            self.assertIn('return 42', (self.isolated_ws / 'calc.py').read_text(encoding='utf-8'))

            sb_cap = probe_os_sandbox_capability()
            self.assertTrue(sb_cap['available'])
            exec_sd_cmd = dlg.execute_privileged_engineer_action_in_session(
                sd_prop_ref, 1, reason='Operator approved self-dev bwrap test', coordinator=coord, tools=tools,
            )
            self.assertEqual(exec_sd_cmd['status'], 'executed')
            self.assertEqual(exec_sd_cmd['result']['exit_code'], 0)
            self.assertTrue(exec_sd_cmd['result']['sandbox_enforced'])
            self.assertIn('ENG_BWRAP_OK', exec_sd_cmd['result']['stdout'])

            # 4) Verify durable state.sqlite evidence trail AND 0o600 privilege-audit.sqlite!
            snap = read_state(state_path)
            ea = summarize_engineer_activity(snap)
            self.assertEqual(ea['actions_executed'], 4)
            # Every engineer_action_result explicitly keeps replaces_critic=False and modifies_goal_verified=False!
            eng_results = [e for e in snap['evidence'] if e['kind'] == 'engineer_action_result']
            self.assertEqual(len(eng_results), 4)
            for er in eng_results:
                self.assertFalse(er['payload']['replaces_critic'])
                self.assertFalse(er['payload']['modifies_goal_verified'])
            # Durable privilege-audit.sqlite is 0o600 and records all grants & executions
            audit_db = durable_privilege_audit_path(state_path)
            self.assertEqual(stat.S_IMODE(audit_db.stat().st_mode), 0o600)
            audit_sum = read_privilege_audit_summary(audit_db, run_id=coord.run_id)
            self.assertFalse(audit_sum['live_grants_restored'])
            self.assertGreaterEqual(len(audit_sum['events']), 4)
        finally:
            dlg.close()
            coord.close(completed=False, reason='test cleanup')
            store.close()
            lab_client.close()
            w_lin.shutdown()
            lm.close()

    def test_blocker2_negative_boundaries_revocation_cross_grant_unverified_net_and_no_autofallback(self):
        """Negative security matrix through ACTUAL engineer state machine: revocation, cross-grant, denied, unverified net, model tampering, fence/run/completed/cancelled, 429 no auto-fallback, AgentTools rejection."""
        model_name = 's6cr2-neg-engineer'
        mode_resp = {'status': 200, 'payload': None}

        def responder(body):
            if mode_resp['status'] != 200:
                return mode_resp['status'], {'error': {'message': 'simulated rate limit'}}
            return 200, {
                'id': 'chatcmpl-neg',
                'model': model_name,
                'choices': [{'index': 0, 'message': {'role': 'assistant', 'content': json.dumps(mode_resp['payload'])}, 'finish_reason': 'stop'}],
                'usage': {'prompt_tokens': 50, 'completion_tokens': 40, 'total_tokens': 90},
            }

        lm = _LoopbackLMStudio(model_name, responder)
        # Worker with FORGED/UNVERIFIED network isolation
        w_uniso = _start_linux_prod_worker(self.root / 'w-uniso', self.target, signed_isolation=False)
        lab_uniso = LabTools(w_uniso.profile)
        job_dir = self.root / 'eng-neg-job'
        store, coord, tools, state_path, seed_ref, rec = self._create_engineer_run(job_dir, lm.base, model_name)
        dlg = GoalDialog(None, str(self.target), str(self.fake_engine), {})
        try:
            dlg.job_dir = job_dir
            dlg.state_path = state_path
            dlg.run_id = coord.run_id
            dlg.record = rec
            dlg.attach_lab_client(lab_uniso)
            pp = dlg.privilege_panel
            pp.protected_main_roots = (str(self.fake_main),)
            pp._confirm_callback = lambda kind, ctx: {
                'confirmed': True,
                'consent_acknowledged': True,
                'reason': f'Operator GUI approved {kind} for negative matrix',
            }
            pp.bind_durable_run(
                job_dir=job_dir, state_path=state_path, run_id=coord.run_id,
                target_sha256=self.target_sha, run_state='running', run_fence=coord.fence,
            )
            pp.set_lab_context(
                w_uniso.selection,
                guest_os={'family': 'linux', 'trusted': True},
                guest_network_isolation_verified=False,
            )

            # 1) Static AgentTools & default validate_engineer_action ALWAYS reject lab.guest.* and self_dev.*!
            for bad_op in ('lab.guest.file_write', 'lab.guest.command_exec', 'self_dev.file_write', 'self_dev.command_exec'):
                with self.assertRaises(PermissionError):
                    validate_action({'operation': bad_op, 'path': '/tmp/x'})
                with self.assertRaises(ValueError):
                    validate_engineer_action({'operation': bad_op, 'path': '/tmp/x'}, allow_privileged=False)

            # 2) Model trying to forge grant_token / switch guest / switch workspace / run git push -> REJECTED!
            for bad_priv in (
                {'operation': 'lab.guest.file_list', 'path': '/work', 'use_guest_elevation': False, 'grant_token': {'mac': 'x'}},
                {'operation': 'lab.guest.file_list', 'path': '/work', 'use_guest_elevation': False, 'worker_id': 'a' * 32},
                {'operation': 'self_dev.file_write', 'rel_path': 'a.py', 'content': 'x', 'workspace_root': '/tmp/other'},
                {'operation': 'self_dev.file_write', 'rel_path': '../escape.py', 'content': 'x'},
                {'operation': 'self_dev.command_exec', 'argv': ['git', 'push', 'origin', 'main']},
                {'operation': 'self_dev.command_exec', 'argv': ['git', 'merge', 'main']},
            ):
                with self.assertRaises(ValueError):
                    validate_engineer_action(bad_priv, allow_privileged=True)

            # 3) Enable LAB grant on UNVERIFIED network guest:
            #    Model proposes lab.guest.command_exec (inadmissible!) AND read-only lab.guest.file_list (admissible, then revoked).
            pp.lab_full_checkbox.setChecked(True)
            mode_resp['payload'] = {
                'diagnosis': 'Proposing guest command (must fail network isolation) and read-only file list.',
                'critique': 'Testing unverified network isolation and revocation boundaries.',
                'evidence_refs': [seed_ref],
                'proposed_actions': [
                    {
                        'action': {
                            'operation': GUEST_OP_COMMAND_EXEC,
                            'shell': 'sh',
                            'command': 'echo blocked',
                            'working_dir': '/work',
                            'timeout_seconds': 10,
                            'use_guest_elevation': False,
                        },
                        'purpose': 'Attempt command on unverified network guest',
                        'expected_evidence': 'Should be marked inadmissible',
                        'evidence_refs': [seed_ref],
                    },
                    {
                        'action': {
                            'operation': 'lab.guest.file_list',
                            'path': '/work',
                            'use_guest_elevation': False,
                        },
                        'purpose': 'Read-only file list that will be revoked before execution',
                        'expected_evidence': 'Blocked after revoke',
                        'evidence_refs': [seed_ref],
                    },
                ],
                'recommended_next_steps': ['Verify isolation first.'],
                'limitations': ['Unverified network isolation.'],
            }
            r_uniso = invoke_engineer(coord, 'Test unverified net + revocation', focus_refs=[seed_ref], request_nonce='neg-1', privilege_bridge=dlg.privilege_bridge)
            p_ref = r_uniso['proposal_ref']
            items = r_uniso['proposal']['proposed_actions']
            # Action 0 (command_exec) MUST be marked inadmissible with guest_network_isolation_unverified!
            self.assertFalse(items[0]['admissible'])
            self.assertEqual(items[0]['rejection_reason'], 'guest_network_isolation_unverified')
            with self.assertRaises(RecoveryRequired):
                record_engineer_action_decision(state_path, coord.run_id, p_ref, 0, 'approved', coordinator=coord)

            # Mutating file_write on unverified network guest MUST ALSO be marked inadmissible!
            mode_resp['payload'] = {
                'diagnosis': 'Proposing mutating file_write on unverified network guest.',
                'critique': 'Must be marked inadmissible without signed network isolation.',
                'evidence_refs': [seed_ref],
                'proposed_actions': [
                    {
                        'action': {
                            'operation': GUEST_OP_FILE_WRITE,
                            'path': '/work/will-be-blocked-netiso.txt',
                            'content': 'never-written',
                            'overwrite': True,
                            'use_guest_elevation': False,
                        },
                        'purpose': 'Attempt mutating file write on unverified network guest',
                        'expected_evidence': 'Should be marked inadmissible without network isolation',
                        'evidence_refs': [seed_ref],
                    },
                ],
                'recommended_next_steps': ['Verify isolation first.'],
                'limitations': ['Unverified network isolation.'],
            }
            r_fw_blk = invoke_engineer(coord, 'Test unverified net file_write', focus_refs=[seed_ref], request_nonce='neg-1b', privilege_bridge=dlg.privilege_bridge)
            self.assertFalse(r_fw_blk['proposal']['proposed_actions'][0]['admissible'])
            self.assertEqual(r_fw_blk['proposal']['proposed_actions'][0]['rejection_reason'], 'guest_network_isolation_unverified')

            # Action 1 (read-only file_list) is approved by operator, THEN operator revokes LAB GUI grant -> execution MUST FAIL CLOSED!
            dec1 = record_engineer_action_decision(state_path, coord.run_id, p_ref, 1, 'approved', coordinator=coord)
            pp.lab_revoke_button.click()
            self.assertFalse(pp.lab_full_checkbox.isChecked())
            with self.assertRaises(PrivilegeDenied) as cm_rev:
                execute_engineer_action(coord, tools, p_ref, 1, approval_ref=dec1['decision_ref'], privilege_bridge=dlg.privilege_bridge)
            self.assertEqual(cm_rev.exception.code, 'default_off')
            self.assertFalse((w_uniso.exec_root / 'work' / 'will-be-blocked-netiso.txt').exists())

            # 4) Cross-grant bleed: Enable ONLY Self-Dev (LAB stays OFF) -> approved LAB proposal action 1 MUST STILL FAIL CLOSED!
            pp.self_dev_workspace_edit.setText(str(self.isolated_ws))
            pp.self_dev_checkbox.setChecked(True)
            with self.assertRaises(PrivilegeDenied) as cm_cross:
                execute_engineer_action(coord, tools, p_ref, 1, approval_ref=dec1['decision_ref'], privilege_bridge=dlg.privilege_bridge)
            self.assertEqual(cm_cross.exception.code, 'default_off')

            # 5) Operator denial on Self-Dev proposal blocks execution permanently
            mode_resp['payload'] = {
                'diagnosis': 'Proposing self_dev file write to test operator denial & fence mismatch.',
                'critique': 'Testing denial & fence.',
                'evidence_refs': [seed_ref],
                'proposed_actions': [
                    {
                        'action': {'operation': 'self_dev.file_write', 'rel_path': 'denied.py', 'content': 'NO=1\n'},
                        'purpose': 'Denied write',
                        'expected_evidence': 'None',
                        'evidence_refs': [seed_ref],
                    },
                    {
                        'action': {'operation': 'self_dev.file_write', 'rel_path': 'fenced.py', 'content': 'NO=2\n'},
                        'purpose': 'Fence test write',
                        'expected_evidence': 'None',
                        'evidence_refs': [seed_ref],
                    },
                ],
                'recommended_next_steps': [],
                'limitations': [],
            }
            r_sd_neg = invoke_engineer(coord, 'Test denial and fence', focus_refs=[seed_ref], request_nonce='neg-2', privilege_bridge=dlg.privilege_bridge)
            sd_p_ref = r_sd_neg['proposal_ref']
            record_engineer_action_decision(state_path, coord.run_id, sd_p_ref, 0, 'denied', reason='operator rejected', coordinator=coord)
            with self.assertRaises(RecoveryRequired):
                execute_engineer_action(coord, tools, sd_p_ref, 0, privilege_bridge=dlg.privilege_bridge)
            self.assertFalse((self.isolated_ws / 'denied.py').exists())

            # 6) Stale fence mismatch: approve action 1, then bump coord.fence -> admit/execute MUST FAIL CLOSED!
            dec_f = record_engineer_action_decision(state_path, coord.run_id, sd_p_ref, 1, 'approved', coordinator=coord)
            orig_fence = coord.fence
            coord.fence = orig_fence + 1
            try:
                with self.assertRaises(PrivilegeDenied) as cm_fence:
                    admit_engineer_action(coord, sd_p_ref, 1, approval_ref=dec_f['decision_ref'], privilege_bridge=dlg.privilege_bridge)
                self.assertEqual(cm_fence.exception.code, 'lifecycle_fence_mismatch')
            finally:
                coord.fence = orig_fence

            # 7) Model failure (HTTP 429) -> auto_fallback_attempted=False, fails closed with ZERO silent switch!
            mode_resp['status'] = 429
            with self.assertRaises(RecoveryRequired):
                invoke_engineer(coord, 'Trigger 429 rate limit', focus_refs=[seed_ref], request_nonce='neg-429', privilege_bridge=dlg.privilege_bridge)
            snap_429 = read_state(state_path)
            fails = [e for e in snap_429['evidence'] if e['kind'] == 'engineer_invocation_failed']
            self.assertTrue(fails)
            self.assertFalse(fails[-1]['payload']['auto_fallback_attempted'])

            # 8) Cancelled run -> admit/execute MUST FAIL CLOSED!
            coord.close(completed=False, reason='pause before cancel')
            cancel_run(state_path, coord.run_id, reason='operator cancelled test run')
            with self.assertRaises(RecoveryRequired):
                admit_engineer_action(coord, sd_p_ref, 1, approval_ref=dec_f['decision_ref'], privilege_bridge=dlg.privilege_bridge)
        finally:
            dlg.close()
            try:
                coord.close(completed=False, reason='final cleanup')
            except Exception:
                pass
            store.close()
            lab_uniso.close()
            w_uniso.shutdown()
            lm.close()


if __name__ == '__main__':
    unittest.main()
