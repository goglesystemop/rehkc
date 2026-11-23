"""Comprehensive end-to-end tests for Generic Operator-Trusted Full-Guest LAB Mode (`rea.lab-trusted-full-guest/1`).

Covers:
  1. First explicit per-LAB operator trust gesture (GUI & CLI); forbids auto/model/profile sources.
  2. Persistence across app restart & Worker session restart with fresh live Worker verification;
     read-only reopened archives keep live grants OFF.
  3. All 4 analytic roles (`planner`, `analyst`, `analyst-review`, `critic`) executing real `lab.guest.*`
     tools via `LlmAnalysis` + `RunCoordinator` + authenticated HTTPS TLS/HMAC `LabService` with zero per-task clicks,
     role attribution in `state.sqlite` & `privilege-audit.sqlite`, and Critic independence preserved.
  4. Yardımcı Mühendis (`assistant-engineer`) auto-admitting `lab.guest.*` on trusted LAB without per-action clicks,
     while keeping `self_dev.*`, `scoped_code_edit`, host ops, and untrusted LABs explicitly gated.
  5. Cross-LAB non-bleed (trusting LAB A gives zero trust to LAB B).
  6. Wrong TLS cert pin, wrong worker/machine/manifest/OS, stale enrollment config, tampered checksum,
     symlink, and unsafe file permissions fail closed.
  7. Model-visible schemas omit ALL grant/HMAC/approval fields; forged model tokens refused; zero secret/MAC leakage in SQLite.
  8. Immediate trust revocation propagates `revoke_privilege` RPC to live Worker and blocks the very next action.
  9. Concurrent runs & monotonic approval epochs isolate grants and reject cross-run/stale-epoch replay.
 10. Untrusted LABs stay strictly default OFF (Stage 6E-R3 preserved).
 11. Protected original VM114 / VM116 / REMnux / Codex hard-denied across store, runtime, and LabDialog GUI.
 12. Malicious / tampered Worker receipts are rejected/quarantined and never imported into `state.sqlite`.
 13. Both Windows AND Linux disposable LAB fixtures work end-to-end (zero Windows SSH forcing, zero VM108 hardcoding).
 14. Pause/resume, Worker session restart, role model reassignment, and mid-pause revocation fail-closed.
 15. Normal static analyzer (`AgentTools`) remains completely unaffected and still refuses `lab.guest.*` / `self_dev.*`.
"""
import copy
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import stat
import sys
import tempfile
import threading
import unittest
from unittest import mock

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / 'app'
if str(APP) not in sys.path:
    sys.path.insert(0, str(APP))

from PyQt5.QtWidgets import QApplication

from rea_agent_tools import validate_action
from rea_durable_analysis import configuration_for, local_authority, registry_for
from rea_engineer_gateway import (
    MODE_BOUNDED_ACTION,
    default_engineer_policy,
    execute_engineer_action,
    invoke_engineer,
    register_engineer_privilege_operations,
)
from rea_lab_client import LabTools
from rea_lab_guest_privilege import (
    ALLOWED_TRUSTED_GUEST_HOST_ROLE,
    FORBIDDEN_MODEL_GUEST_FIELDS,
    GUEST_OP_COMMAND_EXEC,
    GUEST_OP_FILE_DELETE,
    GUEST_OP_FILE_READ,
    GUEST_OP_FILE_WRITE,
    GUEST_PRIVILEGE_PROFILE_SCHEMA,
    LinuxGuestPrivilegeBackend,
    WindowsGuestPrivilegeBackend,
    maybe_register_production_guest_privilege,
    model_guest_action_schemas,
    validate_model_guest_action,
)
from rea_lab_selection import ProfileCatalog, enrollment, trusted_guest_tools, worker_identity as sel_worker_identity
from rea_lab_store import LabStore
from rea_lab_trusted_worker_readiness import DISPOSABLE_LAB_ENROLLMENT_SCHEMA
from rea_lab_worker import LabService, serve
from rea_llm_orchestration import LlmAnalysis
from rea_operations import OperationRegistry
from rea_orchestrator import Context, EvidenceStore
from rea_privilege_grants import (
    GRANT_TYPE_LAB_FULL,
    LAB_AUTHORITY_MODE_DISPOSABLE_FULL,
    PrivilegeDenied,
    PrivilegeGrantManager,
    TRUSTED_LAB_ALL_ROLES,
    TRUSTED_LAB_POLICY_MODE,
    TRUSTED_LAB_POLICY_SCHEMA,
    TrustedLabPolicyStore,
    durable_privilege_audit_path,
)
from rea_privilege_runtime import RunPrivilegeBridge
from rea_role_policy import AUTHORITY, ROLES as ALL_POLICY_ROLES, SCHEMA as ROLE_POLICY_SCHEMA, reassign_role_model, validate_policy
from rea_run_coordinator import RunCoordinator
from rea_task_store import RecoveryRequired
from rehkc_lab_ui import LabDialog
from rehkc_privilege_panel import PrivilegeGrantsPanel

_QT_APP = QApplication.instance() or QApplication([])


def _write_private_json(path: Path, doc: dict) -> Path:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2, sort_keys=True), encoding='utf-8')
    os.chmod(path, 0o600)
    return path


def _make_target(root: Path, name: str = 'sample.bin', data: bytes = b'\x7fELF\x02\x01\x01\x00' + b'TRUSTED_LAB_SAMPLE' * 8) -> tuple[Path, str]:
    p = root / name
    p.write_bytes(data)
    return p, hashlib.sha256(data).hexdigest()


def _generate_self_signed_tls(out_dir: Path) -> tuple[Path, Path, str]:
    """Generate a real ephemeral self-signed TLS cert for 127.0.0.1 and return (cert_path, key_path, sha256)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, '127.0.0.1')])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=2))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.IPv4Address('127.0.0.1'))]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path = out_dir / 'worker.crt'
    key_path = out_dir / 'worker.key'
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    os.chmod(cert_path, 0o600)
    os.chmod(key_path, 0o600)
    cert_sha = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    return cert_path, key_path, cert_sha


def _start_disposable_https_worker(
    root: Path,
    target_path: Path,
    *,
    guest_os: str = 'linux',
    label: str = 'disposable-worker',
    vmid: int = 208,
):
    """Start a real authenticated HTTPS+TLS+HMAC LabService with real disposable guest backend (Windows or Linux)."""
    target_sha = hashlib.sha256(target_path.read_bytes()).hexdigest()
    wroot = root / f'w_{label}_{secrets.token_hex(3)}'
    wroot.mkdir(mode=0o700, parents=True, exist_ok=True)
    guest_exec_root = wroot / 'guest_fs'
    guest_exec_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    key_hex = secrets.token_hex(32)
    key_file = wroot / 'hmac.key'
    key_file.write_text(key_hex, encoding='utf-8')
    os.chmod(key_file, 0o600)

    cert_path, tls_key_path, cert_sha = _generate_self_signed_tls(wroot)

    store = LabStore(wroot / 'state')
    os_name = 'Windows-10-10.0.19045-SP0' if guest_os == 'windows' else 'Linux-6.8.0-generic'

    def _fake_cmd_runner(argv, *, cwd=None, timeout=30, cancel_event=None, elevated=False):
        return {
            'exit_code': 0,
            'stdout': f'mock-{guest_os}-exec({" ".join(str(x) for x in argv[:4])}) elev={elevated}',
            'stderr': '',
            'timed_out': False,
            'cancelled_best_effort': False,
            'elapsed_ms': 4,
            'elevated_requested': bool(elevated),
            'elevation_mechanism': 'windows_system_service' if guest_os == 'windows' else 'sudo_noninteractive',
        }

    gp_cfg = {
        'schema': GUEST_PRIVILEGE_PROFILE_SCHEMA,
        'enabled': True,
        'authority_mode': LAB_AUTHORITY_MODE_DISPOSABLE_FULL,
        'disposable_guest_confirmed': True,
        'host_role': ALLOWED_TRUSTED_GUEST_HOST_ROLE,
        'guest_os_family': guest_os,
        'pinned_machine_id': store.machine_id,
        'execution_root': str(guest_exec_root),
        'elevation': {
            'authorized': True,
            'credential_source': 'windows_system_service' if guest_os == 'windows' else 'test_sudoers',
            'account': r'NT AUTHORITY\SYSTEM' if guest_os == 'windows' else 'root',
        },
    }
    registry = OperationRegistry()
    guest_backend = maybe_register_production_guest_privilege(
        registry,
        {'guest_privilege': gp_cfg, '_guest_privilege_command_runner': _fake_cmd_runner},
        guest_os_family=guest_os,
    )
    assert guest_backend is not None

    clients = {
        'operator': {
            'token_file': str(key_file),
            'realm': 'operator',
            'targets': [target_sha],
            'operations': list(registry.operations),
            'privileges': ['user', 'guest_full'],
        },
    }
    class _OsFixtureLabService(LabService):
        @property
        def identity(self):
            ident = super().identity
            ident['inventory'] = dict(ident['inventory'], os=os_name, architecture='x86_64')
            if guest_os == 'windows':
                ident['inventory']['os_details'] = {
                    'family': 'windows',
                    'system': 'Windows',
                    'release': '10',
                    'version': '10.0.19045',
                    'machine': 'AMD64',
                }
            return ident

    svc = _OsFixtureLabService(
        store,
        registry,
        {target_sha: target_path},
        clients,
        workers=2,
        backend_identity={'guest_privilege': dict(guest_backend.native_identity)},
    )

    server, cleanup = serve(svc, 'https://127.0.0.1:0/rpc', cert=str(cert_path), key=str(tls_key_path))
    port = server.server_address[1]
    endpoint = f'https://127.0.0.1:{port}/rpc'
    t = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.02}, daemon=True)
    t.start()

    enr_doc = {
        'endpoint': endpoint,
        'client_id': 'operator',
        'token_file': str(key_file),
        'expected_worker_id': store.worker_id,
        'ca_file': str(cert_path),
        'expected_ca_cert_sha256': cert_sha,
        'expected_server_cert_sha256': cert_sha,
        'min_tls_version': 'TLSv1.3',
    }
    enr_path = _write_private_json(wroot / 'enrollment.json', enr_doc)
    profile, locator, enr_sha = enrollment(enr_path)
    client = LabTools(profile)
    canonical_worker = sel_worker_identity(client)
    binding = {
        'lab_id': locator,
        'enrollment_sha256': enr_sha,
        'worker': canonical_worker,
    }

    def _stop():
        try:
            client.close()
        except Exception:
            pass
        try:
            server.shutdown()
            server.server_close()
        except Exception:
            pass
        try:
            cleanup()
        except Exception:
            pass
        try:
            svc.close()
            store.close()
        except Exception:
            pass

    return {
        'service': svc,
        'store': store,
        'backend': guest_backend,
        'client': client,
        'server': server,
        'stop': _stop,
        'wroot': wroot,
        'guest_root': guest_exec_root,
        'key_file': key_file,
        'key_hex': key_hex,
        'cert_path': cert_path,
        'cert_sha': cert_sha,
        'endpoint': endpoint,
        'enrollment_path': enr_path,
        'enrollment_doc': enr_doc,
        'enrollment_sha256': enr_sha,
        'binding': binding,
        'selection': {'profile': str(enr_path), 'binding': binding},
        'worker_id': store.worker_id,
        'machine_id': store.machine_id,
        'manifest_sha256': svc.manifest,
        'guest_os': guest_os,
        'os_name': os_name,
        'vmid': vmid,
    }


class _ScriptedMultiRoleModel:
    """Deterministic scripted model adapter emitting valid schema-checked responses per role."""

    def __init__(self, script_by_role: dict, *, model_name: str = 'scripted-role-model'):
        self.script = {k: list(v) for k, v in script_by_role.items()}
        self.model = model_name
        self.provider = 'ollama'
        self.base = 'http://127.0.0.1:11434'
        self.context = 16384
        self.output_tokens = 1024
        self.max_calls = 24
        self.calls = 0
        self.seen_schemas = []
        self.identity = {
            'provider': self.provider,
            'base': self.base,
            'model': self.model,
            'context': self.context,
            'output_tokens': self.output_tokens,
        }

    def complete(self, messages, schema, *, check=None, timeout=30):
        self.calls += 1
        user_payload = json.loads(messages[-1]['content'])
        role = user_payload['role']
        self.seen_schemas.append((role, copy.deepcopy(schema)))
        ev_ids = [e['id'] for e in user_payload.get('evidence') or ()]
        req_refs = list((user_payload.get('decision_constraints') or {}).get('required_evidence_refs') or ())
        queue = self.script.get(role) or []
        if queue:
            entry = queue.pop(0)
            val = entry(user_payload, ev_ids, req_refs) if callable(entry) else copy.deepcopy(entry)
        else:
            refs = sorted(set(req_refs) | (set(ev_ids[-2:]) if ev_ids else set()))
            val = {
                'rationale': f'{role} reviewed observed guest evidence.',
                'evidence_refs': refs,
                'hypotheses': [],
                'actions': [],
                'assessment': 'sufficient' if role == 'critic' else 'insufficient',
            }
        if req_refs:
            val['evidence_refs'] = list(dict.fromkeys([*val.get('evidence_refs', []), *req_refs]))
        return {
            'value': val,
            'model': self.model,
            'transport': dict(self.identity),
            'usage': {'prompt_tokens': 100, 'completion_tokens': 40},
            'elapsed': 0.01,
        }


def _create_durable_run(
    job_dir: Path,
    target_path: Path,
    tools,
    model,
    *,
    goal='Inspect guest environment',
    binding=None,
    engineer_policy=None,
    role_policy=None,
):
    job_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    state_path = job_dir / 'state.sqlite'
    store = EvidenceStore(state_path)
    registry = registry_for(tools, model)
    if engineer_policy is not None:
        from rea_quality_routing import register_routing_operations
        register_routing_operations(registry)
        register_engineer_privilege_operations(registry)
    cfg = configuration_for(tools, model, goal, rounds=2)
    if binding is not None:
        cfg['lab_selection'] = copy.deepcopy(binding)
        cfg['review_order'] = 'analysis_before_critic'
        if getattr(tools, 'guest_os_context', None):
            from rea_lab_os_context import canonical_guest_os_identity
            cfg['lab_guest_os'] = canonical_guest_os_identity(tools.guest_os_context)
    if engineer_policy is not None:
        cfg['engineer_policy'] = engineer_policy
    if role_policy is not None:
        cfg['role_policy'] = role_policy
    machine_id = binding['worker']['machine_id'] if binding else None
    authority = local_authority(registry, machine_id)
    coord = RunCoordinator(target_path, store, registry, authority, configuration=cfg)
    return store, coord, state_path


class OperatorTrustedLabModeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='otlab_')
        self.root = Path(self.tmp.name)
        os.chmod(self.root, 0o700)
        self.target, self.target_sha = _make_target(self.root)
        self.trust_store = TrustedLabPolicyStore(self.root / 'lab-trust')
        self._teardowns = []

    def tearDown(self):
        for fn in reversed(self._teardowns):
            try:
                fn()
            except Exception:
                pass
        self.tmp.cleanup()

    def _spawn_worker(self, *, guest_os='linux', label='lab', vmid=208):
        w = _start_disposable_https_worker(self.root, self.target, guest_os=guest_os, label=label, vmid=vmid)
        self._teardowns.append(w['stop'])
        return w

    # ------------------------------------------------------------------
    # 1. First explicit operator trust gesture, permissions, & forbidden sources
    # ------------------------------------------------------------------
    def test_01_trust_store_explicit_gesture_permissions_and_denials(self):
        w = self._spawn_worker(guest_os='linux', label='lin-a', vmid=208)

        for bad_src in ('model_request', 'profile_load', 'restored_run', 'resume', 'copied_config', 'api_auto'):
            with self.assertRaises(PrivilegeDenied) as ctx:
                self.trust_store.trust_lab(
                    enrollment_path=w['enrollment_path'],
                    enrollment_sha256=w['enrollment_sha256'],
                    lab_id=w['worker_id'],
                    worker_identity=w['binding']['worker'],
                    guest_os_family='linux',
                    actor='operator',
                    consent_acknowledged=True,
                    gesture_source=bad_src,
                    vmid=208,
                )
            self.assertEqual(ctx.exception.code, 'auto_grant_forbidden')

        with self.assertRaises(PrivilegeDenied) as ctx:
            self.trust_store.trust_lab(
                enrollment_path=w['enrollment_path'],
                enrollment_sha256=w['enrollment_sha256'],
                lab_id=w['worker_id'],
                worker_identity=w['binding']['worker'],
                guest_os_family='linux',
                actor='analyst',
                consent_acknowledged=True,
                gesture_source='explicit_gui_operator_gesture',
                vmid=208,
            )
        self.assertEqual(ctx.exception.code, 'non_operator_actor')

        with self.assertRaises(PrivilegeDenied) as ctx:
            self.trust_store.trust_lab(
                enrollment_path=w['enrollment_path'],
                enrollment_sha256=w['enrollment_sha256'],
                lab_id=w['worker_id'],
                worker_identity=w['binding']['worker'],
                guest_os_family='linux',
                actor='operator',
                consent_acknowledged=False,
                gesture_source='explicit_gui_operator_gesture',
                vmid=208,
            )
        self.assertEqual(ctx.exception.code, 'consent_not_acknowledged')

        rec = self.trust_store.trust_lab(
            enrollment_path=w['enrollment_path'],
            enrollment_sha256=w['enrollment_sha256'],
            lab_id=w['worker_id'],
            worker_identity=w['binding']['worker'],
            guest_os_family='linux',
            actor='operator',
            consent_acknowledged=True,
            gesture_source='explicit_gui_operator_gesture',
            vmid=208,
            display_label='Disposable Linux LAB',
        )
        self.assertEqual(rec['schema'], TRUSTED_LAB_POLICY_SCHEMA)
        self.assertEqual(rec['mode'], TRUSTED_LAB_POLICY_MODE)
        self.assertEqual(tuple(rec['allowed_roles']), TRUSTED_LAB_ALL_ROLES)
        self.assertFalse(rec['require_per_action_confirmation'])
        self.assertFalse(rec['rollback_guaranteed'])

        rec_file = self.trust_store.directory / f"{w['enrollment_sha256']}.json"
        self.assertTrue(rec_file.is_file())
        self.assertEqual(stat.S_IMODE(os.lstat(self.trust_store.directory).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.lstat(rec_file).st_mode), 0o600)
        self.assertNotIn(w['key_hex'], rec_file.read_text(encoding='utf-8'))

    # ------------------------------------------------------------------
    # 2. Protected VM114 / VM116 hard deny across store & GUI
    # ------------------------------------------------------------------
    def test_02_protected_vm114_vm116_hard_denied(self):
        w = self._spawn_worker(guest_os='linux', label='prot-check', vmid=209)
        for bad_kwargs in (
            {'vmid': 114},
            {'vmid': '114'},
            {'vmid': 116},
            {'vmid': '0116'},
            {'display_label': 'REMnux-Analysis-Lab'},
            {'display_label': 'Codex-Shared-VM'},
            {'proxmox_vm_hint': {'node': 'pve', 'vmid': 114, 'name': 'vm114'}},
            {'proxmox_vm_hint': {'node': 'pve', 'vmid': 116, 'name': 'vm116'}},
        ):
            with self.assertRaises(PrivilegeDenied) as ctx:
                self.trust_store.trust_lab(
                    enrollment_path=w['enrollment_path'],
                    enrollment_sha256=w['enrollment_sha256'],
                    lab_id=w['worker_id'],
                    worker_identity=w['binding']['worker'],
                    guest_os_family='linux',
                    actor='operator',
                    consent_acknowledged=True,
                    gesture_source='explicit_gui_operator_gesture',
                    **bad_kwargs,
                )
            self.assertEqual(ctx.exception.code, 'protected_vm_forbidden')

    # ------------------------------------------------------------------
    # 3 & 4. Real 4-role orchestrator on Trusted LINUX & WINDOWS LABs (all 4 roles)
    # ------------------------------------------------------------------
    def _run_four_role_trusted_orchestration(self, guest_os: str):
        w = self._spawn_worker(guest_os=guest_os, label=f'roles-{guest_os}', vmid=210 if guest_os == 'linux' else 211)
        self.trust_store.trust_lab(
            enrollment_path=w['enrollment_path'],
            enrollment_sha256=w['enrollment_sha256'],
            lab_id=w['worker_id'],
            worker_identity=w['binding']['worker'],
            guest_os_family=guest_os,
            actor='operator',
            consent_acknowledged=True,
            gesture_source='explicit_gui_operator_gesture',
            vmid=w['vmid'],
        )
        lab_tools = trusted_guest_tools(
            w['enrollment_path'], w['binding'], self.target_sha,
            trust_store=self.trust_store, vmid=w['vmid'],
        )
        self._teardowns.append(lab_tools.close)

        shell_name = 'powershell' if guest_os == 'windows' else 'sh'
        guest_file = str(w['guest_root'] / 'otlab_probe.txt')
        script = {
            'planner': [
                lambda _inp, evs, reqs: {
                    'rationale': 'Planner checks guest identity via command_exec.',
                    'evidence_refs': evs[-1:],
                    'hypotheses': ['Guest Worker responds to planner'],
                    'actions': [{'operation': GUEST_OP_COMMAND_EXEC, 'shell': shell_name, 'command': 'whoami', 'working_dir': '', 'timeout_seconds': 15, 'use_guest_elevation': True}],
                    'assessment': 'insufficient',
                },
            ],
            'analyst': [
                lambda _inp, evs, reqs: {
                    'rationale': 'Analyst writes a benign probe file inside disposable guest.',
                    'evidence_refs': sorted(set(reqs) | set(evs[-2:])),
                    'hypotheses': ['Guest file write succeeds'],
                    'actions': [{'operation': GUEST_OP_FILE_WRITE, 'path': guest_file, 'content': f'hello-{guest_os}', 'overwrite': True, 'use_guest_elevation': False}],
                    'assessment': 'insufficient',
                },
            ],
            'analyst-review': [
                lambda _inp, evs, reqs: {
                    'rationale': 'Analyst-review reads back the written file to confirm.',
                    'evidence_refs': sorted(set(reqs) | set(evs[-2:])),
                    'hypotheses': ['Guest file read matches written payload'],
                    'actions': [{'operation': GUEST_OP_FILE_READ, 'path': guest_file, 'max_bytes': 1024, 'use_guest_elevation': False}],
                    'assessment': 'insufficient',
                },
            ],
            'critic': [
                lambda _inp, evs, reqs: {
                    'rationale': 'Critic runs independent guest cleanup/delete check without altering prior verdict.',
                    'evidence_refs': sorted(set(reqs) | set(evs[-2:])),
                    'hypotheses': [],
                    'actions': [{'operation': GUEST_OP_FILE_DELETE, 'path': guest_file, 'use_guest_elevation': False}],
                    'assessment': 'sufficient',
                },
            ],
        }
        model = _ScriptedMultiRoleModel(script)
        job_dir = self.root / f'job_{guest_os}'
        store, coord, state_path = _create_durable_run(job_dir, self.target, lab_tools, model, binding=w['binding'])
        self._teardowns.append(store.close)
        self._teardowns.append(lambda: coord.close(completed=False))

        mgr = PrivilegeGrantManager(durable_privilege_audit_path(state_path))
        self._teardowns.append(mgr.close)
        grant = mgr.issue_lab_full_grant_from_trusted_lab_policy(
            run_id=coord.run_id,
            target_sha256=self.target_sha,
            trust_store=self.trust_store,
            enrollment_path=w['enrollment_path'],
            enrollment_sha256=w['enrollment_sha256'],
            lab_id=w['worker_id'],
            live_capabilities=lab_tools.capabilities,
            run_lifecycle_fence=coord.fence,
            run_state='active',
            vmid=w['vmid'],
        )
        runtime = {
            'grant_manager': mgr,
            'grant_id': grant['grant_id'],
            'guest_identity': grant['guest_identity'],
            'trust_store': self.trust_store,
            'trust_record': lab_tools.trusted_lab_record,
            'enrollment_path': w['enrollment_path'],
            'enrollment_sha256': w['enrollment_sha256'],
            'lab_id': w['worker_id'],
            'vmid': w['vmid'],
            'proxmox_vm_hint': None,
        }
        analysis = LlmAnalysis(
            coord.master, model, lab_tools,
            goal=f'Verify all 4 roles on trusted {guest_os} LAB',
            rounds=1, ordered_review=True, trusted_lab_runtime=runtime,
        )
        report = analysis.run()
        self.assertFalse(report['goal_verified'])

        # 1) Model-visible schemas NEVER contain any grant/HMAC/approval fields!
        self.assertGreaterEqual(len(model.seen_schemas), 4)
        for role_name, seen_schema in model.seen_schemas:
            schema_txt = json.dumps(seen_schema)
            for forbidden in ('grant_token', 'hmac_key', 'worker_session', 'process_boot_nonce', 'approval_epoch'):
                self.assertNotIn(forbidden, schema_txt, f'{role_name} schema leaked {forbidden}')

        # 2) ALL 4 roles executed their lab.guest.* actions with proper role attribution in state.sqlite!
        ev_rows = store.read(coord.run_id, self.target_sha)
        tool_results = [e for e in ev_rows if e['kind'] == 'tool_result']
        self.assertEqual({e['agent'] for e in tool_results}, {'planner', 'analyst', 'analyst-review', 'critic'})
        self.assertEqual(
            {e['payload']['action']['operation'] for e in tool_results},
            {GUEST_OP_COMMAND_EXEC, GUEST_OP_FILE_WRITE, GUEST_OP_FILE_READ, GUEST_OP_FILE_DELETE},
        )
        # File was written, read back, and deleted cleanly by Critic.
        self.assertFalse(Path(guest_file).exists())

        # 3) Durable privilege-audit.sqlite recorded all 4 roles & zero HMAC key/grant_token leakage!
        audit_events = mgr.read_audit_events(run_id=coord.run_id)
        self.assertEqual(
            {e['actor'] for e in audit_events if e['event_kind'] == 'action_dispatched'},
            {'planner', 'analyst', 'analyst-review', 'critic'},
        )
        state_bytes = state_path.read_bytes()
        audit_bytes = durable_privilege_audit_path(state_path).read_bytes()
        self.assertNotIn(w['key_hex'].encode(), state_bytes)
        self.assertNotIn(w['key_hex'].encode(), audit_bytes)
        self.assertNotIn(b'grant_token', state_bytes)

        tasks = coord.journal.tasks(coord.run_id)
        for tid, row in tasks.items():
            if tid.startswith('guest-tool-'):
                self.assertNotIn('grant_token', json.dumps(row['spec']))

    def test_03_all_four_roles_trusted_linux_lab(self):
        self._run_four_role_trusted_orchestration('linux')

    def test_04_all_four_roles_trusted_windows_lab(self):
        self._run_four_role_trusted_orchestration('windows')

    # ------------------------------------------------------------------
    # 5. Cross-LAB non-bleed, wrong TLS pin, pin drift, stale config, tamper, symlink, & chmod
    # ------------------------------------------------------------------
    def test_05_cross_lab_no_bleed_wrong_tls_and_pin_drift_fail_closed(self):
        lab_a = self._spawn_worker(guest_os='windows', label='vm108-like', vmid=108)
        lab_b = self._spawn_worker(guest_os='linux', label='other-lab', vmid=215)

        self.trust_store.trust_lab(
            enrollment_path=lab_a['enrollment_path'],
            enrollment_sha256=lab_a['enrollment_sha256'],
            lab_id=lab_a['worker_id'],
            worker_identity=lab_a['binding']['worker'],
            guest_os_family='windows',
            actor='operator',
            consent_acknowledged=True,
            gesture_source='explicit_gui_operator_gesture',
            vmid=108,
        )

        # Wrong TLS server_cert_sha256 pin fails closed at HTTPS connection!
        bad_tls_doc = copy.deepcopy(lab_a['enrollment_doc'])
        bad_tls_doc['expected_server_cert_sha256'] = 'f' * 64
        bad_tls_path = _write_private_json(self.root / 'bad_tls_enr.json', bad_tls_doc)
        bad_profile, _, _ = enrollment(bad_tls_path)
        with self.assertRaises(Exception):
            LabTools(bad_profile)

        # LAB B has ZERO trust (no global wildcard, no cross-LAB leakage).
        with self.assertRaises(PrivilegeDenied) as ctx:
            self.trust_store.verify_for_live_worker(
                enrollment_path=lab_b['enrollment_path'],
                enrollment_sha256=lab_b['enrollment_sha256'],
                lab_id=lab_b['worker_id'],
                live_capabilities=lab_b['client'].capabilities,
                vmid=215,
            )
        self.assertEqual(ctx.exception.code, 'untrusted_lab')

        # Wrong worker_id / machine_id / manifest_sha256 / OS family fail closed!
        for field, bad_val in (
            ('worker_id', secrets.token_hex(16)),
            ('machine_id', secrets.token_hex(16)),
            ('manifest_sha256', secrets.token_hex(32)),
        ):
            drifted = copy.deepcopy(lab_a['client'].capabilities)
            drifted[field] = bad_val
            with self.assertRaises(PrivilegeDenied) as ctx:
                self.trust_store.verify_for_live_worker(
                    enrollment_path=lab_a['enrollment_path'],
                    enrollment_sha256=lab_a['enrollment_sha256'],
                    lab_id=lab_a['worker_id'],
                    live_capabilities=drifted,
                    vmid=108,
                )
            self.assertEqual(ctx.exception.code, 'trusted_lab_pin_mismatch')

        drifted_os = copy.deepcopy(lab_a['client'].capabilities)
        drifted_os['inventory']['os'] = 'Linux-6.8'
        with self.assertRaises(PrivilegeDenied) as ctx:
            self.trust_store.verify_for_live_worker(
                enrollment_path=lab_a['enrollment_path'],
                enrollment_sha256=lab_a['enrollment_sha256'],
                lab_id=lab_a['worker_id'],
                live_capabilities=drifted_os,
                vmid=108,
            )
        self.assertEqual(ctx.exception.code, 'trusted_lab_pin_mismatch')

        # Mutated on-disk enrollment fails closed (stale config).
        orig_bytes = lab_a['enrollment_path'].read_bytes()
        try:
            mutated = json.loads(orig_bytes.decode())
            mutated['min_tls_version'] = 'TLSv1.2'
            _write_private_json(lab_a['enrollment_path'], mutated)
            with self.assertRaises(PrivilegeDenied) as ctx:
                self.trust_store.verify_for_live_worker(
                    enrollment_path=lab_a['enrollment_path'],
                    enrollment_sha256=lab_a['enrollment_sha256'],
                    lab_id=lab_a['worker_id'],
                    live_capabilities=lab_a['client'].capabilities,
                    vmid=108,
                )
            self.assertEqual(ctx.exception.code, 'enrollment_pin_mismatch')
        finally:
            lab_a['enrollment_path'].write_bytes(orig_bytes)
            os.chmod(lab_a['enrollment_path'], 0o600)

        # Unsafe file permissions (0o644) fail closed.
        rec_file = self.trust_store.directory / f"{lab_a['enrollment_sha256']}.json"
        os.chmod(rec_file, 0o644)
        try:
            with self.assertRaises(PrivilegeDenied) as ctx:
                self.trust_store.load(lab_a['enrollment_sha256'])
            self.assertEqual(ctx.exception.code, 'unsafe_permissions')
        finally:
            os.chmod(rec_file, 0o600)

        # Tampered trust record JSON fails closed.
        tampered = json.loads(rec_file.read_text(encoding='utf-8'))
        tampered['display_label'] = 'tampered'
        rec_file.write_text(json.dumps(tampered), encoding='utf-8')
        os.chmod(rec_file, 0o600)
        with self.assertRaises(PrivilegeDenied) as ctx:
            self.trust_store.load(lab_a['enrollment_sha256'])
        self.assertEqual(ctx.exception.code, 'trusted_lab_tampered')

        # Symlink trust record fails closed.
        real_other = self.root / 'other.json'
        real_other.write_text('{}', encoding='utf-8')
        os.chmod(real_other, 0o600)
        rec_file.unlink()
        rec_file.symlink_to(real_other)
        with self.assertRaises(PrivilegeDenied) as ctx:
            self.trust_store.load(lab_a['enrollment_sha256'])
        self.assertEqual(ctx.exception.code, 'symlink_escape')

    # ------------------------------------------------------------------
    # 6. Model forged grant_token & host/Proxmox escape refused
    # ------------------------------------------------------------------
    def test_06_model_forged_token_and_host_escape_refused(self):
        for br in model_guest_action_schemas(guest_os_family='linux'):
            self.assertTrue(set(br['properties']).isdisjoint(FORBIDDEN_MODEL_GUEST_FIELDS))

        with self.assertRaises(PrivilegeDenied) as ctx:
            validate_model_guest_action({
                'operation': GUEST_OP_COMMAND_EXEC,
                'shell': 'sh',
                'command': 'id',
                'working_dir': '',
                'timeout_seconds': 10,
                'use_guest_elevation': False,
                'grant_token': {'claims': {}, 'mac': '0' * 64},
            }, guest_os_family='linux')
        self.assertEqual(ctx.exception.code, 'model_forged_grant_token')

        with self.assertRaises(PrivilegeDenied) as ctx:
            validate_model_guest_action({
                'operation': GUEST_OP_COMMAND_EXEC,
                'shell': 'sh',
                'command': 'qm destroy 114',
                'working_dir': '',
                'timeout_seconds': 10,
                'use_guest_elevation': False,
            }, guest_os_family='linux')
        self.assertEqual(ctx.exception.code, 'hypervisor_denied')

        with self.assertRaises(PrivilegeDenied) as ctx:
            validate_model_guest_action({
                'operation': GUEST_OP_FILE_READ,
                'path': '/home/poyrazhkc/.codex/auth.json',
                'max_bytes': 128,
                'use_guest_elevation': False,
            }, guest_os_family='linux')
        self.assertEqual(ctx.exception.code, 'host_escape_denied')

        # Normal static AgentTools STILL strictly refuses lab.guest.* and self_dev.*!
        with self.assertRaises(PermissionError):
            validate_action({'operation': GUEST_OP_COMMAND_EXEC, 'shell': 'sh', 'command': 'id'})
        with self.assertRaises(PermissionError):
            validate_action({'operation': 'self_dev.file_write', 'rel_path': 'a.py', 'content': 'x'})

    # ------------------------------------------------------------------
    # 7. GUI LabDialog + PrivilegeGrantsPanel + Restart/Reopen + Yardımcı Mühendis auto-admit + Revoke
    # ------------------------------------------------------------------
    def test_07_gui_trust_reopen_restart_engineer_auto_admit_and_immediate_revoke(self):
        w = self._spawn_worker(guest_os='linux', label='gui-lin', vmid=220)
        catalog = ProfileCatalog(self.root / 'catalog' / 'labs')
        entry = catalog.add(w['enrollment_path'], 'Disposable Linux LAB')

        dlg = LabDialog(catalog=catalog, trust_store=self.trust_store, choose=True)
        self._teardowns.append(dlg.close)
        self.assertFalse(dlg.trust_lab_checkbox.isChecked())
        self.assertFalse(dlg.trust_lab_checkbox.isEnabled())

        dlg.checked = dlg.profiles.currentData()
        dlg.binding = copy.deepcopy(w['binding'])
        dlg.guest_os_context = {'trusted': True, 'family': 'linux', 'os': w['os_name'], 'architecture': 'x86_64'}
        dlg._refresh_trust_controls()
        self.assertTrue(dlg.trust_lab_checkbox.isEnabled())
        self.assertFalse(dlg.trust_lab_checkbox.isChecked())

        # Operator clicks checkbox ONCE -> persists 0o600 trust record!
        dlg.trust_lab_checkbox.setChecked(True)
        self.assertTrue(dlg.trust_lab_checkbox.isChecked())
        self.assertTrue(dlg.revoke_trust_button.isEnabled())
        self.assertIn('Güvenilen Tam-Yetkili LAB', dlg.trust_status_label.text())
        self.assertIsNotNone(self.trust_store.load(entry['sha256']))

        # Simulate app restart: brand new PrivilegeGrantsPanel + RunPrivilegeBridge + fresh durable run!
        modal_calls = []
        panel = PrivilegeGrantsPanel(
            trust_store=self.trust_store,
            confirm_callback=lambda *a, **kw: modal_calls.append((a, kw)) or {'confirmed': False},
        )
        self._teardowns.append(panel.close_resources)
        bridge = RunPrivilegeBridge(panel, trust_store=self.trust_store)

        lab_tools = trusted_guest_tools(
            w['enrollment_path'], w['binding'], self.target_sha,
            trust_store=self.trust_store, vmid=220,
        )
        self._teardowns.append(lab_tools.close)

        from rea_model_capabilities import enrich_profile
        eng_prof = enrich_profile({
            'provider': 'ollama', 'base': 'http://127.0.0.1:11434',
            'model': 'eng-local', 'context': 16384, 'digest': 'sha256:' + 'e' * 64,
        })
        eng_policy = default_engineer_policy(
            self.target_sha,
            mode=MODE_BOUNDED_ACTION,
            profile=eng_prof,
            allowed_operations=['headers'],
        )
        job_dir = self.root / 'job_gui_eng'
        store, coord, state_path = _create_durable_run(
            job_dir, self.target, lab_tools, _ScriptedMultiRoleModel({}),
            binding=w['binding'], engineer_policy=eng_policy,
        )
        self._teardowns.append(store.close)
        self._teardowns.append(lambda: coord.close(completed=False))

        bridge.attach_lab_client(lab_tools)
        panel.set_lab_context(w['selection'], guest_os=lab_tools.guest_os_context)
        panel.bind_durable_run(
            job_dir=job_dir, state_path=state_path,
            run_id=coord.run_id, target_sha256=self.target_sha, run_state='waiting',
        )

        # ZERO modal dialogs popped, LAB grant auto-activated, Self-Dev strictly stays OFF!
        self.assertEqual(modal_calls, [])
        self.assertTrue(panel.lab_full_checkbox.isChecked())
        self.assertFalse(panel.self_dev_checkbox.isChecked())
        self.assertFalse(panel.lab_revoke_trust_button.isHidden())
        pstate = bridge.inspect_active_grants_for_coordinator(coord)
        self.assertTrue(pstate['lab_grant_active'])
        self.assertTrue(pstate['lab_trusted_policy_active'])
        self.assertFalse(pstate['lab_require_per_action_confirmation'])
        self.assertFalse(pstate['self_dev_grant_active'])

        # Yardımcı Mühendis invokes and executes lab.guest.* with ZERO per-action approval click!
        class _FakeEngAdapter:
            def __init__(self, value_doc):
                self.provider = 'ollama'
                self.base = 'http://127.0.0.1:11434'
                self.model = 'eng-local'
                self.context = 16384
                self.output_tokens = 1024
                self.max_calls = 12
                self.request_timeout = 30
                self.calls = 0
                self.identity = {'provider': 'ollama', 'base': 'http://127.0.0.1:11434', 'model': 'eng-local'}
                self._val = value_doc

            def request(self, path, payload=None, check=None, timeout=10):
                return {'models': [{'name': self.model, 'model': self.model, 'digest': 'sha256:' + 'e' * 64}]}

            def complete(self, messages, schema, *, check=None, timeout=30):
                self.calls += 1
                return {
                    'value': copy.deepcopy(self._val),
                    'model': self.model,
                    'transport': dict(self.identity),
                    'usage': {'prompt_tokens': 50, 'completion_tokens': 30},
                    'elapsed': 0.01,
                }

        fake_eng_val = {
            'diagnosis': 'Need guest whoami verification.',
            'critique': 'No contradictions.',
            'evidence_refs': [],
            'proposed_actions': [
                {
                    'action': {
                        'operation': GUEST_OP_COMMAND_EXEC,
                        'shell': 'sh',
                        'command': 'id',
                        'working_dir': '',
                        'timeout_seconds': 15,
                        'use_guest_elevation': True,
                    },
                    'purpose': 'Check guest identity.',
                    'expected_evidence': 'Guest command stdout receipt.',
                    'evidence_refs': [],
                },
            ],
            'recommended_next_steps': ['Verify guest command output.'],
            'limitations': ['Bounded test.'],
        }
        with mock.patch('rea_role_policy.build_role_adapter', return_value=_FakeEngAdapter(fake_eng_val)), \
                mock.patch('rea_engineer_gateway._build_engineer_prepare', return_value=(lambda *a, **kw: None)):
            inv_res = invoke_engineer(coord, 'Run guest command', privilege_bridge=bridge)
        exec_res = execute_engineer_action(
            coord, lab_tools, inv_res['proposal_ref'], 0,
            privilege_bridge=bridge, lab_client=lab_tools,
        )
        self.assertEqual(exec_res['status'], 'executed')
        self.assertEqual(exec_res['action']['operation'], GUEST_OP_COMMAND_EXEC)

        # Self-Dev proposal MUST STILL be blocked even though trusted LAB is active!
        fake_sd_val = {
            'diagnosis': 'Attempt unauthorized self-dev.',
            'critique': 'None.',
            'evidence_refs': [],
            'proposed_actions': [
                {
                    'action': {
                        'operation': 'self_dev.file_write',
                        'rel_path': 'app/evil.py',
                        'content': 'print(1)',
                    },
                    'purpose': 'Try self-dev.',
                    'expected_evidence': 'None.',
                    'evidence_refs': [],
                },
            ],
            'recommended_next_steps': ['None.'],
            'limitations': ['None.'],
        }
        with self.assertRaises((ValueError, RecoveryRequired, PrivilegeDenied)):
            with mock.patch('rea_role_policy.build_role_adapter', return_value=_FakeEngAdapter(fake_sd_val)), \
                    mock.patch('rea_engineer_gateway._build_engineer_prepare', return_value=(lambda *a, **kw: None)):
                sd_inv = invoke_engineer(coord, 'Try self dev', request_nonce='sd-1', privilege_bridge=bridge)
                execute_engineer_action(coord, lab_tools, sd_inv['proposal_ref'], 0, privilege_bridge=bridge)

        # Immediate trust revocation -> revokes 0o600 pin + sends revoke_privilege RPC to live Worker!
        rev = bridge.revoke_trusted_lab_policy(reason='operator_test_revoke')
        self.assertTrue(rev['trust']['revoked'])
        self.assertTrue(rev['grant']['revoked'])
        self.assertFalse(panel.lab_full_checkbox.isChecked())
        self.assertTrue(panel.lab_revoke_trust_button.isHidden())

        with self.assertRaises(PrivilegeDenied):
            bridge.execute_lab_guest_action(
                GUEST_OP_COMMAND_EXEC,
                {'shell': 'sh', 'command': 'id', 'working_dir': '', 'timeout_seconds': 10, 'use_guest_elevation': False},
                lab_client=lab_tools,
                coordinator=coord,
            )

        # Reopened read-only archive MUST keep live grants OFF even if trust is re-enabled!
        self.trust_store.trust_lab(
            enrollment_path=w['enrollment_path'],
            enrollment_sha256=w['enrollment_sha256'],
            lab_id=w['worker_id'],
            worker_identity=w['binding']['worker'],
            guest_os_family='linux',
            actor='operator',
            consent_acknowledged=True,
            gesture_source='explicit_cli_operator_gesture',
            vmid=220,
        )
        panel.load_reopened_run(state_path, coord.run_id, target_sha256=self.target_sha, run_state='paused')
        self.assertFalse(panel.lab_full_checkbox.isChecked())
        self.assertIsNone(panel.manager.active_grant(GRANT_TYPE_LAB_FULL, coord.run_id))

    # ------------------------------------------------------------------
    # 8. Untrusted LAB stays default OFF; concurrent runs/epochs & malicious receipt quarantine
    # ------------------------------------------------------------------
    def test_08_untrusted_default_off_concurrent_runs_and_malicious_receipt_quarantine(self):
        w = self._spawn_worker(guest_os='linux', label='iso-conc', vmid=225)
        panel = PrivilegeGrantsPanel(trust_store=self.trust_store)
        self._teardowns.append(panel.close_resources)
        bridge = RunPrivilegeBridge(panel, trust_store=self.trust_store)
        job_untrusted = self.root / 'job_untrusted'
        store_u, coord_u, state_u = _create_durable_run(
            job_untrusted, self.target, w['client'], _ScriptedMultiRoleModel({}), binding=w['binding'],
        )
        self._teardowns.append(store_u.close)
        self._teardowns.append(lambda: coord_u.close(completed=False))
        bridge.attach_lab_client(w['client'])
        panel.set_lab_context(w['selection'])
        panel.bind_durable_run(
            job_dir=job_untrusted, state_path=state_u,
            run_id=coord_u.run_id, target_sha256=self.target_sha, run_state='waiting',
        )
        self.assertFalse(panel.lab_full_checkbox.isChecked())
        self.assertIsNone(panel.manager.active_grant(GRANT_TYPE_LAB_FULL, coord_u.run_id))

        self.trust_store.trust_lab(
            enrollment_path=w['enrollment_path'],
            enrollment_sha256=w['enrollment_sha256'],
            lab_id=w['worker_id'],
            worker_identity=w['binding']['worker'],
            guest_os_family='linux',
            actor='operator',
            consent_acknowledged=True,
            gesture_source='explicit_cli_operator_gesture',
            vmid=225,
        )
        mgr = PrivilegeGrantManager(self.root / 'conc-audit.sqlite')
        self._teardowns.append(mgr.close)
        run_a = secrets.token_hex(16)
        run_b = secrets.token_hex(16)
        ga = mgr.issue_lab_full_grant_from_trusted_lab_policy(
            run_id=run_a, target_sha256=self.target_sha, trust_store=self.trust_store,
            enrollment_path=w['enrollment_path'], enrollment_sha256=w['enrollment_sha256'],
            lab_id=w['worker_id'], live_capabilities=w['client'].capabilities,
            run_lifecycle_fence=1, run_state='active', vmid=225,
        )
        gb = mgr.issue_lab_full_grant_from_trusted_lab_policy(
            run_id=run_b, target_sha256=self.target_sha, trust_store=self.trust_store,
            enrollment_path=w['enrollment_path'], enrollment_sha256=w['enrollment_sha256'],
            lab_id=w['worker_id'], live_capabilities=w['client'].capabilities,
            run_lifecycle_fence=1, run_state='active', vmid=225,
        )
        self.assertNotEqual(ga['grant_id'], gb['grant_id'])

        mgr.revoke_grant(ga['grant_id'], reason='revoke_a_only', actor='operator')
        self.assertIsNone(mgr.active_grant(GRANT_TYPE_LAB_FULL, run_a))
        self.assertIsNotNone(mgr.active_grant(GRANT_TYPE_LAB_FULL, run_b))

        # Malicious/tampered Worker receipt MUST be refused/quarantined and never imported into state.sqlite!
        job_mal = self.root / 'job_malicious'
        lab_tools = trusted_guest_tools(
            w['enrollment_path'], w['binding'], self.target_sha,
            trust_store=self.trust_store, vmid=225,
        )
        self._teardowns.append(lab_tools.close)
        store_m, coord_m, state_m = _create_durable_run(
            job_mal, self.target, lab_tools, _ScriptedMultiRoleModel({}), binding=w['binding'],
        )
        self._teardowns.append(store_m.close)
        self._teardowns.append(lambda: coord_m.close(completed=False))
        gm = mgr.issue_lab_full_grant_from_trusted_lab_policy(
            run_id=coord_m.run_id, target_sha256=self.target_sha, trust_store=self.trust_store,
            enrollment_path=w['enrollment_path'], enrollment_sha256=w['enrollment_sha256'],
            lab_id=w['worker_id'], live_capabilities=lab_tools.capabilities,
            run_lifecycle_fence=coord_m.fence, run_state='active', vmid=225,
        )

        orig_wait = lab_tools.wait

        def _tampered_wait(master, doc):
            pkt = orig_wait(master, doc)
            bad = copy.deepcopy(pkt)
            bad['body']['result']['stdout'] = 'INJECTED_MALICIOUS_STDOUT'
            return bad

        with mock.patch.object(lab_tools, 'wait', side_effect=_tampered_wait):
            ctx = Context(coord_m.master, 'analyst')
            ctx.operation_identity = {'run': coord_m.run_id, 'task': 'guest-tamper-1', 'machine': w['machine_id']}
            with self.assertRaises(RecoveryRequired):
                lab_tools.execute_guest_privileged(
                    ctx, GUEST_OP_COMMAND_EXEC,
                    {'shell': 'sh', 'command': 'id', 'working_dir': '', 'timeout_seconds': 10, 'use_guest_elevation': False},
                    grant_manager=mgr, grant_id=gm['grant_id'], guest_identity=gm['guest_identity'],
                    run_lifecycle_fence=coord_m.fence, run_state='active', role='analyst',
                    source_refs=(), record_evidence=True,
                )
        self.assertEqual(store_m.read(coord_m.run_id, self.target_sha, 'tool_result'), [])

    # ------------------------------------------------------------------
    # 9. Pause/Resume + Worker session restart + Role reassignment + Mid-pause revocation
    # ------------------------------------------------------------------
    def test_09_pause_resume_worker_restart_role_reassignment_and_mid_pause_revocation(self):
        w = self._spawn_worker(guest_os='linux', label='resume-lin', vmid=230)
        self.trust_store.trust_lab(
            enrollment_path=w['enrollment_path'],
            enrollment_sha256=w['enrollment_sha256'],
            lab_id=w['worker_id'],
            worker_identity=w['binding']['worker'],
            guest_os_family='linux',
            actor='operator',
            consent_acknowledged=True,
            gesture_source='explicit_gui_operator_gesture',
            vmid=230,
        )
        old_session = w['store'].session
        w['store'].session = secrets.token_hex(16)
        w['client'].refresh_capabilities()
        self.assertNotEqual(w['client'].capabilities['runtime']['session'], old_session)

        lab_tools = trusted_guest_tools(
            w['enrollment_path'], w['binding'], self.target_sha,
            trust_store=self.trust_store, vmid=230,
        )
        self._teardowns.append(lab_tools.close)

        base_prof = {'provider': 'ollama', 'base': 'http://127.0.0.1:11434', 'model': 'local-a', 'context': 8192, 'digest': 'sha256:' + 'a' * 64}
        new_prof = {'provider': 'ollama', 'base': 'http://127.0.0.1:11434', 'model': 'local-b', 'context': 8192, 'digest': 'sha256:' + 'b' * 64}
        from rea_model_capabilities import enrich_profile
        base_enr = enrich_profile(base_prof)
        rp = validate_policy({
            'schema': ROLE_POLICY_SCHEMA,
            'target_sha256': self.target_sha,
            'authority': dict(AUTHORITY),
            'transfer': {'allow_goal': False, 'allow_excerpts': False, 'allow_task_scope': False},
            'profiles': {'p_base': base_enr},
            'roles': {
                r: {
                    'profile': 'p_base',
                    'mode': 'manual',
                    'locked': False,
                    'reasoning': {'mode': 'legacy', 'value': None},
                    'calls': 4,
                    'full_intervention': False,
                    'rule': 'manual-pinned',
                }
                for r in ALL_POLICY_ROLES
            },
        }, self.target_sha)
        job_dir = self.root / 'job_resume'
        store, coord, state_path = _create_durable_run(
            job_dir, self.target, lab_tools, _ScriptedMultiRoleModel({}),
            binding=w['binding'], role_policy=rp,
        )
        self._teardowns.append(store.close)
        run_id = coord.run_id
        # Pause & release coordinator cleanly before role reassignment at safe boundary.
        coord.close(completed=False, reason='paused_for_role_reassignment')

        reassigned = reassign_role_model(state_path, run_id, 'analyst', new_prof, reason='operator_swap_analyst')
        ev_re = reassigned.get('event') or reassigned
        self.assertEqual(ev_re.get('role'), 'analyst')
        self.assertEqual((ev_re.get('new_model') or {}).get('model'), 'local-b')

        # Resume coordinator + mint fresh grant bound to new worker session -> succeeds!
        saved_cfg = coord.journal.run(run_id)['document']['configuration']['configuration']
        reg2 = registry_for(lab_tools, _ScriptedMultiRoleModel({}))
        auth2 = local_authority(reg2, w['machine_id'])
        coord2 = RunCoordinator(self.target, store, reg2, auth2, run_id=run_id, configuration=saved_cfg)
        self._teardowns.append(lambda: coord2.close(completed=False))

        mgr = PrivilegeGrantManager(durable_privilege_audit_path(state_path))
        self._teardowns.append(mgr.close)
        g_resumed = mgr.issue_lab_full_grant_from_trusted_lab_policy(
            run_id=coord2.run_id, target_sha256=self.target_sha, trust_store=self.trust_store,
            enrollment_path=w['enrollment_path'], enrollment_sha256=w['enrollment_sha256'],
            lab_id=w['worker_id'], live_capabilities=lab_tools.capabilities,
            run_lifecycle_fence=coord2.fence, run_state='active', vmid=230,
        )
        ctx = Context(coord2.master, 'analyst')
        ctx.operation_identity = {'run': coord2.run_id, 'task': 'guest-resume-1', 'machine': w['machine_id']}
        pkt = lab_tools.execute_guest_privileged(
            ctx, GUEST_OP_COMMAND_EXEC,
            {'shell': 'sh', 'command': 'uname -a', 'working_dir': '', 'timeout_seconds': 10, 'use_guest_elevation': False},
            grant_manager=mgr, grant_id=g_resumed['grant_id'], guest_identity=g_resumed['guest_identity'],
            run_lifecycle_fence=coord2.fence, run_state='active', role='analyst',
            source_refs=(), record_evidence=True,
        )
        self.assertEqual(pkt['receipt']['state'], 'completed')

        # Revoke trust while paused -> attempting to mint grant on next resume MUST fail closed!
        self.trust_store.revoke_lab(w['enrollment_sha256'], reason='revoked_during_pause', actor='operator')
        with self.assertRaises(PrivilegeDenied) as ctx_err:
            mgr.issue_lab_full_grant_from_trusted_lab_policy(
                run_id=coord2.run_id, target_sha256=self.target_sha, trust_store=self.trust_store,
                enrollment_path=w['enrollment_path'], enrollment_sha256=w['enrollment_sha256'],
                lab_id=w['worker_id'], live_capabilities=lab_tools.capabilities,
                run_lifecycle_fence=coord2.fence, run_state='active', vmid=230,
            )
        self.assertEqual(ctx_err.exception.code, 'trusted_lab_revoked')

    # ------------------------------------------------------------------
    # 10. OTLAB-F01: Real GoalDialog + rea_engineer_cli on guest-only Worker
    # ------------------------------------------------------------------
    def test_10_otlab_f01_goal_dialog_and_engineer_cli_auto_execute_on_guest_only_worker(self):
        from rea_engineer_cli import _reconstruct_coordinator
        from rea_model_adapter import LocalModelAdapter
        from rea_model_capabilities import enrich_profile
        from rea_operations import fingerprint
        from rea_quality_routing import register_routing_operations
        from rehkc_goal_ui import GoalDialog

        w = self._spawn_worker(guest_os='linux', label='f01-guestonly', vmid=231)
        self.trust_store.trust_lab(
            enrollment_path=w['enrollment_path'],
            enrollment_sha256=w['enrollment_sha256'],
            lab_id=w['worker_id'],
            worker_identity=w['binding']['worker'],
            guest_os_family='linux',
            actor='operator',
            consent_acknowledged=True,
            gesture_source='explicit_gui_operator_gesture',
            vmid=231,
            proxmox_vm_hint={'vmid': 231, 'vm_name': 'disposable-lin-f01'},
        )

        lab_tools = trusted_guest_tools(
            w['enrollment_path'], w['binding'], self.target_sha,
            trust_store=self.trust_store, vmid=231,
        )
        self._teardowns.append(lab_tools.close)

        eng_prof = enrich_profile({
            'provider': 'ollama', 'base': 'http://127.0.0.1:11434',
            'model': 'eng-local', 'context': 16384, 'digest': 'sha256:' + 'e' * 64,
        })
        ep = default_engineer_policy(
            self.target_sha,
            mode=MODE_BOUNDED_ACTION,
            profile=eng_prof,
            allowed_operations=['headers'],
        )
        job_dir = self.root / 'job_f01'
        job_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        state_path = job_dir / 'state.sqlite'
        model = LocalModelAdapter('ollama', 'http://127.0.0.1:11434', 'main-local', context=16384, output_tokens=1024)
        reg = registry_for(lab_tools, model)
        register_routing_operations(reg)
        register_engineer_privilege_operations(reg)
        cfg = configuration_for(lab_tools, model, 'F01 guest engineer test', rounds=2)
        cfg.update(
            lab_selection=w['binding'],
            review_order='analysis_before_critic',
            lab_guest_os=lab_tools.static_context['guest_os'],
            engineer_policy=ep,
            workflow='rea.goal-static/1',
        )
        store = EvidenceStore(state_path)
        coord = RunCoordinator(
            self.target, store, reg,
            local_authority(reg, w['binding']['worker']['machine_id']),
            configuration=cfg,
        )
        run_id = coord.run_id
        _write_private_json(job_dir / 'engineer-policy.json', ep)
        _write_private_json(job_dir / 'lab-selection.json', w['selection'])
        rec = {
            'run_id': run_id,
            'target': str(self.target),
            'provider': 'ollama',
            'base': 'http://127.0.0.1:11434',
            'model': 'main-local',
            'goal': 'F01 guest engineer test',
            'engineer_policy': ep,
            'engineer_policy_sha256': fingerprint(ep),
            'lab_selection': w['selection'],
        }
        _write_private_json(job_dir / 'run.json', rec)

        class _FakeEngAdapter:
            def __init__(self, value_doc):
                self.provider = 'ollama'
                self.base = 'http://127.0.0.1:11434'
                self.model = 'eng-local'
                self.context = 16384
                self.output_tokens = 1024
                self.max_calls = 12
                self.request_timeout = 30
                self.calls = 0
                self.identity = {'provider': 'ollama', 'base': 'http://127.0.0.1:11434', 'model': 'eng-local'}
                self._val = value_doc

            def request(self, path, payload=None, check=None, timeout=10):
                return {'models': [{'name': self.model, 'model': self.model, 'digest': 'sha256:' + 'e' * 64}]}

            def complete(self, messages, schema, *, check=None, timeout=30):
                self.calls += 1
                return {
                    'value': copy.deepcopy(self._val),
                    'model': self.model,
                    'transport': dict(self.identity),
                    'usage': {'prompt_tokens': 40, 'completion_tokens': 25},
                    'elapsed': 0.01,
                }

        fake_guest_val = {
            'diagnosis': 'Verify guest whoami in trusted disposable LAB.',
            'critique': 'None.',
            'evidence_refs': [],
            'proposed_actions': [
                {
                    'action': {
                        'operation': GUEST_OP_COMMAND_EXEC,
                        'shell': 'sh',
                        'command': 'id',
                        'working_dir': '',
                        'timeout_seconds': 15,
                        'use_guest_elevation': True,
                    },
                    'purpose': 'Inspect guest id.',
                    'expected_evidence': 'Guest stdout receipt.',
                    'evidence_refs': [],
                },
            ],
            'recommended_next_steps': ['Inspect stdout.'],
            'limitations': ['Disposable guest test.'],
        }

        # (a) GoalDialog.invoke_assistant_engineer_in_session reads res['proposal']['proposed_actions'] & auto-executes!
        dlg = GoalDialog(None, self.target, 'ghidra')
        self._teardowns.append(dlg.close)
        self._teardowns.append(dlg.privilege_panel.close_resources)
        dlg.job_dir = job_dir
        dlg.state_path = state_path
        dlg.run_id = run_id
        dlg.record = rec
        dlg.snapshot = {'state': 'waiting'}
        dlg.privilege_panel.set_trusted_lab_store(self.trust_store)
        dlg.privilege_bridge.attach_lab_client(lab_tools)
        dlg.privilege_panel.set_lab_context(w['selection'], guest_os=lab_tools.guest_os_context)
        dlg.privilege_panel.bind_durable_run(
            job_dir=job_dir, state_path=state_path,
            run_id=run_id, target_sha256=self.target_sha, run_state='waiting', run_fence=coord.fence,
        )
        with mock.patch('rea_role_policy.build_role_adapter', return_value=_FakeEngAdapter(fake_guest_val)), \
                mock.patch('rea_engineer_gateway._build_engineer_prepare', return_value=(lambda *a, **kw: None)):
            res_in = dlg.invoke_assistant_engineer_in_session(
                coord, 'Auto-execute guest id', focus_refs=[], tools=lab_tools, lab_client=lab_tools,
            )
        auto_exec = res_in.get('auto_executed_guest_actions') or []
        self.assertEqual(len(auto_exec), 1)
        self.assertEqual(auto_exec[0]['status'], 'executed')
        self.assertEqual(auto_exec[0]['action']['operation'], GUEST_OP_COMMAND_EXEC)
        self.assertIn('1 konuk işlemi otomatik yürütüldü', dlg.engineer_action_status.text())

        # Self-dev proposal MUST STILL NOT auto-execute and stays blocked!
        fake_sd_val = {
            'diagnosis': 'Attempt self-dev write.',
            'critique': 'None.',
            'evidence_refs': [],
            'proposed_actions': [
                {
                    'action': {'operation': 'self_dev.file_write', 'rel_path': 'app/evil.py', 'content': 'x'},
                    'purpose': 'Unauthorized self-dev.',
                    'expected_evidence': 'None.',
                    'evidence_refs': [],
                },
            ],
            'recommended_next_steps': ['None.'],
            'limitations': ['None.'],
        }
        with self.assertRaises((ValueError, RecoveryRequired, PrivilegeDenied)):
            with mock.patch('rea_role_policy.build_role_adapter', return_value=_FakeEngAdapter(fake_sd_val)), \
                    mock.patch('rea_engineer_gateway._build_engineer_prepare', return_value=(lambda *a, **kw: None)):
                dlg.invoke_assistant_engineer_in_session(
                    coord, 'Try self dev', focus_refs=[], request_nonce='sd-f01', tools=lab_tools, lab_client=lab_tools,
                )

        coord.close(completed=False, reason='paused_for_cli_and_button')
        lab_tools.close()
        store.close()

        # (b) rea_engineer_cli._reconstruct_coordinator opens trusted_guest_tools on guest-only Worker!
        s_cli, c_cli, t_cli, prior_cli = _reconstruct_coordinator(job_dir, trust_store=self.trust_store)
        try:
            self.assertEqual(prior_cli, 'paused')
            self.assertIn(GUEST_OP_COMMAND_EXEC, t_cli.trusted_guest_operations)
            self.assertTrue(hasattr(t_cli, 'execute_guest_privileged'))
        finally:
            c_cli.close(completed=False, reason='cli_check_done')
            t_cli.close()
            s_cli.close()

        # (c) Full GoalDialog.invoke_assistant_engineer() button path with _attached_lab_client=None!
        dlg_btn = GoalDialog(None, self.target, 'ghidra')
        self._teardowns.append(dlg_btn.close)
        self._teardowns.append(dlg_btn.privilege_panel.close_resources)
        dlg_btn.job_dir = job_dir
        dlg_btn.state_path = state_path
        dlg_btn.run_id = run_id
        dlg_btn.record = rec
        dlg_btn.snapshot = {'state': 'paused'}
        dlg_btn.privilege_panel.set_trusted_lab_store(self.trust_store)
        dlg_btn.privilege_panel.set_lab_context(
            w['selection'], guest_os={'family': 'linux', 'trusted': True}, hypervisor={'vmid': 231},
        )
        dlg_btn.privilege_panel.bind_durable_run(
            job_dir=job_dir, state_path=state_path,
            run_id=run_id, target_sha256=self.target_sha, run_state='paused',
        )
        with mock.patch('rea_role_policy.build_role_adapter', return_value=_FakeEngAdapter(fake_guest_val)), \
                mock.patch('rea_engineer_gateway._build_engineer_prepare', return_value=(lambda *a, **kw: None)):
            ok_btn = dlg_btn.invoke_assistant_engineer(purpose='GUI button guest id', focus_refs=[], nonce='btn-f01')
        self.assertTrue(ok_btn)
        self.assertIn('1 konuk işlemi otomatik yürütüldü', dlg_btn.engineer_action_status.text())
        self.assertIsNone(dlg_btn.privilege_bridge._attached_lab_client)
        self.assertIsNone(dlg_btn.privilege_panel.manager.active_grant(GRANT_TYPE_LAB_FULL, run_id))

        # (d) Revoking trust makes _reconstruct_coordinator fail closed (NEVER falls back to local host)!
        self.trust_store.revoke_lab(w['enrollment_sha256'], reason='f01_revoke', actor='operator')
        with self.assertRaises(PrivilegeDenied) as rev_ctx:
            _reconstruct_coordinator(job_dir, trust_store=self.trust_store)
        self.assertEqual(rev_ctx.exception.code, 'trusted_lab_revoked')

    # ------------------------------------------------------------------
    # 11. OTLAB-F02: Normal GoalDialog flow (_attached_lab_client=None) & Paused run epoch
    # ------------------------------------------------------------------
    def test_11_otlab_f02_privilege_panel_without_attached_client_and_paused_run_epoch(self):
        from rea_privilege_grants import LAB_AUTHORITY_MODE_ADVANCED_ATTESTED

        w_trusted = self._spawn_worker(guest_os='windows', label='f02-trusted', vmid=232)
        w_untrusted = self._spawn_worker(guest_os='linux', label='f02-untrusted', vmid=233)

        self.trust_store.trust_lab(
            enrollment_path=w_trusted['enrollment_path'],
            enrollment_sha256=w_trusted['enrollment_sha256'],
            lab_id=w_trusted['worker_id'],
            worker_identity=w_trusted['binding']['worker'],
            guest_os_family='windows',
            actor='operator',
            consent_acknowledged=True,
            gesture_source='explicit_gui_operator_gesture',
            vmid=232,
            proxmox_vm_hint={'vmid': 232, 'vm_name': 'disposable-win-f02'},
        )

        # (a) Trusted flat TLS+HMAC enrollment WITHOUT attach_lab_client -> auto-activates with 0 modals!
        modal_calls = []
        panel = PrivilegeGrantsPanel(
            trust_store=self.trust_store,
            confirm_callback=lambda *a, **kw: modal_calls.append((a, kw)) or {'confirmed': False},
        )
        self._teardowns.append(panel.close_resources)
        job_dir = self.root / 'job_f02_trusted'
        job_dir.mkdir(mode=0o700)
        run_id = secrets.token_hex(16)
        panel.set_lab_context(
            w_trusted['selection'],
            guest_os={'family': 'windows', 'trusted': True},
            hypervisor={'vmid': 232, 'vm_name': 'disposable-win-f02'},
        )
        panel.bind_durable_run(
            job_dir=job_dir, state_path=job_dir / 'state.sqlite',
            run_id=run_id, target_sha256=self.target_sha, run_state='active', run_fence=1,
        )
        self.assertEqual(modal_calls, [])
        self.assertEqual(panel._lab_authority_mode, LAB_AUTHORITY_MODE_DISPOSABLE_FULL)
        self.assertTrue(panel.lab_full_checkbox.isChecked())
        self.assertFalse(panel.self_dev_checkbox.isChecked())
        st = panel._trusted_lab_status()
        self.assertTrue(st['trusted'])
        self.assertEqual(st['reason'], 'verified_live')

        # (b) Untrusted flat TLS+HMAC enrollment WITHOUT attach_lab_client -> stays default OFF / fail-closed!
        panel_u = PrivilegeGrantsPanel(
            trust_store=self.trust_store,
            confirm_callback=lambda *a, **kw: {'confirmed': False},
        )
        self._teardowns.append(panel_u.close_resources)
        job_u = self.root / 'job_f02_untrusted'
        job_u.mkdir(mode=0o700)
        panel_u.set_lab_context(
            w_untrusted['selection'],
            guest_os={'family': 'linux', 'trusted': True},
            hypervisor={'vmid': 233, 'vm_name': 'untrusted-lin-f02'},
        )
        panel_u.bind_durable_run(
            job_dir=job_u, state_path=job_u / 'state.sqlite',
            run_id=secrets.token_hex(16), target_sha256=self.target_sha, run_state='active', run_fence=1,
        )
        self.assertFalse(panel_u.lab_full_checkbox.isChecked())
        self.assertEqual(panel_u._lab_authority_mode, LAB_AUTHORITY_MODE_ADVANCED_ATTESTED)

        # (c) SSH enrollment is NEVER accepted as disposable pre-attach confirmation!
        ssh_enr = _write_private_json(self.root / 'ssh_enr.json', {'schema': 'rea.lab-ssh-client/1'})
        ok_ssh, reason_ssh = panel_u._resolved_disposable_confirmation(
            {'profile': str(ssh_enr), 'binding': w_trusted['binding']},
        )
        self.assertFalse(ok_ssh)

        # (d) Revoking trust on the flat trusted profile fails closed immediately!
        rev = panel.revoke_trusted_lab_policy(reason='f02_test_revoke')
        self.assertTrue(rev['trust']['revoked'])
        self.assertFalse(panel.lab_full_checkbox.isChecked())
        ok_after, _ = panel._resolved_disposable_confirmation(w_trusted['selection'])
        self.assertFalse(ok_after)

        # (e) rea_llm_orchestration.main() paused exit does NOT log run_finished revocation or bump epoch!
        import sqlite3
        from rea_llm_orchestration import main as orch_main
        self.trust_store.trust_lab(
            enrollment_path=w_untrusted['enrollment_path'],
            enrollment_sha256=w_untrusted['enrollment_sha256'],
            lab_id=w_untrusted['worker_id'],
            worker_identity=w_untrusted['binding']['worker'],
            guest_os_family='linux',
            actor='operator',
            consent_acknowledged=True,
            gesture_source='explicit_gui_operator_gesture',
            vmid=233,
        )
        job_p = self.root / 'job_f02_pause'
        job_p.mkdir(mode=0o700)
        bind_file = _write_private_json(job_p / 'lab-binding.json', w_untrusted['selection'])
        state_p = job_p / 'state.sqlite'
        with mock.patch('rea_privilege_grants._trusted_lab_default_dir', return_value=self.trust_store.directory), \
                mock.patch('rea_llm_orchestration.LlmAnalysis.run', return_value={'status': 'paused', 'run_id': 'x', 'reason': 'operator_pause'}), \
                mock.patch('sys.argv', [
                    'rea_llm_orchestration.py', str(self.target),
                    '--state', str(state_p), '--durable',
                    '--lab-config', str(w_untrusted['enrollment_path']),
                    '--lab-binding', str(bind_file),
                    '--provider', 'ollama', '--base', 'http://127.0.0.1:11434', '--model', 'local-m',
                    '--goal', 'Pause epoch check',
                ]), \
                mock.patch('builtins.print'):
            orch_main()
        audit_db = durable_privilege_audit_path(state_p)
        con = sqlite3.connect(str(audit_db))
        try:
            epoch_row = con.execute('SELECT epoch FROM privilege_grant_epochs').fetchone()
            ev_rows = con.execute('SELECT event_kind, payload_json FROM privilege_grant_events').fetchall()
            rev_rows = con.execute('SELECT reason FROM privilege_revocations').fetchall()
        finally:
            con.close()
        self.assertEqual(epoch_row[0], 1)
        self.assertEqual(rev_rows, [])
        self.assertFalse(any(ek == 'grant_revoked' and 'run_finished' in pj for ek, pj in ev_rows))

    # ------------------------------------------------------------------
    # 12. OTLAB-F03: TaskContract + lab.guest.* coexistence WITHOUT counterfeiting coverage
    # ------------------------------------------------------------------
    def test_12_otlab_f03_task_contract_with_guest_ops_and_no_counterfeit_coverage(self):
        from rea_decision_repair import DecisionRejected, validate_decision
        from rea_task_contract import ContractViolation, TaskContract

        w = self._spawn_worker(guest_os='linux', label='f03-contract', vmid=234)
        self.trust_store.trust_lab(
            enrollment_path=w['enrollment_path'],
            enrollment_sha256=w['enrollment_sha256'],
            lab_id=w['worker_id'],
            worker_identity=w['binding']['worker'],
            guest_os_family='linux',
            actor='operator',
            consent_acknowledged=True,
            gesture_source='explicit_gui_operator_gesture',
            vmid=234,
        )
        tc = TaskContract.create(
            self.target_sha,
            functions=[{'procedure': '0x401000', 'arguments': [7]}],
            required_engine='ghidra',
        )
        guest_schemas = model_guest_action_schemas(guest_os_family='linux')
        schema = {
            'type': 'object',
            'required': ['summary', 'evidence_refs', 'actions', 'claims'],
            'additionalProperties': False,
            'properties': {
                'summary': {'type': 'string'},
                'evidence_refs': {'type': 'array', 'items': {'type': 'integer'}},
                'actions': {'type': 'array', 'items': {'anyOf': guest_schemas}},
                'claims': {'type': 'array', 'items': {'type': 'object'}},
            },
        }
        guest_action = {
            'operation': GUEST_OP_COMMAND_EXEC,
            'shell': 'sh',
            'command': 'id',
            'working_dir': '',
            'timeout_seconds': 15,
            'use_guest_elevation': False,
        }
        # (a) validate_decision accepts lab.guest.* even with strict procedure + required_engine TaskContract.
        validate_decision(
            {'summary': 'Run guest check', 'evidence_refs': [1], 'actions': [guest_action], 'claims': []},
            schema, [1], None, task_contract=tc,
        )
        # (b) Static procedure/engine mismatches are STILL strictly rejected!
        with self.assertRaises(ContractViolation) as cv_proc:
            tc.action({'operation': 'ghidra_decompile', 'procedure': '0x999999'})
        self.assertEqual(cv_proc.exception.code, 'task_contract_procedure_mismatch')
        with self.assertRaises(ContractViolation) as cv_eng:
            tc.action({'operation': 'radare_decompile', 'procedure': '0x401000'})
        self.assertEqual(cv_eng.exception.code, 'task_contract_engine_mismatch')
        # (c) Guest ops can NEVER forge TaskContract.observation() or TaskContract.binding()!
        with self.assertRaises(ContractViolation) as cv_bind:
            tc.binding(guest_action, {'engine': 'ghidra', 'target_sha256': self.target_sha}, self.target_sha)
        self.assertEqual(cv_bind.exception.code, 'task_contract_guest_op_cannot_satisfy_contract')

        # (d) Real LabTools._import with TaskContract imports lab.guest.* cleanly WITHOUT task_binding,
        #     and TaskContract.coverage() STILL reports required_engine + function obligations unsatisfied!
        lab_tools = trusted_guest_tools(
            w['enrollment_path'], w['binding'], self.target_sha,
            trust_store=self.trust_store, vmid=234,
        )
        self._teardowns.append(lab_tools.close)
        job_dir = self.root / 'job_f03'
        job_dir.mkdir(mode=0o700)
        state_path = job_dir / 'state.sqlite'
        model = _ScriptedMultiRoleModel({})
        reg = registry_for(lab_tools, model)
        cfg = configuration_for(lab_tools, model, 'F03 contract guest test', rounds=2, task_contract=tc.document)
        cfg.update(lab_selection=w['binding'], lab_guest_os=lab_tools.static_context['guest_os'])
        store = EvidenceStore(state_path)
        self._teardowns.append(store.close)
        coord = RunCoordinator(
            self.target, store, reg,
            local_authority(reg, w['machine_id']),
            configuration=cfg,
        )
        self._teardowns.append(lambda: coord.close(completed=False))
        mgr = PrivilegeGrantManager(durable_privilege_audit_path(state_path))
        self._teardowns.append(mgr.close)
        grant = mgr.issue_lab_full_grant_from_trusted_lab_policy(
            run_id=coord.run_id, target_sha256=self.target_sha, trust_store=self.trust_store,
            enrollment_path=w['enrollment_path'], enrollment_sha256=w['enrollment_sha256'],
            lab_id=w['worker_id'], live_capabilities=lab_tools.capabilities,
            run_lifecycle_fence=coord.fence, run_state='active', vmid=234,
        )
        ctx = Context(coord.master, 'analyst')
        ctx.operation_identity = {'run': coord.run_id, 'task': 'f03-guest-1', 'machine': w['machine_id']}
        pkt = lab_tools.execute_guest_privileged(
            ctx, GUEST_OP_COMMAND_EXEC,
            {'shell': 'sh', 'command': 'id', 'working_dir': '', 'timeout_seconds': 10, 'use_guest_elevation': False},
            grant_manager=mgr, grant_id=grant['grant_id'], guest_identity=grant['guest_identity'],
            run_lifecycle_fence=coord.fence, run_state='active', role='analyst',
            source_refs=(), record_evidence=True,
        )
        self.assertEqual(pkt['receipt']['state'], 'completed')
        rows = store.read(coord.run_id, self.target_sha)
        tr_rows = [r for r in rows if r['kind'] == 'tool_result']
        self.assertEqual(len(tr_rows), 1)
        self.assertNotIn('task_binding', tr_rows[0]['payload'])
        cov = tc.coverage(rows, self.target_sha)
        self.assertFalse(cov['satisfied'])
        self.assertIn('required_engine_observation', cov['missing'])


if __name__ == '__main__':
    unittest.main()
