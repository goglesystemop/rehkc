"""Stage 6C-R1 Production Wiring, Linux/Windows Backend Registration & Cross-Process Audit Tests.

Verifies all 3 independently audited production blockers end-to-end:
1) Genuine production Linux (`linux_static_backend`/`native_backend`) & Windows (`windows_backend`)
   `lab.guest.*` registration (default OFF, trusted_guest_vm only, fail-closed guest-network
   isolation gate — never relying on string blacklists alone, independent elevation gate).
2) Real GUI (`GoalDialog` + `PrivilegeGrantsPanel` + `RunPrivilegeBridge`) -> real durable run
   (`state.sqlite`, real `run_state` & `fence`, zero draft migration) -> real `LabClient` Worker RPC,
   `LabInterventionTools`, Yardımcı Mühendis request banner, and `SelfDevExecutor` (`bubblewrap`).
3) True cross-process durable `0o600` `<job_dir>/privilege-audit.sqlite` persistence across
   Process 1 exit -> fresh Process 2 `GoalDialog.open_record(...)` + `read_privilege_audit_summary`,
   with redacted secrets/contents and ZERO live grants restored.
"""
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import uuid
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))

from rea_agent_tools import validate_action
from rea_analysis import digest_file
from rea_durable_analysis import local_authority, registry_for
from rea_engineer_code_edit import (
    PROJECT_KIND_EXTERNAL,
    apply_patch_to_isolated_scratch,
    build_source_edit_config,
    preview_patch_proposal,
    stage_isolated_scratch,
)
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
)
from rea_lab_store import LabStore
from rea_lab_windows_backend import windows_backend
from rea_lab_worker import LabService, linux_static_backend, serve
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
from rea_privilege_runtime import read_authoritative_run_context
from rea_run_coordinator import RunCoordinator
from rea_self_dev_executor import probe_os_sandbox_capability
from rea_task_store import RecoveryRequired
from rehkc_goal_state import read_privilege_audit_summary


def _controlled_runner(recorded_calls):
    def _run(argv, *, cwd=None, timeout=30, cancel_event=None, elevated=False):
        if cancel_event is not None and cancel_event.is_set():
            return {
                'exit_code': -15,
                'cancelled_best_effort': True,
                'timed_out': False,
                'stdout': '',
                'stderr': 'cancelled_in_flight_best_effort',
                'rollback_guaranteed': False,
            }
        recorded_calls.append({'argv': list(argv), 'cwd': cwd, 'elevated': bool(elevated)})
        return {
            'exit_code': 0,
            'cancelled_best_effort': False,
            'timed_out': False,
            'stdout': f'controlled-prod-runner(elev={elevated}): ' + ' '.join(argv[:4]),
            'stderr': '',
            'rollback_guaranteed': False,
        }
    return _run


def _start_production_worker(root: Path, target_file: Path, *, os_family: str,
                             enable_guest_privilege: bool = True,
                             network_isolation_verified: bool = True,
                             elevation_authorized: bool = False):
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    secret_file = root / 'client.key'
    secret_file.write_text(secrets.token_hex(32) + '\n', encoding='utf-8')
    secret_file.chmod(0o600)
    target_sha = digest_file(target_file)
    store = LabStore(root / 'worker-state')
    recorded_calls = []
    exec_root = root / f'guest-{os_family}-fs'
    exec_root.mkdir(mode=0o700, parents=True, exist_ok=True)

    cfg = {
        'root': str(root / 'worker-state'),
        'targets': {target_sha: str(target_file)},
    }
    verifier_priv_pem = None
    verifier_pub_pem = None
    signed_receipt = None
    if enable_guest_privilege:
        if network_isolation_verified:
            import time as _time
            verifier_priv_pem, verifier_pub_pem = generate_verifier_keypair_pem()
            now_s = int(_time.time())
            # Explicitly labeled local Ed25519 verifier test fixture (NOT a live Proxmox/VM network probe).
            signed_receipt = sign_network_isolation_receipt(
                verifier_priv_pem,
                {
                    'schema': NETWORK_ISOLATION_RECEIPT_SCHEMA,
                    'receipt_id': uuid.uuid4().hex,
                    'verifier_id': 'ankare-local-signed-test-fixture',
                    'guest_machine_id': store.machine_id,
                    'guest_os_family': os_family,
                    'ssh_host_key_sha256': None,
                    'worker_manifest_sha256': None,
                    'network_perimeter_id': f'fixture-isolated-vlan-{os_family}',
                    'proxmox_mgmt_cidr': '10.99.0.0/24',
                    'proxmox_mgmt_unreachable_verified': True,
                    'boundary_kind': 'controlled_test_isolated_fixture',
                    'issued_utc': now_s - 5,
                    'expires_utc': now_s + 3600,
                    'fixture_attestation': True,
                    'live_network_probe_performed': False,
                },
            )
            net_iso = {
                'receipt': signed_receipt,
                'expected_network_perimeter_id': f'fixture-isolated-vlan-{os_family}',
            }
            cfg['trusted_verifier_public_key_pem'] = verifier_pub_pem
        else:
            net_iso = {
                'verified': False,
                'boundary_kind': 'unverified',
                'proxmox_mgmt_unreachable_verified': False,
                'attestation_sha256': '',
            }
        elev = (
            {
                'authorized': True,
                'credential_source': 'separate_guest_sudoers_policy' if os_family == 'linux' else 'separate_guest_admin_account',
                'account': 'root' if os_family == 'linux' else 'GuestAdmin',
            }
            if elevation_authorized else
            {'authorized': False}
        )
        cfg['guest_privilege'] = {
            'schema': GUEST_PRIVILEGE_PROFILE_SCHEMA,
            'enabled': True,
            'host_role': 'trusted_guest_vm',
            'guest_os_family': os_family,
            'pinned_machine_id': store.machine_id,
            'network_isolation': net_iso,
            'elevation': elev,
            'execution_root': str(exec_root),
        }
        cfg['_guest_privilege_command_runner'] = _controlled_runner(recorded_calls)

    # Exercise the ACTUAL production backend registration functions!
    if os_family == 'linux':
        tools, registry = linux_static_backend(cfg)
    else:
        tools, registry = windows_backend(cfg)

    ops = list(registry.operations)
    clients = {
        'operator': {
            'token_file': str(secret_file),
            'realm': 'operator',
            'targets': [target_sha],
            'operations': ops,
            'privileges': ['user', 'guest_full'] if enable_guest_privilege else ['user'],
        },
    }
    backend_identity = {}
    if getattr(tools, 'native_identity', None):
        backend_identity['guest_privilege'] = tools.native_identity
    service = LabService(store, registry, {target_sha: target_file}, clients, backend_identity=backend_identity, workers=2)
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
        guest_os_family=os_family,
        transport_kind='worker_hmac_rpc',
        guest_network_isolation_verified=(enable_guest_privilege and network_isolation_verified),
        network_isolation_receipt=signed_receipt,
        trusted_verifier_public_key_pem=verifier_pub_pem,
        require_live_probe=False,
        display_label=f'prod-{os_family}',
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
                'os': 'Linux' if os_family == 'linux' else 'Windows',
                'architecture': 'x86_64' if os_family == 'linux' else 'AMD64',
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
        registry=registry,
        profile=profile,
        selection=selection,
        guest_identity=guest_identity,
        network_isolation_receipt=signed_receipt,
        verifier_pub_pem=verifier_pub_pem,
        verifier_priv_pem=verifier_priv_pem,
        target_sha=target_sha,
        recorded_calls=recorded_calls,
        exec_root=exec_root,
        shutdown=shutdown,
    )


def _create_real_durable_job(job_dir: Path, target_file: Path, *, lab_selection=None,
                             goal='Stage 6C-R1 durable wiring test', final_state='running'):
    """Create an actual RunCoordinator durable job (`run.json` + `state.sqlite`) matching GoalDialog schema."""
    from rehkc_goal_ui import SCHEMA as GOAL_SCHEMA
    job_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    state_path = job_dir / 'state.sqlite'
    fake_engine = job_dir / 'fake-engine.bin'
    if lab_selection is None:
        fake_engine.write_bytes(b'#!/bin/sh\nexit 0\n')
        fake_engine.chmod(0o700)
    store = EvidenceStore(state_path)
    reg = registry_for()
    auth = local_authority(reg)
    cfg = {
        'workflow': GOAL_SCHEMA,
        'goal': goal,
        'rounds': 2,
        'model': {'provider': 'lmstudio', 'origin': 'http://127.0.0.1:1234', 'model': 'local-test-model'},
    }
    if lab_selection is not None:
        cfg['lab_selection'] = lab_selection['binding']
    else:
        cfg['engine'] = {'path': str(fake_engine.resolve()), 'sha256': digest_file(fake_engine)}
    coord = RunCoordinator(target_file, store, reg, auth, configuration=cfg, window_seconds=120)
    run_id = coord.run_id
    real_fence = coord.fence
    # Keep state as requested (`running`, `paused`, `completed`, etc.) cleanly in state.sqlite
    if final_state == 'completed':
        coord.close(completed=True, reason='completed for test')
    elif final_state == 'paused':
        coord.close(completed=False, reason='paused for test')
    else:
        # Release heartbeat thread cleanly while leaving real durable state='running' for live GUI test
        coord.closing.set()
        coord.watcher.join(timeout=2)
    store.close()
    record = {
        'schema': GOAL_SCHEMA,
        'target': str(target_file.resolve()),
        'engine': '' if lab_selection is not None else str(fake_engine.resolve()),
        'goal': goal,
        'provider': 'lmstudio',
        'base': 'http://127.0.0.1:1234',
        'model': 'local-test-model',
        'cloud_model': '',
        'run_id': run_id,
    }
    if lab_selection is not None:
        record['lab_selection'] = lab_selection
        (job_dir / 'lab-selection.json').write_text(json.dumps(lab_selection, indent=2) + '\n', encoding='utf-8')
        os.chmod(job_dir / 'lab-selection.json', 0o600)
    run_json = job_dir / 'run.json'
    run_json.write_text(json.dumps(record, indent=2) + '\n', encoding='utf-8')
    os.chmod(run_json, 0o600)
    os.chmod(state_path, 0o600)
    return run_id, real_fence, state_path, run_json


class Stage6CR1ProductionRegistrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir='/tmp', prefix='s6cr1-prod-')
        self.root = Path(self.tmp.name)
        self.target = self.root / 'sample.elf'
        self.target.write_bytes(b'\x7fELF' + b'\x00' * 128)
        self.target_sha = digest_file(self.target)
        self.run_id = uuid.uuid4().hex
        self.mgr = PrivilegeGrantManager(self.root / 'audit.sqlite')

    def tearDown(self):
        self.mgr.close()
        self.tmp.cleanup()

    def test_blocker1_default_off_and_untrusted_host_roles_rejected_in_linux_and_windows_production(self):
        """Production linux_static_backend & windows_backend default OFF and refuse local_host/proxmox/qga."""
        # Default OFF: zero lab.guest.* registered in both production backends!
        _, lin_reg = linux_static_backend({})
        _, win_reg = windows_backend({})
        self.assertFalse(any(op.startswith('lab.guest.') for op in lin_reg.operations))
        self.assertFalse(any(op.startswith('lab.guest.') for op in win_reg.operations))

        # Untrusted host roles MUST fail closed on both Linux and Windows registration!
        for bad_role in ('local_host', 'proxmox_host', 'hypervisor', 'qga', 'qga_passive'):
            bad_cfg = {
                'guest_privilege': {
                    'schema': GUEST_PRIVILEGE_PROFILE_SCHEMA,
                    'enabled': True,
                    'host_role': bad_role,
                    'guest_os_family': 'linux',
                    'pinned_machine_id': uuid.uuid4().hex,
                },
            }
            with self.assertRaises(PrivilegeDenied) as cm_l:
                linux_static_backend(bad_cfg)
            self.assertEqual(cm_l.exception.code, 'untrusted_host_role')

            bad_cfg_w = dict(bad_cfg, guest_privilege=dict(bad_cfg['guest_privilege'], guest_os_family='windows'))
            with self.assertRaises(PrivilegeDenied) as cm_w:
                windows_backend(bad_cfg_w)
            self.assertEqual(cm_w.exception.code, 'untrusted_host_role')

        # Worker without guest_privilege config fails LabClient.execute_guest_privileged with unsupported_transport
        w_off = _start_production_worker(self.root / 'lin-off', self.target, os_family='linux', enable_guest_privilege=False)
        lab_off = LabTools(w_off.profile)
        try:
            ctx = SimpleNamespace(
                master=SimpleNamespace(run_id=self.run_id, digest=self.target_sha, coordinator=SimpleNamespace(owner={'pid': os.getpid()}, fence=1), check=lambda: None),
                operation_identity={'run': self.run_id, 'task': 't/off', 'machine': w_off.store.machine_id},
            )
            with self.assertRaises(PrivilegeDenied) as cm:
                lab_off.execute_guest_privileged(
                    ctx, GUEST_OP_FILE_LIST, {'path': '/tmp', 'use_guest_elevation': False},
                    grant_manager=self.mgr, grant_id=None, guest_identity=w_off.guest_identity,
                )
            self.assertEqual(cm.exception.code, 'unsupported_transport')
        finally:
            lab_off.close()
            w_off.shutdown()

    def test_blocker1_production_linux_and_windows_registration_and_network_isolation_gate(self):
        """Production Linux & Windows backends register real lab.guest.* ops and FAIL CLOSED on unverified network isolation."""
        # 1) Linux production Worker WITHOUT verified guest-network isolation:
        #    file CRUD works under operator grant, while arbitrary command_exec & package install FAIL CLOSED!
        w_lin_uniso = _start_production_worker(
            self.root / 'lin-uniso', self.target, os_family='linux',
            enable_guest_privilege=True, network_isolation_verified=False, elevation_authorized=False,
        )
        lab_uniso = LabTools(w_lin_uniso.profile)
        try:
            self.assertTrue(all(op in lab_uniso.capabilities['operations'] for op in GUEST_OPERATIONS))
            g = self.mgr.issue_lab_full_grant(
                run_id=self.run_id, target_sha256=self.target_sha,
                guest_identity=w_lin_uniso.guest_identity,
                reason='Linux unisolated network check',
                consent_acknowledged=True, gesture_source='explicit_gui_operator_gesture',
            )
            mk_ctx = lambda tid: SimpleNamespace(
                master=SimpleNamespace(run_id=self.run_id, digest=self.target_sha, coordinator=SimpleNamespace(owner={'pid': os.getpid()}, fence=1), check=lambda: None),
                operation_identity={'run': self.run_id, 'task': tid, 'machine': w_lin_uniso.store.machine_id},
            )
            # Truly read-only file ops work inside execution_root; mutating file_write / os_config / command_exec / package install FAIL CLOSED!
            (w_lin_uniso.exec_root / 'work').mkdir(parents=True, exist_ok=True)
            (w_lin_uniso.exec_root / 'work' / 'seed.txt').write_text('linux-readonly-ok', encoding='utf-8')
            p_r = lab_uniso.execute_guest_privileged(
                mk_ctx('lin/fr'), GUEST_OP_FILE_READ,
                {'path': '/work/seed.txt', 'max_bytes': 128, 'use_guest_elevation': False},
                grant_manager=self.mgr, grant_id=g['grant_id'], guest_identity=w_lin_uniso.guest_identity,
            )
            self.assertEqual(p_r['receipt']['state'], 'completed')
            self.assertEqual(p_r['body']['result']['text'], 'linux-readonly-ok')

            with self.assertRaises(PrivilegeDenied) as cm_fw:
                lab_uniso.execute_guest_privileged(
                    mk_ctx('lin/fw-blocked'), GUEST_OP_FILE_WRITE,
                    {'path': '/work/hello.txt', 'content': 'linux-prod-blocked', 'overwrite': True, 'use_guest_elevation': False},
                    grant_manager=self.mgr, grant_id=g['grant_id'], guest_identity=w_lin_uniso.guest_identity,
                )
            self.assertEqual(cm_fw.exception.code, 'guest_network_isolation_unverified')

            with self.assertRaises(PrivilegeDenied) as cm_os:
                lab_uniso.execute_guest_privileged(
                    mk_ctx('lin/os-blocked'), GUEST_OP_OS_CONFIG,
                    {'target_kind': 'service', 'target_name': 'guest-agent', 'action': 'restart', 'value': '', 'use_guest_elevation': False},
                    grant_manager=self.mgr, grant_id=g['grant_id'], guest_identity=w_lin_uniso.guest_identity,
                )
            self.assertEqual(cm_os.exception.code, 'guest_network_isolation_unverified')

            # Arbitrary command MUST FAIL CLOSED even for a benign command (`echo hi`) when network isolation is unverified!
            with self.assertRaises(PrivilegeDenied) as cm_net:
                lab_uniso.execute_guest_privileged(
                    mk_ctx('lin/cmd-blocked'), GUEST_OP_COMMAND_EXEC,
                    {'shell': 'sh', 'command': 'echo hi', 'working_dir': '/work', 'timeout_seconds': 10, 'use_guest_elevation': False},
                    grant_manager=self.mgr, grant_id=g['grant_id'], guest_identity=w_lin_uniso.guest_identity,
                )
            self.assertEqual(cm_net.exception.code, 'guest_network_isolation_unverified')

            # Networked package install MUST also FAIL CLOSED when network isolation is unverified!
            with self.assertRaises(PrivilegeDenied) as cm_pkg:
                lab_uniso.execute_guest_privileged(
                    mk_ctx('lin/pkg-blocked'), GUEST_OP_PACKAGE_MANAGE,
                    {'action': 'install', 'package_name': 'gdb', 'manager': 'apt', 'use_guest_elevation': False},
                    grant_manager=self.mgr, grant_id=g['grant_id'], guest_identity=w_lin_uniso.guest_identity,
                )
            self.assertEqual(cm_pkg.exception.code, 'guest_network_isolation_unverified')
        finally:
            lab_uniso.close()
            w_lin_uniso.shutdown()

        # 2) Linux production Worker WITH verified guest-network isolation + separate elevation:
        w_lin_iso = _start_production_worker(
            self.root / 'lin-iso', self.target, os_family='linux',
            enable_guest_privilege=True, network_isolation_verified=True, elevation_authorized=True,
        )
        lab_lin = LabTools(w_lin_iso.profile)
        try:
            run2 = uuid.uuid4().hex
            g2 = self.mgr.issue_lab_full_grant(
                run_id=run2, target_sha256=self.target_sha,
                guest_identity=w_lin_iso.guest_identity,
                reason='Verified isolated Linux guest Worker test',
                consent_acknowledged=True, gesture_source='explicit_gui_operator_gesture',
                require_live_probe=False,
            )
            mk_ctx2 = lambda tid: SimpleNamespace(
                master=SimpleNamespace(run_id=run2, digest=self.target_sha, coordinator=SimpleNamespace(owner={'pid': os.getpid()}, fence=1), check=lambda: None),
                operation_identity={'run': run2, 'task': tid, 'machine': w_lin_iso.store.machine_id},
            )
            p_cmd = lab_lin.execute_guest_privileged(
                mk_ctx2('lin/cmd'), GUEST_OP_COMMAND_EXEC,
                {'shell': 'bash', 'command': 'uname -a', 'working_dir': '', 'timeout_seconds': 15, 'use_guest_elevation': True},
                grant_manager=self.mgr, grant_id=g2['grant_id'], guest_identity=w_lin_iso.guest_identity,
            )
            self.assertEqual(p_cmd['receipt']['state'], 'completed')
            self.assertTrue(p_cmd['body']['result']['production_backend'])
            self.assertTrue(p_cmd['body']['result']['guest_elevation_used'])
            self.assertEqual(w_lin_iso.recorded_calls[-1]['argv'][:3], ['sudo', '-n', '--'])

            p_pkg = lab_lin.execute_guest_privileged(
                mk_ctx2('lin/pkg'), GUEST_OP_PACKAGE_MANAGE,
                {'action': 'install', 'package_name': 'strace', 'manager': 'apt', 'use_guest_elevation': True},
                grant_manager=self.mgr, grant_id=g2['grant_id'], guest_identity=w_lin_iso.guest_identity,
            )
            self.assertEqual(p_pkg['body']['result']['state'], 'installed')
            self.assertEqual(w_lin_iso.recorded_calls[-1]['argv'], ['sudo', '-n', '--', 'apt-get', 'install', '-y', '--', 'strace'])

            p_svc = lab_lin.execute_guest_privileged(
                mk_ctx2('lin/svc'), GUEST_OP_OS_CONFIG,
                {'target_kind': 'service', 'target_name': 'guest-agent', 'action': 'restart', 'value': '', 'use_guest_elevation': False},
                grant_manager=self.mgr, grant_id=g2['grant_id'], guest_identity=w_lin_iso.guest_identity,
            )
            self.assertEqual(p_svc['receipt']['state'], 'completed')
            self.assertEqual(w_lin_iso.recorded_calls[-1]['argv'], ['systemctl', 'restart', '--no-pager', 'guest-agent'])

            # Windows registry on Linux guest MUST fail!
            with self.assertRaises(RecoveryRequired):
                lab_lin.execute_guest_privileged(
                    mk_ctx2('lin/reg-denied'), GUEST_OP_OS_CONFIG,
                    {'target_kind': 'registry', 'target_name': r'HKLM\Software\Test\K', 'action': 'get', 'value': '', 'use_guest_elevation': False},
                    grant_manager=self.mgr, grant_id=g2['grant_id'], guest_identity=w_lin_iso.guest_identity,
                )
        finally:
            lab_lin.close()
            w_lin_iso.shutdown()

        # 3) Windows production Worker (`windows_backend`) WITH verified guest-network isolation:
        w_win = _start_production_worker(
            self.root / 'win-iso', self.target, os_family='windows',
            enable_guest_privilege=True, network_isolation_verified=True, elevation_authorized=False,
        )
        lab_win = LabTools(w_win.profile)
        try:
            self.assertTrue(all(op in lab_win.capabilities['operations'] for op in GUEST_OPERATIONS))
            run3 = uuid.uuid4().hex
            g3 = self.mgr.issue_lab_full_grant(
                run_id=run3, target_sha256=self.target_sha,
                guest_identity=w_win.guest_identity,
                reason='Verified isolated Windows guest Worker test',
                consent_acknowledged=True, gesture_source='explicit_gui_operator_gesture',
                require_live_probe=False,
            )
            mk_ctx3 = lambda tid: SimpleNamespace(
                master=SimpleNamespace(run_id=run3, digest=self.target_sha, coordinator=SimpleNamespace(owner={'pid': os.getpid()}, fence=1), check=lambda: None),
                operation_identity={'run': run3, 'task': tid, 'machine': w_win.store.machine_id},
            )
            p_wfw = lab_win.execute_guest_privileged(
                mk_ctx3('win/fw'), GUEST_OP_FILE_WRITE,
                {'path': r'C:\LabWork\probe.txt', 'content': 'win-prod-ok', 'overwrite': True, 'use_guest_elevation': False},
                grant_manager=self.mgr, grant_id=g3['grant_id'], guest_identity=w_win.guest_identity,
            )
            self.assertEqual(p_wfw['receipt']['state'], 'completed')
            self.assertEqual((w_win.exec_root / 'LabWork' / 'probe.txt').read_text(encoding='utf-8'), 'win-prod-ok')

            p_wcmd = lab_win.execute_guest_privileged(
                mk_ctx3('win/ps'), GUEST_OP_COMMAND_EXEC,
                {'shell': 'powershell', 'command': 'Get-Date', 'working_dir': r'C:\LabWork', 'timeout_seconds': 15, 'use_guest_elevation': False},
                grant_manager=self.mgr, grant_id=g3['grant_id'], guest_identity=w_win.guest_identity,
            )
            self.assertEqual(p_wcmd['receipt']['state'], 'completed')
            self.assertEqual(w_win.recorded_calls[-1]['argv'][:3], ['powershell.exe', '-NoProfile', '-NonInteractive'])

            p_wreg = lab_win.execute_guest_privileged(
                mk_ctx3('win/reg'), GUEST_OP_OS_CONFIG,
                {'target_kind': 'registry', 'target_name': r'HKLM\Software\AnkaReLab\Flag', 'action': 'set', 'value': '1', 'use_guest_elevation': False},
                grant_manager=self.mgr, grant_id=g3['grant_id'], guest_identity=w_win.guest_identity,
            )
            self.assertEqual(p_wreg['receipt']['state'], 'completed')
            self.assertEqual(w_win.recorded_calls[-1]['argv'][:2], ['reg.exe', 'add'])

            # Elevation requested when elevation.authorized=False MUST fail closed!
            with self.assertRaises(RecoveryRequired):
                lab_win.execute_guest_privileged(
                    mk_ctx3('win/elev-no'), GUEST_OP_COMMAND_EXEC,
                    {'shell': 'powershell', 'command': 'whoami /priv', 'working_dir': '', 'timeout_seconds': 10, 'use_guest_elevation': True},
                    grant_manager=self.mgr, grant_id=g3['grant_id'], guest_identity=w_win.guest_identity,
                )
        finally:
            lab_win.close()
            w_win.shutdown()


class Stage6CR1EndToEndGuiRuntimeAndDurableAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
        from PyQt5.QtWidgets import QApplication
        cls.app = QApplication.instance() or QApplication(['test_stage6c_r1'])

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir='/tmp', prefix='s6cr1-e2e-')
        self.root = Path(self.tmp.name)
        self.target = self.root / 'sample.elf'
        self.target.write_bytes(b'\x7fELF' + b'\x00' * 128)
        self.target_sha = digest_file(self.target)
        self.isolated_ws = self.root / 'isolated-dev-copy'
        self.isolated_ws.mkdir(mode=0o700)
        (self.isolated_ws / 'helper.py').write_text('def add(a, b):\n    return a + b\n', encoding='utf-8')
        self.fake_main = self.root / 'protected-main'
        self.fake_main.mkdir(mode=0o700)

    def tearDown(self):
        self.tmp.cleanup()

    def test_blocker2_gui_to_real_durable_run_to_worker_and_self_dev_sandbox_and_revocation(self):
        """Full path: GoalDialog -> real durable run -> GUI checkboxes -> LabClient Worker RPC + Yardımcı Mühendis -> bwrap sandbox."""
        from rehkc_goal_ui import GoalDialog

        old_cfg = os.environ.get('REHKC_CONFIG_DIR')
        old_data = os.environ.get('REHKC_DATA_DIR')
        os.environ['REHKC_CONFIG_DIR'] = str(self.root / 'cfg')
        os.environ['REHKC_DATA_DIR'] = str(self.root / 'data')

        w_lin = _start_production_worker(
            self.root / 'lin-e2e', self.target, os_family='linux',
            enable_guest_privilege=True, network_isolation_verified=True, elevation_authorized=False,
        )
        lab_client = LabTools(w_lin.profile)
        job_dir = self.root / 'durable-job-1'
        run_id, real_fence, state_path, _run_json = _create_real_durable_job(
            job_dir, self.target, lab_selection=w_lin.selection, final_state='running',
        )
        try:
            dlg = GoalDialog(None, str(self.target), '', {})
            try:
                pp = dlg.privilege_panel
                pp.protected_main_roots = (str(self.fake_main),)
                pp._confirm_callback = lambda kind, ctx: {
                    'confirmed': True,
                    'consent_acknowledged': True,
                    'reason': f'Operator GUI approved {kind} for durable run',
                }

                # 1) NO DRAFT APPROVAL: before durable run is bound, BOTH checkboxes are OFF & DISABLED!
                self.assertFalse(pp.lab_full_checkbox.isChecked())
                self.assertFalse(pp.self_dev_checkbox.isChecked())
                self.assertFalse(pp.lab_full_checkbox.isEnabled())
                self.assertFalse(pp.self_dev_checkbox.isEnabled())
                self.assertIsNone(pp.manager)
                with self.assertRaises(PrivilegeDenied) as cm_nodur:
                    dlg.execute_authorized_lab_guest_action(
                        GUEST_OP_FILE_LIST, {'path': '/work', 'use_guest_elevation': False}, lab_client=lab_client,
                    )
                self.assertEqual(cm_nodur.exception.code, 'no_durable_run')

                # 2) Bind real durable run (state='running', real fence from state.sqlite) + selected LAB
                dlg.job_dir = job_dir
                dlg.state_path = state_path
                dlg.run_id = run_id
                dlg.attach_lab_client(lab_client)
                pp.bind_durable_run(
                    job_dir=job_dir, state_path=state_path, run_id=run_id,
                    target_sha256=self.target_sha, run_state='running', run_fence=real_fence,
                )
                pp.set_lab_context(
                    w_lin.selection,
                    guest_os={'family': 'linux', 'trusted': True},
                    guest_network_isolation_verified=True,
                    network_isolation_receipt=w_lin.network_isolation_receipt,
                    trusted_verifier_public_key_pem=w_lin.verifier_pub_pem,
                    require_live_probe=False,
                )
                # Still DEFAULT OFF after binding durable run!
                self.assertFalse(pp.lab_full_checkbox.isChecked())
                self.assertFalse(pp.self_dev_checkbox.isChecked())
                self.assertTrue(pp.lab_full_checkbox.isEnabled())
                # Execution fails closed while checkbox is OFF
                with self.assertRaises(PrivilegeDenied) as cm_off:
                    dlg.execute_authorized_lab_guest_action(
                        GUEST_OP_FILE_WRITE,
                        {'path': '/work/denied.txt', 'content': 'x', 'overwrite': True, 'use_guest_elevation': False},
                    )
                self.assertEqual(cm_off.exception.code, 'default_off')

                # 3) Operator enables Grant A (Seçili LAB'da Tam Yetki) in GUI -> executes REAL production Worker RPC!
                pp.lab_full_checkbox.setChecked(True)
                self.assertTrue(pp.lab_full_checkbox.isChecked())
                self.assertFalse(pp.self_dev_checkbox.isChecked())  # Strictly independent!

                p_fw = dlg.execute_authorized_lab_guest_action(
                    GUEST_OP_FILE_WRITE,
                    {'path': '/work/gui-wired.txt', 'content': 'REAL_GUI_TO_WORKER_OK', 'overwrite': True, 'use_guest_elevation': False},
                )
                self.assertEqual(p_fw['receipt']['state'], 'completed')
                self.assertEqual((w_lin.exec_root / 'work' / 'gui-wired.txt').read_text(encoding='utf-8'), 'REAL_GUI_TO_WORKER_OK')

                p_cmd = dlg.execute_authorized_lab_guest_action(
                    GUEST_OP_COMMAND_EXEC,
                    {'shell': 'sh', 'command': 'id', 'working_dir': '/work', 'timeout_seconds': 15, 'use_guest_elevation': False},
                )
                self.assertEqual(p_cmd['receipt']['state'], 'completed')
                self.assertTrue(p_cmd['body']['result']['production_backend'])

                # Self-dev MUST STILL fail closed while only LAB is enabled!
                with self.assertRaises(PrivilegeDenied) as cm_ind:
                    dlg.execute_authorized_self_dev_edit('helper.py', 'x = 1\n')
                self.assertEqual(cm_ind.exception.code, 'default_off')

                # 4) Yardımcı Mühendis submits dev request -> durable audit + GUI banner, NEVER self-approves!
                req = dlg.submit_engineer_dev_request(
                    proposed_feature_or_fix='Add multiply helper in isolated dev copy',
                    reason='Needed for analysis fixture helper (token=sk-TESTREDACTED999999999)',
                    intended_workspace=str(self.isolated_ws),
                    proposed_files=['helper.py'],
                    scope_summary='Edit helper.py and run pytest/unittest in bubblewrap sandbox',
                )
                self.assertFalse(req['self_approved'])
                self.assertFalse(pp.dev_request_container.isHidden())
                self.assertFalse(pp.self_dev_checkbox.isChecked())

                # Protected main root rejected in GUI
                pp.self_dev_workspace_edit.setText(str(self.fake_main))
                self.assertFalse(pp.self_dev_checkbox.isEnabled())

                # Operator approves isolated dev workspace in GUI -> real file edit + REAL bubblewrap sandbox command!
                pp.self_dev_workspace_edit.setText(str(self.isolated_ws))
                self.assertTrue(pp.self_dev_checkbox.isEnabled())
                pp.self_dev_checkbox.setChecked(True)
                self.assertTrue(pp.self_dev_checkbox.isChecked())
                self.assertEqual(pp.status_summary()['combination'], 'both')

                edit_res = dlg.execute_authorized_self_dev_edit(
                    'helper.py', 'def add(a, b):\n    return a + b\n\ndef mul(a, b):\n    return a * b\n',
                )
                self.assertFalse(edit_res['promotion_performed'])
                self.assertIn('def mul', (self.isolated_ws / 'helper.py').read_text(encoding='utf-8'))

                sb_cap = probe_os_sandbox_capability()
                self.assertTrue(sb_cap['available'], f'Expected bubblewrap on host: {sb_cap}')
                cmd_res = dlg.execute_authorized_self_dev_command(
                    [
                        '/usr/bin/python3', '-c',
                        'import helper, pathlib; assert helper.mul(6, 7) == 42; '
                        'print("BWRAP_MUL_OK"); '
                        'print("MAIN_VISIBLE=" + str(pathlib.Path("/home/poyrazhkc/.codex").exists()))',
                    ],
                )
                self.assertEqual(cmd_res['exit_code'], 0)
                self.assertTrue(cmd_res['sandbox_enforced'])
                self.assertIn('BWRAP_MUL_OK', cmd_res['stdout'])
                self.assertIn('MAIN_VISIBLE=False', cmd_res['stdout'])

                # Promotion MUST FAIL CLOSED without separate explicit approval!
                with self.assertRaises(PrivilegeDenied) as cm_promo:
                    dlg.request_authorized_self_dev_promotion(str(self.fake_main), promotion_action='merge_to_main')
                self.assertIn(cm_promo.exception.code, ('promotion_requires_separate_approval', 'promotion_target_permanently_forbidden'))

                # 5) GUI one-step revocation of LAB propagates to Worker & blocks subsequent LAB calls while Self-Dev stays ON!
                pp.lab_revoke_button.click()
                self.assertFalse(pp.lab_full_checkbox.isChecked())
                self.assertTrue(pp.self_dev_checkbox.isChecked())
                self.assertEqual(pp.status_summary()['combination'], 'self_dev_only')
                with self.assertRaises(PrivilegeDenied) as cm_rev:
                    dlg.execute_authorized_lab_guest_action(
                        GUEST_OP_FILE_READ, {'path': '/work/gui-wired.txt', 'max_bytes': 128, 'use_guest_elevation': False},
                    )
                self.assertEqual(cm_rev.exception.code, 'default_off')

                # Revoke Self-Dev -> Stage 6A scoped scratch editing STILL works when Self-Dev is OFF!
                pp.self_dev_revoke_button.click()
                self.assertEqual(pp.status_summary()['combination'], 'neither')
                s6a_src = self.root / 's6a-src'
                s6a_scr = self.root / 's6a-scr'
                s6a_src.mkdir(mode=0o700)
                (s6a_src / 'm.py').write_text('X = 1\n', encoding='utf-8')
                s6a_cfg = build_source_edit_config(s6a_src, ['m.py'], s6a_scr, project_kind=PROJECT_KIND_EXTERNAL, allow_promotion=False)
                stage_isolated_scratch(s6a_cfg)
                patch = {'rel_path': 'm.py', 'expected_base_sha256': s6a_cfg['pinned_file_hashes']['m.py'],
                         'hunks': [{'expected_original': 'X = 1', 'replacement': 'X = 2', 'rationale': '6A preserved'}]}
                self.assertTrue(preview_patch_proposal(s6a_cfg, patch)['admissible'])
                applied = apply_patch_to_isolated_scratch(s6a_cfg, patch, backup_dir=self.root / 's6a-bak', backup_tag='ok')
                self.assertFalse(applied['live_source_modified'])

                # Alternate local static AgentTools route refuses both privileged namespaces
                for bad_op in ('lab.guest.command_exec', 'self_dev.command_exec'):
                    with self.assertRaises(PermissionError):
                        validate_action({'operation': bad_op, 'command': 'id'})

                # No hidden bwrap fallback when OS sandbox is unavailable!
                pp._sandbox_probe_override = {'available': False, 'engine': None, 'mode': 'limited_no_os_sandbox', 'reason': 'simulated missing bwrap'}
                pp._sandbox_status = dict(pp._sandbox_probe_override)
                dlg.privilege_bridge._self_dev_executor = None
                pp.self_dev_checkbox.setChecked(True)
                with self.assertRaises(PrivilegeDenied) as cm_nosb:
                    dlg.execute_authorized_self_dev_command(['/usr/bin/python3', '-c', 'print(1)'])
                self.assertEqual(cm_nosb.exception.code, 'os_sandbox_unavailable')

                # REAL state.sqlite fence bump & completed state immediately reject stale grant (NO fake run_state='active')!
                import sqlite3 as _sqlite3
                conn = _sqlite3.connect(str(state_path))
                try:
                    conn.execute('UPDATE durable_runs SET fence = fence + 1 WHERE id=?', (run_id,))
                    conn.commit()
                finally:
                    conn.close()
                with self.assertRaises(PrivilegeDenied) as cm_fence:
                    dlg.execute_authorized_self_dev_edit('helper.py', 'should_fail_fence')
                self.assertEqual(cm_fence.exception.code, 'lifecycle_fence_mismatch')

                conn = _sqlite3.connect(str(state_path))
                try:
                    conn.execute("UPDATE durable_runs SET state = 'completed' WHERE id=?", (run_id,))
                    conn.commit()
                finally:
                    conn.close()
                with self.assertRaises(PrivilegeDenied) as cm_done:
                    dlg.execute_authorized_self_dev_edit('helper.py', 'should_fail_completed')
                self.assertEqual(cm_done.exception.code, 'run_not_active')
            finally:
                dlg.close()
        finally:
            lab_client.close()
            w_lin.shutdown()
            if old_cfg is None:
                os.environ.pop('REHKC_CONFIG_DIR', None)
            else:
                os.environ['REHKC_CONFIG_DIR'] = old_cfg
            if old_data is None:
                os.environ.pop('REHKC_DATA_DIR', None)
            else:
                os.environ['REHKC_DATA_DIR'] = old_data

    def test_blocker3_true_cross_process_durable_0600_audit_persistence_and_zero_live_grants(self):
        """Process 1 grants/acts/exits -> `<job_dir>/privilege-audit.sqlite` (0o600) survives -> Process 2 reopens same job: audit visible, ZERO live grants."""
        job_dir = self.root / 'cross-proc-job'
        run_id, _fence, state_path, run_json = _create_real_durable_job(job_dir, self.target, final_state='running')
        app_dir = str(Path(__file__).resolve().parents[1] / 'app')
        env = dict(os.environ, QT_QPA_PLATFORM='offscreen', PYTHONPATH=app_dir,
                   REHKC_CONFIG_DIR=str(self.root / 'cfg'), REHKC_DATA_DIR=str(self.root / 'data'))

        # Process 1: Open GoalDialog, bind durable job, submit dev request + secret, enable self-dev, edit file, revoke, CLOSE & EXIT!
        proc1_code = f"""
import json, os, sys
from pathlib import Path
from PyQt5.QtWidgets import QApplication
from rehkc_goal_ui import GoalDialog

app = QApplication(['proc1'])
dlg = GoalDialog(None, {str(self.target)!r}, '', {{}})
pp = dlg.privilege_panel
pp._confirm_callback = lambda k, c: {{'confirmed': True, 'consent_acknowledged': True, 'reason': 'Proc1 grant Bearer sk-SECRETPROC1TOKEN99999'}}
dlg.job_dir = Path({str(job_dir)!r})
dlg.state_path = Path({str(state_path)!r})
dlg.run_id = {run_id!r}
pp.bind_durable_run(job_dir=dlg.job_dir, state_path=dlg.state_path, run_id={run_id!r}, target_sha256={self.target_sha!r}, run_state='running')
dlg.submit_engineer_dev_request(
    proposed_feature_or_fix='Cross-process durable dev request',
    reason='Verify persistence across fresh process (password=SuperSecret123!)',
    intended_workspace={str(self.isolated_ws)!r},
    proposed_files=['helper.py'],
    scope_summary='Durable request test',
)
pp.self_dev_workspace_edit.setText({str(self.isolated_ws)!r})
pp.self_dev_checkbox.setChecked(True)
dlg.execute_authorized_self_dev_edit('helper.py', 'CONFIDENTIAL_PROC1_CONTENT_XYZ = 42\\n')
# Close WITHOUT manual revoke too so closeEvent revokes live grant while PRESERVING durable audit DB!
dlg.close()
print(json.dumps({{'ok': True, 'audit_db': str(pp.audit_db_path)}}))
"""
        r1 = subprocess.run([sys.executable, '-c', proc1_code], capture_output=True, text=True, env=env, timeout=30, check=False)
        self.assertEqual(r1.returncode, 0, f'Process 1 failed:\nSTDOUT={r1.stdout}\nSTDERR={r1.stderr}')

        # Verify durable 0o600 audit DB SURVIVED Process 1 exit and redacted secrets/contents!
        audit_db = durable_privilege_audit_path(state_path)
        self.assertTrue(audit_db.exists(), f'Durable audit DB missing after Process 1 exit: {audit_db}')
        mode = stat.S_IMODE(audit_db.stat().st_mode)
        self.assertEqual(mode, 0o600, f'Expected 0o600 mode on {audit_db}, got {oct(mode)}')

        summary = read_privilege_audit_summary(state_path, run_id=run_id)
        self.assertFalse(summary['live_grants_restored'])
        self.assertEqual(summary['audit_db_path'], str(audit_db))
        self.assertGreaterEqual(len(summary['events']), 3)
        self.assertEqual(len(summary['dev_requests']), 1)
        raw_dump = json.dumps(summary)
        self.assertNotIn('sk-SECRETPROC1TOKEN999999', raw_dump)
        self.assertNotIn('SuperSecret123!', raw_dump)
        self.assertNotIn('CONFIDENTIAL_PROC1_CONTENT_XYZ', raw_dump)

        # Process 2 (completely fresh process & boot nonce): open SAME durable job via GoalDialog.open_record!
        proc2_code = f"""
import json, sys
from pathlib import Path
from PyQt5.QtWidgets import QApplication
from rehkc_goal_ui import GoalDialog
from rea_privilege_grants import GRANT_TYPE_LAB_FULL, GRANT_TYPE_SELF_DEV, PrivilegeDenied

app = QApplication(['proc2'])
dlg = GoalDialog(None, '', '', {{}})
dlg.open_record({str(run_json)!r})
pp = dlg.privilege_panel
lab_live = pp.manager.active_grant(GRANT_TYPE_LAB_FULL, {run_id!r}) if pp.manager else None
dev_live = pp.manager.active_grant(GRANT_TYPE_SELF_DEV, {run_id!r}) if pp.manager else None
exec_blocked = None
try:
    dlg.execute_authorized_self_dev_edit('helper.py', 'should_fail')
except PrivilegeDenied as exc:
    exec_blocked = exc.code
out = {{
    'lab_checked': pp.lab_full_checkbox.isChecked(),
    'self_dev_checked': pp.self_dev_checkbox.isChecked(),
    'lab_live': lab_live is not None,
    'dev_live': dev_live is not None,
    'historical_events_count': len(pp._historical_audit_events),
    'dev_request_visible': not pp.dev_request_container.isHidden(),
    'audit_status_label': pp.audit_status_label.text(),
    'exec_blocked_code': exec_blocked,
}}
dlg.close()
print(json.dumps(out, ensure_ascii=False))
"""
        r2 = subprocess.run([sys.executable, '-c', proc2_code], capture_output=True, text=True, env=env, timeout=30, check=False)
        self.assertEqual(r2.returncode, 0, f'Process 2 failed:\nSTDOUT={r2.stdout}\nSTDERR={r2.stderr}')
        out2 = json.loads(r2.stdout.strip().splitlines()[-1])
        self.assertFalse(out2['lab_checked'])
        self.assertFalse(out2['self_dev_checked'])
        self.assertFalse(out2['lab_live'])
        self.assertFalse(out2['dev_live'])
        self.assertGreaterEqual(out2['historical_events_count'], 3)
        self.assertTrue(out2['dev_request_visible'])
        self.assertIn('canlı yetkiler varsayılan KAPALI', out2['audit_status_label'])
        self.assertIn(out2['exec_blocked_code'], ('default_off', 'run_not_active'))

        # Backward compatibility: older/failed durable job with NO privilege-audit.sqlite opens cleanly!
        legacy_job = self.root / 'legacy-no-audit-job'
        leg_run_id, _lf, leg_state, _leg_json = _create_real_durable_job(legacy_job, self.target, final_state='paused')
        leg_summary = read_privilege_audit_summary(leg_state, run_id=leg_run_id)
        self.assertEqual(leg_summary['events'], [])
        self.assertEqual(leg_summary['dev_requests'], [])
        self.assertFalse(leg_summary['live_grants_restored'])

    def test_blocker2_lab_intervention_tools_wiring_ssh_pin_tamper_and_bwrap_host_escape_denied(self):
        """GoalDialog.build_authorized_lab_intervention_tools wires GUI grant; tampered SSH pin & bwrap escapes fail closed."""
        from rehkc_goal_ui import GoalDialog
        from rea_lab_guest_privilege import maybe_register_production_guest_privilege
        from rea_operations import OperationRegistry

        old_cfg = os.environ.get('REHKC_CONFIG_DIR')
        old_data = os.environ.get('REHKC_DATA_DIR')
        os.environ['REHKC_CONFIG_DIR'] = str(self.root / 'cfg2')
        os.environ['REHKC_DATA_DIR'] = str(self.root / 'data2')
        job_dir = self.root / 'durable-job-ssh'
        run_id, real_fence, state_path, _run_json = _create_real_durable_job(job_dir, self.target, final_state='running')
        try:
            dlg = GoalDialog(None, str(self.target), '', {})
            try:
                pp = dlg.privilege_panel
                pp._confirm_callback = lambda k, c: {'confirmed': True, 'consent_acknowledged': True, 'reason': 'SSH pin + LabInterventionTools test'}
                dlg.job_dir = job_dir
                dlg.state_path = state_path
                dlg.run_id = run_id
                pp.bind_durable_run(
                    job_dir=job_dir, state_path=state_path, run_id=run_id,
                    target_sha256=self.target_sha, run_state='running', run_fence=real_fence,
                )
                ssh_pin = 'SHA256:' + ('A' * 43)
                win_binding = {
                    'lab_id': uuid.uuid4().hex,
                    'enrollment_sha256': 'b' * 64,
                    'worker': {
                        'worker_id': uuid.uuid4().hex,
                        'machine_id': uuid.uuid4().hex,
                        'manifest_sha256': 'c' * 64,
                        'os': 'Windows',
                        'architecture': 'AMD64',
                        'operations': [],
                        'operations_sha256': 'd' * 64,
                    },
                }
                win_sel = {'profile': str(self.root / 'win-lab.json'), 'binding': win_binding}
                import time as _time
                w_priv, w_pub = generate_verifier_keypair_pem()
                w_now = int(_time.time())
                w_receipt = sign_network_isolation_receipt(
                    w_priv,
                    {
                        'schema': NETWORK_ISOLATION_RECEIPT_SCHEMA,
                        'receipt_id': uuid.uuid4().hex,
                        'verifier_id': 'ankare-local-signed-test-fixture',
                        'guest_machine_id': win_binding['worker']['machine_id'],
                        'guest_os_family': 'windows',
                        'ssh_host_key_sha256': ssh_pin,
                        'worker_manifest_sha256': win_binding['worker']['manifest_sha256'],
                        'network_perimeter_id': 'fixture-isolated-vlan-windows',
                        'proxmox_mgmt_cidr': '10.99.0.0/24',
                        'proxmox_mgmt_unreachable_verified': True,
                        'boundary_kind': 'controlled_test_isolated_fixture',
                        'issued_utc': w_now - 5,
                        'expires_utc': w_now + 3600,
                        'fixture_attestation': True,
                        'live_network_probe_performed': False,
                    },
                )
                pp.set_lab_context(
                    win_sel,
                    guest_os={'family': 'windows', 'trusted': True},
                    transport_kind='pinned_ssh_powershell',
                    ssh_host_key_sha256=ssh_pin,
                    guest_network_isolation_verified=True,
                    network_isolation_receipt=w_receipt,
                    trusted_verifier_public_key_pem=w_pub,
                    require_live_probe=False,
                )
                pp.lab_full_checkbox.setChecked(True)
                active_g = pp.manager.active_grant(GRANT_TYPE_LAB_FULL, run_id)
                self.assertIsNotNone(active_g)

                # Tampered SSH host key pin MUST fail closed!
                tampered_gid = dict(active_g['guest_identity'], ssh_host_key_sha256='SHA256:' + ('B' * 43))
                with self.assertRaises(PrivilegeDenied) as cm_ssh:
                    pp.manager.verify_lab_full_grant(
                        active_g['grant_id'], run_id=run_id, target_sha256=self.target_sha, guest_identity=tampered_gid,
                    )
                self.assertEqual(cm_ssh.exception.code, 'guest_identity_mismatch')

                # Wire GUI active grant into LabInterventionTools via build_authorized_lab_intervention_tools!
                fake_base = SimpleNamespace(
                    ida=None, lab=None, analysis_allowlist=frozenset(), capabilities={'operations': {}},
                    worker_identity={'worker_id': win_binding['worker']['worker_id'], 'machine_id': win_binding['worker']['machine_id']},
                    engine='lab-worker:' + win_binding['worker']['worker_id'], static_context={},
                )
                fake_ssh = SimpleNamespace(invoke=lambda *a, **kw: (_ for _ in ()).throw(AssertionError('SSH must not be invoked after revoke!')))
                from rea_lab_os_context import build_guest_os_context
                lit = dlg.build_authorized_lab_intervention_tools(
                    self.root / 'win-lab.json', win_binding, base_tools=fake_base,
                    ssh_transport=fake_ssh, guest_os_context=build_guest_os_context(win_binding['worker']),
                )
                self.assertIs(lit.privilege_manager, pp.manager)
                self.assertEqual(lit.privilege_grant_id, active_g['grant_id'])
                self.assertEqual(lit.guest_identity['ssh_host_key_sha256'], ssh_pin)

                # Revoke via GUI -> LabInterventionTools.execute MUST fail BEFORE invoking SSH!
                pp.lab_revoke_button.click()
                fake_coord = SimpleNamespace(run_id=run_id, fence=real_fence, journal=SimpleNamespace(load_checkpoint=lambda *a: None))
                fake_ctx = SimpleNamespace(
                    master=SimpleNamespace(run_id=run_id, digest=self.target_sha, coordinator=fake_coord, check=lambda: None),
                    operation_identity={'task': 'lit/1', 'machine': win_binding['worker']['machine_id']},
                )
                with self.assertRaises(PrivilegeDenied) as cm_lit:
                    lit.execute(fake_ctx, {'operation': 'lab_fs_list', 'path': r'C:\Windows\Temp', 'max_entries': 20})
                self.assertEqual(cm_lit.exception.code, 'grant_revoked')

                # Real bubblewrap shell-escape attempt: writing to RO /usr or non-existent host path MUST fail!
                pp.self_dev_workspace_edit.setText(str(self.isolated_ws))
                pp.self_dev_checkbox.setChecked(True)
                esc_res = dlg.execute_authorized_self_dev_command(
                    ['/usr/bin/python3', '-c', 'open("/usr/ankare_escape_test", "w").write("x")'],
                )
                self.assertNotEqual(esc_res['exit_code'], 0)
                self.assertFalse(Path('/usr/ankare_escape_test').exists())

                # Verify maybe_register_production_guest_privilege default OFF when disabled explicitly
                reg_dis = OperationRegistry()
                self.assertIsNone(maybe_register_production_guest_privilege(reg_dis, {'guest_privilege': {'enabled': False}}, guest_os_family='linux'))
                self.assertEqual(len(reg_dis.operations), 0)
            finally:
                dlg.close()
        finally:
            if old_cfg is None:
                os.environ.pop('REHKC_CONFIG_DIR', None)
            else:
                os.environ['REHKC_CONFIG_DIR'] = old_cfg
            if old_data is None:
                os.environ.pop('REHKC_DATA_DIR', None)
            else:
                os.environ['REHKC_DATA_DIR'] = old_data


if __name__ == '__main__':
    unittest.main()
