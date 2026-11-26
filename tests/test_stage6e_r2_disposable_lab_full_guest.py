"""Stage 6E-R2 offline acceptance tests: Simple Disposable-LAB Full-Guest Authority Model + Optional Advanced Mode Regressions.

Verifies the operator-directed scope pivot:
- Default disposable LAB workflow (`authority_mode='disposable_lab_full_guest'`):
  * Full root/Administrator guest operations inside ONLY the selected disposable guest VM
    (file CRUD, arbitrary commands, package install/remove, OS config/services/registry, elevation)
    with a single per-run GUI toggle and ZERO external Ed25519 verifier / HSM / signed receipt /
    replay ledger / per-action consent spam.
  * Mandatory boundaries remain hard-enforced fail-closed: NEVER Proxmox host, Kubuntu host,
    other VMs, or protected VM114/VM116; `host_safety_guard`, `disposable_guest_confirmed=True`,
    `worker_hmac_rpc` session/manifest/machine pinning, default-OFF on new/reopen/resume,
    one-click revoke, durable 0o600 audit, model-switch invariance, and honest
    `rollback_guaranteed=False` + `BLOCKED_FOR_LIVE_ACCEPTANCE`.
- Optional advanced mode (`authority_mode='advanced_attested_lab'`) stays available behind
  collapsed opt-in toggle with cross-mode isolation (`authority_mode_mismatch`) and fixes for
  Argon second-pass findings S6E-R1-N03, S6E-R1-N04, and S6E-R1-N05.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

from PyQt5.QtWidgets import QApplication

from rea_lab_client import LabTools
from rea_lab_guest_privilege import (
    ALLOWED_TRUSTED_GUEST_HOST_ROLE,
    GUEST_OP_COMMAND_EXEC,
    GUEST_OP_FILE_DELETE,
    GUEST_OP_FILE_READ,
    GUEST_OP_FILE_WRITE,
    GUEST_OP_OS_CONFIG,
    GUEST_OP_PACKAGE_MANAGE,
    GUEST_OPERATIONS,
    GUEST_PRIVILEGE_PROFILE_SCHEMA,
    NETWORK_ISOLATION_RECEIPT_SCHEMA,
    WindowsGuestPrivilegeBackend,
    generate_verifier_keypair_pem,
    maybe_register_production_guest_privilege,
    public_key_sha256_from_pem,
    sign_network_isolation_receipt,
    validate_guest_privilege_config,
)
from rea_lab_isolation_verifier import DurableReceiptLedger
from rea_lab_store import LabStore
from rea_lab_trusted_worker_readiness import (
    DISPOSABLE_LAB_ENROLLMENT_SCHEMA,
    DISPOSABLE_LAB_SERVER_SCHEMA,
    build_disposable_lab_full_guest_exemplar,
    build_lab_transport_profile_from_trusted_enrollment,
    validate_disposable_lab_full_guest_enrollment,
    validate_disposable_lab_full_guest_server_config,
)
from rea_lab_worker import LabService, linux_static_backend, serve
from rea_operations import OperationRegistry
import threading
from rea_privilege_grants import (
    GRANT_TYPE_LAB_FULL,
    LAB_AUTHORITY_MODE_ADVANCED_ATTESTED,
    LAB_AUTHORITY_MODE_DISPOSABLE_FULL,
    PrivilegeDenied,
    PrivilegeGrantManager,
    build_immutable_guest_identity,
)
from rehkc_goal_ui import GoalDialog


_APP = None


def _app():
    global _APP
    _APP = QApplication.instance() or QApplication([])
    return _APP


def _serve_and_connect(service: LabService, sock_path: Path, key_file: Path):
    sock_path.parent.chmod(0o700)
    endpoint = f'unix:{sock_path}'
    server, cleanup = serve(service, endpoint)
    th = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True)
    th.start()
    profile = {
        'endpoint': endpoint,
        'client_id': 'operator',
        'token_file': str(key_file),
        'expected_worker_id': service.store.worker_id,
    }
    client = LabTools(profile)

    def _stop():
        try:
            server.shutdown()
            server.server_close()
        except Exception:
            pass
        try:
            cleanup()
        except Exception:
            pass
        service.close()
        service.store.close()

    return client, profile, _stop


def _create_durable_run_state(root: Path, target_path: Path, run_id: str, state: str = 'running', fence: int = 1) -> dict:
    from rea_analysis import digest_file
    from rea_operations import fingerprint
    from rea_orchestrator import EvidenceStore
    from rea_task_store import TaskStore
    job_dir = root / f'job-{run_id[:8]}'
    job_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    state_path = job_dir / 'state.sqlite'
    sha = digest_file(target_path)
    ev_store = EvidenceStore(state_path)
    try:
        journal = TaskStore(ev_store)
        doc = {
            'path': str(target_path),
            'goal': 'Stage 6E-R2 disposable LAB offline test run',
            'wall_seconds': 3600,
            'configuration': {'configuration': {'target': str(target_path)}},
        }
        journal.create(run_id, sha, doc, fingerprint(doc), {})
        journal.acquire(run_id, {'pid': os.getpid(), 'host': 'offline-test'})
        with journal.lock:
            journal.db.execute('UPDATE durable_runs SET state=?, fence=? WHERE id=?', (state, fence, run_id))
            journal.db.commit()
    finally:
        ev_store.close()
    return {'job_dir': job_dir, 'state_path': state_path, 'run_id': run_id, 'target_sha256': sha}


def _start_disposable_linux_worker(root: Path, target_path: Path, *, authorize_elevation: bool = True,
                                   authority_mode: str = LAB_AUTHORITY_MODE_DISPOSABLE_FULL,
                                   trusted_verifier_pub_pem: str | None = None,
                                   signed_receipt: dict | None = None):
    from rea_analysis import digest_file
    wroot = root / f'worker-{authority_mode[:6]}-{os.urandom(3).hex()}'
    wroot.mkdir(parents=True, exist_ok=True)
    guest_exec_root = wroot / 'guest-fs'
    guest_exec_root.mkdir(parents=True, exist_ok=True)
    store = LabStore(wroot / 'state')
    target_sha = digest_file(target_path)
    key_hex = 'ab' * 32
    key_file = wroot / 'operator.hmac.key'
    key_file.write_text(key_hex + '\n', encoding='utf-8')
    key_file.chmod(0o600)

    calls = []

    def _fake_runner(argv, *, cwd=None, timeout=30, cancel_event=None, elevated=False):
        calls.append({'argv': list(argv), 'cwd': cwd, 'elevated': bool(elevated)})
        return {
            'exit_code': 0,
            'cancelled_best_effort': False,
            'timed_out': False,
            'stdout': f'OK:{" ".join(argv[:3])}',
            'stderr': '',
            'rollback_guaranteed': False,
        }

    gp_cfg = {
        'schema': GUEST_PRIVILEGE_PROFILE_SCHEMA,
        'enabled': True,
        'authority_mode': authority_mode,
        'disposable_guest_confirmed': (authority_mode == LAB_AUTHORITY_MODE_DISPOSABLE_FULL),
        'host_role': ALLOWED_TRUSTED_GUEST_HOST_ROLE,
        'guest_os_family': 'linux',
        'pinned_machine_id': store.machine_id,
        'execution_root': str(guest_exec_root),
        'elevation': (
            {'authorized': True, 'credential_source': 'test_sudoers', 'account': 'root'}
            if authorize_elevation else {'authorized': False}
        ),
    }
    cfg = {
        'linux_static_only': True,
        'guest_privilege': gp_cfg,
        '_guest_privilege_command_runner': _fake_runner,
    }
    if authority_mode == LAB_AUTHORITY_MODE_ADVANCED_ATTESTED:
        gp_cfg['network_isolation'] = {
            'expected_network_perimeter_id': 'adv-vlan-88',
            'proxmox_mgmt_cidr': '10.88.0.0/24',
        }
        if trusted_verifier_pub_pem is not None:
            cfg['trusted_verifier_public_key_pem'] = trusted_verifier_pub_pem
            cfg['trusted_verifier_public_key_sha256'] = public_key_sha256_from_pem(trusted_verifier_pub_pem)
        if signed_receipt is not None:
            gp_cfg['network_isolation']['signed_receipt'] = signed_receipt

    guest_backend, registry = linux_static_backend(cfg)
    clients = {
        'operator': {
            'token_file': str(key_file),
            'realm': 'operator',
            'targets': [target_sha],
            'operations': list(registry.operations),
            'privileges': ['user', 'guest_full'],
        },
    }
    svc = LabService(
        store,
        registry,
        {target_sha: target_path},
        clients,
        workers=2,
        backend_identity={'guest_privilege': dict(guest_backend.native_identity)},
    )
    client, profile, stop_fn = _serve_and_connect(svc, wroot / 'worker.sock', key_file)
    from rea_lab_selection import worker_identity as sel_worker_identity
    canonical_worker = sel_worker_identity(client)
    selection = {
        'profile': profile,
        'binding': {
            'lab_id': store.worker_id,
            'enrollment_sha256': hashlib.sha256(store.worker_id.encode()).hexdigest(),
            'worker': canonical_worker,
        },
    }
    return SimpleNamespace(
        root=wroot,
        guest_exec_root=guest_exec_root,
        store=store,
        service=svc,
        backend=guest_backend,
        client=client,
        selection=selection,
        calls=calls,
        key_hex=key_hex,
        stop=stop_fn,
    )


class Stage6ER2DisposableLabFullGuestTests(unittest.TestCase):
    def setUp(self):
        _app()
        # Keep worker.sock paths under a short private /tmp directory so long
        # harness TMPDIR values never exceed the 100-byte PosixChannel AF_UNIX limit.
        short_base = '/tmp' if Path('/tmp').is_dir() else None
        self._td = tempfile.TemporaryDirectory(prefix='s6er2-', dir=short_base)
        os.chmod(self._td.name, 0o700)
        self.root = Path(self._td.name)
        self.target = self.root / 'sample.bin'
        self.target.write_bytes(b'\x7fELF' + b'\x00' * 128)

    def tearDown(self):
        self._td.cleanup()

    def test_01_disposable_lab_full_guest_linux_end_to_end_without_verifier_ceremony(self):
        """Default simple disposable LAB mode: 1 GUI toggle -> full guest CRUD/cmd/pkg/os_config/elevation with ZERO verifier/receipt ceremony."""
        w = _start_disposable_linux_worker(self.root, self.target, authorize_elevation=True)
        run_id = '11' * 16
        run_info = _create_durable_run_state(self.root, self.target, run_id, state='running', fence=1)
        dlg = GoalDialog()
        try:
            # Worker exposes honest disposable mode metadata and creates NO isolation receipt ledger!
            gp_caps = w.client.capabilities['guest_privilege']
            self.assertEqual(gp_caps['authority_mode'], LAB_AUTHORITY_MODE_DISPOSABLE_FULL)
            self.assertTrue(gp_caps['disposable_guest_confirmed'])
            self.assertFalse(gp_caps['network_isolation_verified'])
            self.assertFalse(gp_caps['rollback_guaranteed'])
            self.assertEqual(gp_caps['host_isolation_model'], 'proxmox_network_and_vm_boundary_only')
            self.assertFalse((w.root / 'state' / 'isolation-receipt-ledger.sqlite').exists())

            # GUI wiring: default OFF, advanced attestation collapsed/hidden by default!
            dlg.target_edit.setText(str(self.target))
            dlg._set_lab(
                w.selection,
                guest_os={'family': 'linux', 'trusted': True, 'os': 'Linux', 'architecture': 'x86_64'},
                hypervisor={'provider': 'proxmox', 'node': 'pve1', 'vmid': 214},
            )
            dlg.privilege_panel.bind_durable_run(
                job_dir=run_info['job_dir'],
                state_path=run_info['state_path'],
                run_id=run_info['run_id'],
                target_sha256=run_info['target_sha256'],
                run_state='running',
                run_fence=1,
            )
            dlg.attach_lab_client(w.client)

            pp = dlg.privilege_panel
            self.assertFalse(pp.lab_full_checkbox.isChecked())
            self.assertFalse(pp.self_dev_checkbox.isChecked())
            self.assertFalse(pp.lab_advanced_attestation_checkbox.isChecked())
            self.assertTrue(pp.lab_isolation_box.isHidden())
            self.assertEqual(pp.status_summary()['lab_full_authority']['authority_mode'], LAB_AUTHORITY_MODE_DISPOSABLE_FULL)

            # Executing BEFORE toggling ON fails closed (`default_off`).
            with self.assertRaises(PrivilegeDenied) as ctx_off:
                dlg.execute_authorized_lab_guest_action(
                    GUEST_OP_COMMAND_EXEC,
                    {'shell': 'sh', 'command': 'id', 'working_dir': '', 'timeout_seconds': 15, 'use_guest_elevation': False},
                )
            self.assertEqual(ctx_off.exception.code, 'default_off')

            # Operator turns ON single per-run toggle ("Bu LAB içinde tam yetki") -> 1 confirmation modal, NO receipt needed!
            modals = []

            def _confirm(kind, payload):
                modals.append((kind, payload))
                return {'confirmed': True, 'consent_acknowledged': True, 'reason': 'Tek kullanimlik malware analiz LAB tam yetki'}

            pp._confirm_callback = _confirm
            pp.lab_full_checkbox.setChecked(True)
            self.assertTrue(pp.lab_full_checkbox.isChecked())
            self.assertEqual(len(modals), 1)
            self.assertTrue(any('TEK KULLANIMLIK LAB MODU' in line for line in modals[0][1]['summary_lines']))
            self.assertTrue(any('rollback_guaranteed=False' in line for line in modals[0][1]['summary_lines']))
            self.assertEqual(pp.status_summary()['combination'], 'lab_only')
            self.assertFalse(pp.self_dev_checkbox.isChecked())

            # Full guest operations succeed consecutively with ZERO additional modals and ZERO signed receipts!
            p_write = dlg.execute_authorized_lab_guest_action(
                GUEST_OP_FILE_WRITE,
                {'path': 'work/payload.py', 'content': 'print("lab-ok")\n', 'overwrite': True, 'use_guest_elevation': False},
                task_id='disp/write',
            )
            self.assertEqual(p_write['receipt']['state'], 'completed')

            p_read = dlg.execute_authorized_lab_guest_action(
                GUEST_OP_FILE_READ,
                {'path': 'work/payload.py', 'max_bytes': 4096, 'use_guest_elevation': False},
                task_id='disp/read',
            )
            self.assertEqual(p_read['receipt']['state'], 'completed')

            p_cmd = dlg.execute_authorized_lab_guest_action(
                GUEST_OP_COMMAND_EXEC,
                {'shell': 'bash', 'command': 'gdb -q --version', 'working_dir': 'work', 'timeout_seconds': 20, 'use_guest_elevation': True},
                task_id='disp/cmd-root',
            )
            self.assertEqual(p_cmd['receipt']['state'], 'completed')

            p_pkg = dlg.execute_authorized_lab_guest_action(
                GUEST_OP_PACKAGE_MANAGE,
                {'manager': 'apt', 'action': 'install', 'package_name': 'strace', 'use_guest_elevation': True},
                task_id='disp/pkg',
            )
            self.assertEqual(p_pkg['receipt']['state'], 'completed')

            p_os = dlg.execute_authorized_lab_guest_action(
                GUEST_OP_OS_CONFIG,
                {'target_kind': 'os_setting', 'target_name': 'net.ipv4.ip_forward', 'action': 'set', 'value': '0', 'use_guest_elevation': True},
                task_id='disp/os',
            )
            self.assertEqual(p_os['receipt']['state'], 'completed')

            p_del = dlg.execute_authorized_lab_guest_action(
                GUEST_OP_FILE_DELETE,
                {'path': 'work/payload.py', 'use_guest_elevation': False},
                task_id='disp/del',
            )
            self.assertEqual(p_del['receipt']['state'], 'completed')

            # Still ONLY 1 modal (no per-command modal spam!) and elevated commands ran through guest runner!
            self.assertEqual(len(modals), 1)
            self.assertGreaterEqual(len(w.calls), 3)
            self.assertTrue(any(c['elevated'] for c in w.calls))

            # Model switch NEVER changes grant state or scope!
            pp.on_model_switched()
            self.assertTrue(pp.lab_full_checkbox.isChecked())
            self.assertEqual(pp.status_summary()['combination'], 'lab_only')

            # Durable 0o600 audit file exists and recorded actions!
            audit_db = run_info['job_dir'] / 'privilege-audit.sqlite'
            self.assertTrue(audit_db.exists())
            self.assertEqual(audit_db.stat().st_mode & 0o777, 0o600)
            events = pp.manager.read_audit_events(run_id=run_id)
            completed_events = [e for e in events if e['event_kind'] == 'action_completed']
            self.assertGreaterEqual(len(completed_events), 6)

            # One-click revoke immediately blocks subsequent actions!
            pp.lab_revoke_button.click()
            self.assertFalse(pp.lab_full_checkbox.isChecked())
            with self.assertRaises(PrivilegeDenied) as ctx_rev:
                dlg.execute_authorized_lab_guest_action(
                    GUEST_OP_COMMAND_EXEC,
                    {'shell': 'sh', 'command': 'echo blocked', 'working_dir': '', 'timeout_seconds': 15, 'use_guest_elevation': False},
                )
            self.assertEqual(ctx_rev.exception.code, 'default_off')

            # Reopen & new task stay strictly default OFF while preserving historical audit!
            pp.load_reopened_run(run_info['state_path'], run_id, target_sha256=run_info['target_sha256'], run_state='paused')
            self.assertFalse(pp.lab_full_checkbox.isChecked())
            self.assertGreaterEqual(len(pp._historical_audit_events), 6)
            dlg.new()
            self.assertFalse(pp.lab_full_checkbox.isChecked())
            self.assertTrue(pp.lab_isolation_box.isHidden())
        finally:
            dlg.close()
            w.stop()

    def test_02_disposable_lab_full_guest_windows_end_to_end_and_encoded_command(self):
        """Windows simulated disposable guest backend executes full Admin ops in disposable mode without verifier ceremony."""
        from rea_analysis import digest_file
        wroot = self.root / 'win-disp-worker'
        wroot.mkdir(parents=True, exist_ok=True)
        guest_root = wroot / 'guest-c'
        guest_root.mkdir(parents=True, exist_ok=True)
        store = LabStore(wroot / 'state')
        target_sha = digest_file(self.target)
        key_hex = 'cd' * 32
        key_file = wroot / 'win-operator.hmac.key'
        key_file.write_text(key_hex + '\n', encoding='utf-8')
        key_file.chmod(0o600)

        win_calls = []

        def _fake_win_runner(argv, *, cwd=None, timeout=30, cancel_event=None, elevated=False):
            win_calls.append(list(argv))
            return {
                'exit_code': 0,
                'cancelled_best_effort': False,
                'timed_out': False,
                'stdout': 'WIN_OK',
                'stderr': '',
                'rollback_guaranteed': False,
            }

        gp_cfg = {
            'schema': GUEST_PRIVILEGE_PROFILE_SCHEMA,
            'enabled': True,
            'authority_mode': LAB_AUTHORITY_MODE_DISPOSABLE_FULL,
            'disposable_guest_confirmed': True,
            'host_role': ALLOWED_TRUSTED_GUEST_HOST_ROLE,
            'guest_os_family': 'windows',
            'pinned_machine_id': store.machine_id,
            'execution_root': str(guest_root),
            'elevation': {'authorized': True, 'credential_source': 'windows_service_admin_context', 'account': 'Administrator'},
        }
        registry = OperationRegistry()
        backend = maybe_register_production_guest_privilege(
            registry,
            {'guest_privilege': gp_cfg, '_guest_privilege_command_runner': _fake_win_runner},
            guest_os_family='windows',
        )
        clients = {
            'operator': {
                'token_file': str(key_file),
                'realm': 'operator',
                'targets': [target_sha],
                'operations': list(registry.operations),
                'privileges': ['user', 'guest_full'],
            },
        }
        svc = LabService(
            store, registry, {target_sha: self.target}, clients, workers=2,
            backend_identity={'guest_privilege': dict(backend.native_identity)},
        )
        client, _, stop_win = _serve_and_connect(svc, wroot / 'win.sock', key_file)
        mgr = PrivilegeGrantManager(self.root / 'win-audit.sqlite')
        try:
            gi = build_immutable_guest_identity(
                lab_id='a1' * 16,
                enrollment_sha256='a' * 64,
                worker_id=store.worker_id,
                machine_id=store.machine_id,
                worker_manifest_sha256=svc.manifest,
                guest_os_family='windows',
                transport_kind='worker_hmac_rpc',
                lab_authority_mode=LAB_AUTHORITY_MODE_DISPOSABLE_FULL,
                proxmox_vm_hint={'provider': 'proxmox', 'node': 'pve1', 'vmid': 216},
            )
            run_id = '22' * 16
            grant = mgr.issue_lab_full_grant(
                run_id=run_id,
                target_sha256=target_sha,
                guest_identity=gi,
                reason='Disposable Windows RE lab test',
                consent_acknowledged=True,
                gesture_source='explicit_gui_operator_gesture',
                run_lifecycle_fence=1,
                run_state='running',
            )
            master = SimpleNamespace(
                run_id=run_id, digest=target_sha,
                coordinator=SimpleNamespace(owner={'pid': os.getpid()}, fence=1),
                check=lambda: None,
            )

            def _exec(op, params, tid):
                ctx = SimpleNamespace(master=master, operation_identity={'run': run_id, 'task': tid, 'machine': store.machine_id})
                return client.execute_guest_privileged(
                    ctx, op, params, grant_manager=mgr, grant_id=grant['grant_id'],
                    guest_identity=gi, run_lifecycle_fence=1, run_state='running',
                )

            p1 = _exec(GUEST_OP_FILE_WRITE, {'path': 'lab/note.txt', 'content': 'win-lab', 'overwrite': True, 'use_guest_elevation': False}, 'win/w1')
            p2 = _exec(GUEST_OP_COMMAND_EXEC, {'shell': 'powershell', 'command': 'Get-Process', 'working_dir': '', 'timeout_seconds': 20, 'use_guest_elevation': True}, 'win/c1')
            p3 = _exec(GUEST_OP_OS_CONFIG, {'target_kind': 'registry', 'target_name': r'HKLM\Software\LabTest\Mode', 'action': 'set', 'value': '1', 'use_guest_elevation': True}, 'win/r1')
            p4 = _exec(GUEST_OP_OS_CONFIG, {'target_kind': 'service', 'target_name': 'Spooler', 'action': 'restart', 'value': '', 'use_guest_elevation': True}, 'win/s1')
            self.assertEqual(p1['receipt']['state'], 'completed')
            self.assertEqual(p2['receipt']['state'], 'completed')
            self.assertEqual(p3['receipt']['state'], 'completed')
            self.assertEqual(p4['receipt']['state'], 'completed')
            # PowerShell uses safe -EncodedCommand (zero string interpolation)!
            self.assertTrue(any('-EncodedCommand' in argv for argv in win_calls))
            self.assertFalse((wroot / 'state' / 'isolation-receipt-ledger.sqlite').exists())
        finally:
            mgr.close()
            stop_win()

    def test_03_mandatory_boundaries_vm114_vm116_host_safety_and_untrusted_roles(self):
        """Protected VM114/VM116, unconfirmed disposable flag, untrusted host_role, local machine, host_safety_guard, and hypervisor escape stay hard-blocked."""
        # Protected VM114 / VM116 rejected in build_immutable_guest_identity
        for protected_vmid in (114, 116):
            with self.assertRaises(PrivilegeDenied) as ctx:
                build_immutable_guest_identity(
                    lab_id='b1' * 16, enrollment_sha256='a' * 64, worker_id='1' * 32,
                    machine_id='2' * 32, worker_manifest_sha256='3' * 64,
                    guest_os_family='linux', transport_kind='worker_hmac_rpc',
                    lab_authority_mode=LAB_AUTHORITY_MODE_DISPOSABLE_FULL,
                    proxmox_vm_hint={'provider': 'proxmox', 'node': 'pve1', 'vmid': protected_vmid},
                )
            self.assertEqual(ctx.exception.code, 'protected_vm_forbidden')

        # Missing disposable_guest_confirmed=True rejected fail-closed
        with self.assertRaises(PrivilegeDenied) as ctx_unconf:
            validate_guest_privilege_config({
                'schema': GUEST_PRIVILEGE_PROFILE_SCHEMA,
                'enabled': True,
                'authority_mode': LAB_AUTHORITY_MODE_DISPOSABLE_FULL,
                'disposable_guest_confirmed': False,
                'host_role': ALLOWED_TRUSTED_GUEST_HOST_ROLE,
                'guest_os_family': 'linux',
                'pinned_machine_id': 'a' * 32,
                'elevation': {'authorized': False},
            }, expected_os_family='linux')
        self.assertEqual(ctx_unconf.exception.code, 'disposable_guest_confirmation_required')

        # Untrusted host_role rejected fail-closed
        for bad_role in ('local_host', 'proxmox_host', 'qga', 'kubuntu_controller'):
            with self.assertRaises(PrivilegeDenied) as ctx_role:
                validate_guest_privilege_config({
                    'schema': GUEST_PRIVILEGE_PROFILE_SCHEMA,
                    'enabled': True,
                    'authority_mode': LAB_AUTHORITY_MODE_DISPOSABLE_FULL,
                    'disposable_guest_confirmed': True,
                    'host_role': bad_role,
                    'guest_os_family': 'linux',
                    'pinned_machine_id': 'a' * 32,
                    'elevation': {'authorized': False},
                }, expected_os_family='linux')
            self.assertEqual(ctx_role.exception.code, 'untrusted_host_role')

        # Hypervisor/Proxmox/host escape command still hard-blocked even in disposable_lab_full_guest mode!
        w = _start_disposable_linux_worker(self.root, self.target, authorize_elevation=True)
        mgr = PrivilegeGrantManager(self.root / 'esc-audit.sqlite')
        try:
            gi = build_immutable_guest_identity(
                lab_id='c1' * 16, enrollment_sha256='b' * 64, worker_id=w.store.worker_id,
                machine_id=w.store.machine_id, worker_manifest_sha256=w.service.manifest,
                guest_os_family='linux', transport_kind='worker_hmac_rpc',
                lab_authority_mode=LAB_AUTHORITY_MODE_DISPOSABLE_FULL,
            )
            grant = mgr.issue_lab_full_grant(
                run_id='33' * 16, target_sha256=list(w.service.targets)[0], guest_identity=gi,
                reason='test escape guard', consent_acknowledged=True,
                gesture_source='explicit_gui_operator_gesture', run_lifecycle_fence=1, run_state='running',
            )
            master = SimpleNamespace(
                run_id='33' * 16, digest=list(w.service.targets)[0],
                coordinator=SimpleNamespace(owner={'pid': os.getpid()}, fence=1), check=lambda: None,
            )
            ctx_op = SimpleNamespace(master=master, operation_identity={'run': '33' * 16, 'task': 'esc/1', 'machine': w.store.machine_id})
            for bad_cmd in ('qm destroy 114', 'pvesh get /nodes', 'cat /etc/pve/qemu-server/114.conf'):
                with self.assertRaises(PrivilegeDenied) as ctx_esc:
                    w.client.execute_guest_privileged(
                        ctx_op, GUEST_OP_COMMAND_EXEC,
                        {'shell': 'sh', 'command': bad_cmd, 'working_dir': '', 'timeout_seconds': 10, 'use_guest_elevation': False},
                        grant_manager=mgr, grant_id=grant['grant_id'], guest_identity=gi,
                        run_lifecycle_fence=1, run_state='running',
                    )
                self.assertEqual(ctx_esc.exception.code, 'hypervisor_denied')

            # Production execution_root=None host_safety_guard refuses running on Kubuntu/Proxmox controller host!
            prod_cfg = validate_guest_privilege_config({
                'schema': GUEST_PRIVILEGE_PROFILE_SCHEMA,
                'enabled': True,
                'authority_mode': LAB_AUTHORITY_MODE_DISPOSABLE_FULL,
                'disposable_guest_confirmed': True,
                'host_role': ALLOWED_TRUSTED_GUEST_HOST_ROLE,
                'guest_os_family': 'linux',
                'pinned_machine_id': 'c' * 32,
                'execution_root': None,
                'elevation': {'authorized': False},
            }, expected_os_family='linux')
            from rea_lab_guest_privilege import LinuxGuestPrivilegeBackend
            prod_be = LinuxGuestPrivilegeBackend(prod_cfg)
            with mock.patch('rea_lab_guest_privilege._looks_like_operator_or_hypervisor_host', return_value=True):
                with self.assertRaises(PrivilegeDenied) as ctx_host:
                    prod_be._require_safe_execution_environment()
                self.assertEqual(ctx_host.exception.code, 'host_safety_guard')
        finally:
            mgr.close()
            w.stop()

    def test_04_session_manifest_wrong_vm_and_authority_mode_mismatch_isolation(self):
        """Cross-mode tokens (`disposable_lab_full_guest` vs `advanced_attested_lab`), wrong VM, and stale worker_session fail closed."""
        priv_pem, pub_pem = generate_verifier_keypair_pem()
        w_disp = _start_disposable_linux_worker(self.root, self.target, authority_mode=LAB_AUTHORITY_MODE_DISPOSABLE_FULL)
        w_adv = _start_disposable_linux_worker(
            self.root, self.target, authority_mode=LAB_AUTHORITY_MODE_ADVANCED_ATTESTED,
            trusted_verifier_pub_pem=pub_pem,
        )
        mgr = PrivilegeGrantManager(self.root / 'mode-audit.sqlite')
        try:
            target_sha = list(w_disp.service.targets)[0]
            run_id = '44' * 16

            # 1) Disposable grant CANNOT unlock advanced_attested_lab Worker!
            gi_disp_for_adv = build_immutable_guest_identity(
                lab_id='d1' * 16, enrollment_sha256='c' * 64,
                worker_id=w_adv.store.worker_id, machine_id=w_adv.store.machine_id,
                worker_manifest_sha256=w_adv.service.manifest,
                guest_os_family='linux', transport_kind='worker_hmac_rpc',
                lab_authority_mode=LAB_AUTHORITY_MODE_DISPOSABLE_FULL,
            )
            g_disp = mgr.issue_lab_full_grant(
                run_id=run_id, target_sha256=target_sha, guest_identity=gi_disp_for_adv,
                reason='cross-mode attempt', consent_acknowledged=True,
                gesture_source='explicit_gui_operator_gesture', run_lifecycle_fence=1, run_state='running',
            )
            master = SimpleNamespace(
                run_id=run_id, digest=target_sha,
                coordinator=SimpleNamespace(owner={'pid': os.getpid()}, fence=1), check=lambda: None,
            )
            ctx_adv = SimpleNamespace(master=master, operation_identity={'run': run_id, 'task': 'mm/1', 'machine': w_adv.store.machine_id})
            with self.assertRaises(PrivilegeDenied) as ctx_mm:
                w_adv.client.execute_guest_privileged(
                    ctx_adv, GUEST_OP_COMMAND_EXEC,
                    {'shell': 'sh', 'command': 'uname', 'working_dir': '', 'timeout_seconds': 10, 'use_guest_elevation': False},
                    grant_manager=mgr, grant_id=g_disp['grant_id'], guest_identity=gi_disp_for_adv,
                    run_lifecycle_fence=1, run_state='running',
                )
            self.assertEqual(ctx_mm.exception.code, 'authority_mode_mismatch')

            # Direct Worker RPC bypass attempt with disposable grant token against advanced Worker ALSO fails closed!
            tok_disp = mgr.export_worker_grant_token(
                g_disp['grant_id'], w_adv.client.transport.key,
                worker_session=w_adv.client.capabilities['runtime']['session'],
            )
            from rea_operations import Invocation
            w_adv.client.bind(master)
            doc_bypass = w_adv.client.document(
                master, 'mm/bypass',
                Invocation(GUEST_OP_FILE_READ, {'path': 'x', 'max_bytes': 64, 'use_guest_elevation': False, 'grant_token': tok_disp}, machine=w_adv.store.machine_id),
            )
            with self.assertRaises(Exception) as ctx_rpc_mm:
                w_adv.client._call('submit', document=doc_bypass)
            self.assertIn('authority_mode_mismatch', str(ctx_rpc_mm.exception))

            # 2) Wrong VM / worker_id mismatch rejected fail-closed!
            ctx_wrong_vm = SimpleNamespace(master=master, operation_identity={'run': run_id, 'task': 'mm/2', 'machine': w_disp.store.machine_id})
            with self.assertRaises(PrivilegeDenied) as ctx_wvm:
                w_disp.client.execute_guest_privileged(
                    ctx_wrong_vm, GUEST_OP_FILE_READ,
                    {'path': 'x', 'max_bytes': 64, 'use_guest_elevation': False},
                    grant_manager=mgr, grant_id=g_disp['grant_id'], guest_identity=gi_disp_for_adv,
                    run_lifecycle_fence=1, run_state='running',
                )
            self.assertEqual(ctx_wvm.exception.code, 'guest_identity_mismatch')

            # 3) Stale worker_session token rejected fail-closed on Worker!
            gi_disp = build_immutable_guest_identity(
                lab_id='e1' * 16, enrollment_sha256='d' * 64,
                worker_id=w_disp.store.worker_id, machine_id=w_disp.store.machine_id,
                worker_manifest_sha256=w_disp.service.manifest,
                guest_os_family='linux', transport_kind='worker_hmac_rpc',
                lab_authority_mode=LAB_AUTHORITY_MODE_DISPOSABLE_FULL,
            )
            g_ok = mgr.issue_lab_full_grant(
                run_id='55' * 16, target_sha256=target_sha, guest_identity=gi_disp,
                reason='session test', consent_acknowledged=True,
                gesture_source='explicit_gui_operator_gesture', run_lifecycle_fence=1, run_state='running',
            )
            stale_tok = mgr.export_worker_grant_token(g_ok['grant_id'], w_disp.client.transport.key, worker_session='stale-session-old')
            m2 = SimpleNamespace(
                run_id='55' * 16, digest=target_sha,
                coordinator=SimpleNamespace(owner={'pid': os.getpid()}, fence=1), check=lambda: None,
            )
            w_disp.client.bind(m2)
            doc_stale = w_disp.client.document(
                m2, 'mm/stale',
                Invocation(GUEST_OP_FILE_READ, {'path': 'x', 'max_bytes': 64, 'use_guest_elevation': False, 'grant_token': stale_tok}, machine=w_disp.store.machine_id),
            )
            with self.assertRaises(Exception) as ctx_stale:
                w_disp.client._call('submit', document=doc_stale)
            self.assertIn('worker_session', str(ctx_stale.exception))
        finally:
            mgr.close()
            w_disp.stop()
            w_adv.stop()

    def test_05_disposable_readiness_exemplars_and_tls_pinning_offline_preflight(self):
        """Disposable-LAB readiness exemplars validate offline with ZERO verifier/HSM fields, bridge to TLS pinning, and reject unsafe configs."""
        for fam in ('linux', 'windows'):
            ex = build_disposable_lab_full_guest_exemplar(fam)
            self.assertEqual(ex['authority_mode'], LAB_AUTHORITY_MODE_DISPOSABLE_FULL)
            self.assertEqual(ex['live_lab_status'], 'BLOCKED_FOR_LIVE_ACCEPTANCE')
            self.assertEqual(ex['enrollment']['schema'], DISPOSABLE_LAB_ENROLLMENT_SCHEMA)
            self.assertEqual(ex['server_config']['schema'], DISPOSABLE_LAB_SERVER_SCHEMA)
            self.assertFalse(ex['enrollment']['deployed'])
            self.assertFalse(ex['server_config']['target_vm_guard']['rollback_guaranteed'])
            self.assertNotIn('network_isolation_trust', ex['enrollment'])
            self.assertNotIn('trusted_verifier_public_key_path', ex['server_config'])
            self.assertEqual(len(ex['required_operator_approvals']), 3)

            tp = build_lab_transport_profile_from_trusted_enrollment(ex['enrollment'])
            self.assertEqual(tp['expected_ca_cert_sha256'], ex['enrollment']['tls_pinning']['ca_cert_sha256'])
            self.assertEqual(tp['expected_server_cert_sha256'], ex['enrollment']['tls_pinning']['server_cert_sha256'])
            self.assertEqual(tp['min_tls_version'], 'TLSv1.3')

            # Reject VM114 / VM116, legacy SSH schema, non-canonical IP, mgmt CIDR overlap, raw secrets, execution_root!
            bad_vm114 = copy.deepcopy(ex['enrollment'])
            bad_vm114['target_vm_guard']['vmid'] = 114
            with self.assertRaises(PrivilegeDenied) as c1:
                validate_disposable_lab_full_guest_enrollment(bad_vm114)
            self.assertEqual(c1.exception.code, 'protected_vm_forbidden')

            bad_ip = copy.deepcopy(ex['enrollment'])
            bad_ip['endpoint'] = 'https://10.10.0.55:8443/rpc'
            with self.assertRaises(PrivilegeDenied) as c2:
                validate_disposable_lab_full_guest_enrollment(bad_ip)
            self.assertEqual(c2.exception.code, 'worker_endpoint_in_proxmox_mgmt_cidr')

            bad_ssh = copy.deepcopy(ex['enrollment'])
            bad_ssh['schema'] = 'rea.lab-ssh-client/2'
            with self.assertRaises(PrivilegeDenied) as c3:
                validate_disposable_lab_full_guest_enrollment(bad_ssh)
            self.assertEqual(c3.exception.code, 'legacy_ssh_profile_not_trusted_worker')

            bad_srv = copy.deepcopy(ex['server_config'])
            bad_srv['guest_privilege']['execution_root'] = '/tmp/fake'
            with self.assertRaises(PrivilegeDenied) as c4:
                validate_disposable_lab_full_guest_server_config(bad_srv)
            self.assertEqual(c4.exception.code, 'execution_root_forbidden_in_live_server_config')

            bad_sec = copy.deepcopy(ex['enrollment'])
            bad_sec['hmac_auth']['raw_token'] = 'secret-leak-123'
            with self.assertRaises(PrivilegeDenied) as c5:
                validate_disposable_lab_full_guest_enrollment(bad_sec)
            self.assertEqual(c5.exception.code, 'secret_in_worker_config')

    def test_06_argon_second_pass_n03_n04_n05_regressions_in_optional_advanced_mode(self):
        """Optional advanced mode preserves fixes for Argon S6E-R1-N03 (live renewal sync), N04 (no pre-attach poisoning), and N05 (pre-bind ledger migration & corrupt SQLite)."""
        priv_pem, pub_pem = generate_verifier_keypair_pem()
        pub_sha = public_key_sha256_from_pem(pub_pem)
        w = _start_disposable_linux_worker(
            self.root, self.target,
            authority_mode=LAB_AUTHORITY_MODE_ADVANCED_ATTESTED,
            trusted_verifier_pub_pem=pub_pem,
        )
        now_s = int(time.time())
        trust_dir = self.root / 'adv-trust'
        trust_dir.mkdir(parents=True, exist_ok=True)
        pem_path = trust_dir / 'verifier.pub.pem'
        pem_path.write_text(pub_pem, encoding='utf-8')
        pem_path.chmod(0o600)

        def _make_rec(seq: int, offset: int = 0):
            rec = sign_network_isolation_receipt(
                priv_pem,
                {
                    'schema': NETWORK_ISOLATION_RECEIPT_SCHEMA,
                    'receipt_id': f'a{seq:031x}',
                    'verifier_id': 'independent-lab-verifier',
                    'guest_machine_id': w.store.machine_id,
                    'guest_os_family': 'linux',
                    'worker_manifest_sha256': w.service.manifest,
                    'network_perimeter_id': 'adv-vlan-88',
                    'proxmox_mgmt_cidr': '10.88.0.0/24',
                    'boundary_kind': 'host_firewall_verified_no_proxmox_mgmt',
                    'proxmox_mgmt_unreachable_verified': True,
                    'live_network_probe_performed': True,
                    'fixture_attestation': False,
                    'measurement_source': 'hypervisor_firewall_and_drop_probe',
                    'challenge_nonce': f'{seq:032x}',
                    'measurement_evidence_sha256': hashlib.sha256(f'ev-{seq}'.encode()).hexdigest(),
                    'measurer_public_key_sha256': 'f' * 64,
                    'receipt_sequence': seq,
                    'measured_utc': now_s + offset,
                    'issued_utc': now_s + offset,
                    'expires_utc': now_s + offset + 900,
                },
            )
            p = trust_dir / f'rec-{seq}.json'
            p.write_text(json.dumps(rec, indent=2), encoding='utf-8')
            p.chmod(0o600)
            return rec, p

        rec1, rec1_path = _make_rec(1, 0)
        rec2, rec2_path = _make_rec(2, 10)
        w.backend.update_network_isolation_receipt(rec1, now=now_s + 2)
        w.client.refresh_capabilities()

        run_id = '66' * 16
        run_info = _create_durable_run_state(self.root, self.target, run_id, state='running', fence=1)
        dlg = GoalDialog()
        try:
            dlg.target_edit.setText(str(self.target))
            # N04: candidate expected_* arguments passed to set_lab_context BEFORE attach MUST NOT poison _lab_enrolled_trust_pins!
            dlg.privilege_panel.set_lab_context(
                w.selection,
                guest_os={'family': 'linux', 'trusted': True, 'os': 'Linux', 'architecture': 'x86_64'},
                expected_verifier_pubkey_sha256='0' * 64,
                expected_network_perimeter_id='poisoned-perimeter',
                expected_proxmox_mgmt_cidr='192.168.99.0/24',
            )
            pins_after = dlg.privilege_panel._lab_enrolled_trust_pins
            self.assertNotEqual(pins_after.get('pinned_verifier_pubkey_sha256'), '0' * 64)
            self.assertNotEqual(pins_after.get('pinned_network_perimeter_id'), 'poisoned-perimeter')
            self.assertNotEqual(pins_after.get('pinned_proxmox_mgmt_cidr'), '192.168.99.0/24')
            self.assertEqual(pins_after.get('pinned_verifier_pubkey_sha256'), pub_sha)
            self.assertEqual(pins_after.get('pinned_network_perimeter_id'), 'adv-vlan-88')
            self.assertEqual(pins_after.get('pinned_proxmox_mgmt_cidr'), '10.88.0.0/24')

            # N05: Pre-bind receipt revocation MUST survive bind_durable_run() migration into DurableReceiptLedger!
            rec1_id = rec1['claims']['receipt_id']
            dlg.privilege_panel.revoke_loaded_isolation_receipt(rec1_id, reason='prebind_revoke_test')
            dlg.privilege_panel.bind_durable_run(
                job_dir=run_info['job_dir'],
                state_path=run_info['state_path'],
                run_id=run_info['run_id'],
                target_sha256=run_info['target_sha256'],
                run_state='running',
                run_fence=1,
            )
            dlg.attach_lab_client(w.client)
            self.assertTrue(dlg.privilege_panel._receipt_ledger.is_revoked(rec1_id))
            res_revoked = dlg.load_lab_network_isolation_artifacts(
                public_key_path=pem_path, receipt_path=rec1_path,
                expected_pubkey_sha256=pub_sha,
                expected_network_perimeter_id='adv-vlan-88',
                expected_proxmox_mgmt_cidr='10.88.0.0/24',
                now=now_s + 3,
            )
            self.assertFalse(res_revoked['verified'])
            self.assertEqual(res_revoked['code'], 'network_isolation_receipt_revoked')

            # N03: Rotate Worker to rec2 WITHOUT re-attaching client -> GUI automatically refreshes capabilities & succeeds!
            w.backend.update_network_isolation_receipt(rec2, now=now_s + 12)
            res_renewed = dlg.load_lab_network_isolation_artifacts(
                public_key_path=pem_path, receipt_path=rec2_path,
                expected_pubkey_sha256=pub_sha,
                expected_network_perimeter_id='adv-vlan-88',
                expected_proxmox_mgmt_cidr='10.88.0.0/24',
                now=now_s + 15,
            )
            self.assertTrue(res_renewed['verified'])
            self.assertEqual(res_renewed['receipt_sequence'], 2)

            # N05 (corrupt SQLite): DurableReceiptLedger maps corrupt DB to typed PrivilegeDenied('corrupt_receipt_ledger')!
            bad_db = self.root / 'corrupt-ledger.sqlite'
            bad_db.write_bytes(b'NOT A VALID SQLITE DATABASE HEADER!!' * 20)
            bad_db.chmod(0o600)
            with self.assertRaises(PrivilegeDenied) as ctx_corrupt:
                DurableReceiptLedger(bad_db)
            self.assertEqual(ctx_corrupt.exception.code, 'corrupt_receipt_ledger')
        finally:
            dlg.close()
            w.stop()

    def test_07_s6e_r2_f01_engineer_gateway_disposable_vs_advanced_and_absent_grant(self):
        """S6E-R2-F01: Real invoke_engineer -> decision -> execute admits mutating lab.guest.* in disposable mode, while keeping advanced-unverified and absent-grant fail-closed."""
        from rea_agent_tools import AgentTools
        from rea_analysis import digest_file
        from rea_durable_analysis import configuration_for, local_authority, registry_for
        from rea_engineer_gateway import (
            MODE_BOUNDED_ACTION,
            default_engineer_policy,
            execute_engineer_action,
            invoke_engineer,
            record_engineer_action_decision,
            register_engineer_privilege_operations,
        )
        from rea_model_adapter import LocalModelAdapter
        from rea_model_capabilities import local_snapshot
        from rea_orchestrator import EvidenceStore
        from rea_quality_routing import register_routing_operations
        from rea_run_coordinator import RunCoordinator

        w_disp = _start_disposable_linux_worker(self.root, self.target, authorize_elevation=True)
        _, pub_pem = generate_verifier_keypair_pem()
        w_adv = _start_disposable_linux_worker(
            self.root, self.target,
            authority_mode=LAB_AUTHORITY_MODE_ADVANCED_ATTESTED,
            trusted_verifier_pub_pem=pub_pem,
        )
        job_dir = self.root / 'eng-job'
        job_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        state_path = job_dir / 'state.sqlite'
        target_sha = digest_file(self.target)
        fake_engine = self.root / 'fake-engine.py'
        fake_engine.write_text('#!/usr/bin/env python3\n', encoding='utf-8')
        fake_engine.chmod(0o700)
        ev_store = EvidenceStore(state_path)
        dlg = GoalDialog()
        try:
            snap = local_snapshot(
                'local-engineer-test',
                {'id': 'local-engineer-test', 'config': {'context_length': 16384}},
                quantization={'name': 'Q4_K_M', 'bits_per_weight': 4},
                maximum=32768,
                reasoning={'allowed_options': ['off', 'on'], 'default': 'off'},
            )
            from rea_operations import fingerprint
            eng_profile = {
                'provider': 'lmstudio',
                'base': 'http://127.0.0.1:1234',
                'model': 'local-engineer-test',
                'context': 16384,
                'runtime': {'id': 'local-engineer-test', 'config': {'context_length': 16384}},
                'transport': snap['transport'],
                'capability_snapshot': snap,
                'capability_sha256': fingerprint(snap),
            }
            policy = default_engineer_policy(
                target_sha,
                mode=MODE_BOUNDED_ACTION,
                profile=eng_profile,
                allowed_operations=['functions'],
                max_invocations=6,
                max_executed_actions=4,
            )
            tools = AgentTools(str(fake_engine))
            model = LocalModelAdapter('lmstudio', 'http://127.0.0.1:1234', 'local-engineer-test', context=16384, output_tokens=1024)
            reg = registry_for(tools, model)
            register_routing_operations(reg)
            register_engineer_privilege_operations(reg)
            auth = local_authority(reg)
            cfg = configuration_for(tools, model, 'Analyze binary in disposable LAB', rounds=2)
            cfg['engineer_policy'] = policy
            cfg['lab_selection'] = w_disp.selection['binding']
            coord = RunCoordinator(self.target, ev_store, reg, auth, configuration=cfg, window_seconds=180)
            ev_ref = coord.master.record('header', 'header_observation', {'format': 'ELF', 'sha256': target_sha})

            fake_model_reply = {
                'provider': 'lmstudio',
                'model': 'local-engineer-test',
                'transport': 'offline-mock',
                'usage': {'prompt_tokens': 100, 'completion_tokens': 50},
                'elapsed': 0.1,
                'transfer_sha256': 'a' * 64,
                'provenance': {'mode': 'offline-test'},
                'value': {
                    'diagnosis': 'Run gdb/write helper in disposable LAB',
                    'critique': 'Static view alone is insufficient',
                    'evidence_refs': [ev_ref],
                    'proposed_actions': [
                        {
                            'action': {
                                'operation': GUEST_OP_COMMAND_EXEC,
                                'shell': 'bash',
                                'command': 'id && uname -a',
                                'working_dir': '',
                                'timeout_seconds': 15,
                                'use_guest_elevation': True,
                            },
                            'purpose': 'Inspect guest runtime environment',
                            'expected_evidence': 'Command output',
                            'evidence_refs': [ev_ref],
                        },
                        {
                            'action': {
                                'operation': GUEST_OP_FILE_WRITE,
                                'path': 'work/probe.txt',
                                'content': 'hello-disposable\n',
                                'overwrite': True,
                                'use_guest_elevation': False,
                            },
                            'purpose': 'Stage probe file inside disposable guest',
                            'expected_evidence': 'Write receipt',
                            'evidence_refs': [ev_ref],
                        },
                    ],
                    'recommended_next_steps': ['Inspect trace output'],
                    'limitations': [],
                },
            }

            class _FakeAdapter(LocalModelAdapter):
                def __init__(self):
                    super().__init__('lmstudio', 'http://127.0.0.1:1234', 'local-engineer-test', context=16384, output_tokens=1024)

                def complete(self, *args, **kwargs):
                    out = copy.deepcopy(fake_model_reply)
                    out['transport'] = self.identity
                    return out

            dlg.target_edit.setText(str(self.target))
            dlg._set_lab(
                w_disp.selection,
                guest_os={'family': 'linux', 'trusted': True, 'os': 'Linux', 'architecture': 'x86_64'},
                hypervisor={'provider': 'proxmox', 'node': 'pve1', 'vmid': 214},
            )
            dlg.privilege_panel.bind_durable_run(
                job_dir=job_dir, state_path=state_path, run_id=coord.run_id,
                target_sha256=target_sha, run_state='running', run_fence=coord.fence,
            )
            dlg.attach_lab_client(w_disp.client)

            with mock.patch('rea_role_policy.build_role_adapter', return_value=_FakeAdapter()), \
                 mock.patch('rea_engineer_gateway._build_engineer_prepare', return_value=lambda *a, **k: None):
                # 1) Absent grant (default OFF) -> schema excludes lab.guest.* completely (fail-closed)!
                with self.assertRaises(ValueError):
                    invoke_engineer(
                        coord, 'Check absent grant', focus_refs=[ev_ref], request_nonce='n-off',
                        privilege_bridge=dlg.privilege_bridge,
                    )

                # 2) Active disposable_lab_full_guest grant (network_isolation_verified=False) -> ADMITTED & EXECUTED!
                dlg.privilege_panel._confirm_callback = lambda k, p: {
                    'confirmed': True, 'consent_acknowledged': True, 'reason': 'Disposable LAB engineer test',
                }
                dlg.privilege_panel.lab_full_checkbox.setChecked(True)
                self.assertTrue(dlg.privilege_panel.lab_full_checkbox.isChecked())

                inv_disp = invoke_engineer(
                    coord, 'Run commands in disposable LAB', focus_refs=[ev_ref], request_nonce='n-disp',
                    privilege_bridge=dlg.privilege_bridge,
                )
                prop_disp = inv_disp['proposal']
                self.assertEqual(len(prop_disp['proposed_actions']), 2)
                for p_act in prop_disp['proposed_actions']:
                    self.assertTrue(p_act['admissible'], f'Expected admissible in disposable mode, got {p_act}')
                    self.assertIsNone(p_act['rejection_reason'])

                dec = record_engineer_action_decision(
                    state_path, coord.run_id, inv_disp['proposal_ref'], 0, 'approved',
                    reason='Operator approved disposable command', coordinator=coord,
                )
                exec_res = execute_engineer_action(
                    coord, tools, inv_disp['proposal_ref'], 0,
                    approval_ref=dec['decision_ref'],
                    privilege_bridge=dlg.privilege_bridge,
                )
                self.assertEqual(exec_res['status'], 'executed')
                self.assertGreaterEqual(len(w_disp.calls), 1)

                # 3) Advanced-attested Worker WITHOUT signed receipt -> MUST STILL FAIL CLOSED!
                dlg._set_lab(
                    w_adv.selection,
                    guest_os={'family': 'linux', 'trusted': True, 'os': 'Linux', 'architecture': 'x86_64'},
                )
                dlg.attach_lab_client(w_adv.client)
                dlg.privilege_panel.lab_full_checkbox.setChecked(True)
                self.assertTrue(dlg.privilege_panel.lab_full_checkbox.isChecked())
                inv_adv = invoke_engineer(
                    coord, 'Verify advanced mode still requires receipt', focus_refs=[ev_ref], request_nonce='n-adv',
                    privilege_bridge=dlg.privilege_bridge,
                )
                prop_adv = inv_adv['proposal']
                for p_act in prop_adv['proposed_actions']:
                    self.assertFalse(p_act['admissible'])
                    self.assertEqual(p_act['rejection_reason'], 'guest_network_isolation_unverified')
        finally:
            dlg.close()
            ev_store.close()
            w_disp.stop()
            w_adv.stop()

    def test_08_s6e_r2_f02_canonical_selection_binding_and_preattach_fail_closed(self):
        """S6E-R2-F02: Canonical binding preserves static guest_privilege; fake/unconfirmed pre-attach selections fail closed; verified enrollment & attached client pass with toggles default OFF."""
        from rea_lab_selection import check_binding, enrollment as sel_enrollment, worker_identity as sel_worker_identity
        from rea_lab_tools import LabInterventionTools
        from rea_task_store import RecoveryRequired
        from rehkc_privilege_panel import PrivilegeGrantsPanel

        w = _start_disposable_linux_worker(self.root, self.target, authorize_elevation=True)
        run_id = '88' * 16
        run_info = _create_durable_run_state(self.root, self.target, run_id, state='running', fence=1)
        panel = PrivilegeGrantsPanel(
            audit_db_path=run_info['job_dir'] / 'privilege-audit.sqlite',
            confirm_callback=lambda k, p: {'confirmed': True, 'consent_acknowledged': True, 'reason': 'F02 test'},
        )
        try:
            # 1) Canonical worker_identity preserves static guest_privilege and matches live Worker!
            wid_doc = sel_worker_identity(w.client)
            self.assertIn('guest_privilege', wid_doc)
            self.assertEqual(wid_doc['guest_privilege']['authority_mode'], LAB_AUTHORITY_MODE_DISPOSABLE_FULL)
            self.assertTrue(wid_doc['guest_privilege']['disposable_guest_confirmed'])
            self.assertTrue(wid_doc['guest_privilege']['production_backend'])
            self.assertEqual(set(w.selection['binding']), {'lab_id', 'enrollment_sha256', 'worker'})

            # Illegal extra top-level key 'authority_mode' in binding is STILL rejected by check_binding!
            enr_file = self.root / 'disp-enr-f02.json'
            ex = build_disposable_lab_full_guest_exemplar('linux')['enrollment']
            ex['worker_pins']['expected_worker_id'] = w.store.worker_id
            ex['worker_pins']['expected_machine_id'] = w.store.machine_id
            ex['worker_pins']['expected_manifest_sha256'] = w.service.manifest
            enr_file.write_text(json.dumps(ex), encoding='utf-8')
            enr_file.chmod(0o600)
            _, loc, enr_sha = sel_enrollment(enr_file)
            valid_binding = {'lab_id': loc, 'enrollment_sha256': enr_sha, 'worker': wid_doc}
            check_binding(enr_file, valid_binding, w.client)
            with self.assertRaises(ValueError):
                check_binding(enr_file, dict(valid_binding, authority_mode='disposable_lab_full_guest'))

            # Spoofed binding['worker']['guest_privilege'] mismatched against live Worker fails closed!
            spoofed_worker = copy.deepcopy(wid_doc)
            spoofed_worker['guest_privilege']['authority_mode'] = LAB_AUTHORITY_MODE_ADVANCED_ATTESTED
            with self.assertRaises(RecoveryRequired):
                check_binding(enr_file, {'lab_id': loc, 'enrollment_sha256': enr_sha, 'worker': spoofed_worker}, w.client)

            # 2) No client attached + fake in-memory selection (even with spoofed disposable_guest_confirmed=True!) -> FAIL CLOSED!
            panel.bind_durable_run(
                job_dir=run_info['job_dir'], state_path=run_info['state_path'],
                run_id=run_id, target_sha256=run_info['target_sha256'], run_state='running', run_fence=1,
            )
            fake_sel = {
                'profile': {'endpoint': 'https://10.99.20.14:8443/rpc'},
                'binding': {
                    'lab_id': w.store.worker_id,
                    'enrollment_sha256': 'a' * 64,
                    'worker': wid_doc,  # caller-supplied in-memory dict without verified file or attached client!
                },
            }
            # Explicit disposable request fails closed when unconfirmed!
            panel.set_lab_context(
                fake_sel, guest_os={'family': 'linux', 'trusted': True},
                lab_authority_mode=LAB_AUTHORITY_MODE_DISPOSABLE_FULL,
            )
            self.assertFalse(panel.lab_full_checkbox.isEnabled())
            self.assertIsNone(panel._lab_guest_identity)

            # Implicit default set_lab_context on unconfirmed fake_sel MUST NOT default to disposable_lab_full_guest!
            panel.set_lab_context(fake_sel, guest_os={'family': 'linux', 'trusted': True})
            self.assertEqual(panel.status_summary()['lab_full_authority']['authority_mode'], LAB_AUTHORITY_MODE_ADVANCED_ATTESTED)
            # Attempting to uncheck advanced checkbox into disposable mode fails closed!
            panel.lab_advanced_attestation_checkbox.setChecked(False)
            self.assertEqual(panel.status_summary()['lab_full_authority']['authority_mode'], LAB_AUTHORITY_MODE_ADVANCED_ATTESTED)

            # 3) Verified on-disk DISPOSABLE_LAB_ENROLLMENT_SCHEMA + canonical binding -> passes, toggle stays OFF!
            verified_sel = {'profile': str(enr_file), 'binding': valid_binding}
            panel.set_lab_context(verified_sel, guest_os={'family': 'linux', 'trusted': True})
            self.assertEqual(panel.status_summary()['lab_full_authority']['authority_mode'], LAB_AUTHORITY_MODE_DISPOSABLE_FULL)
            self.assertFalse(panel.lab_full_checkbox.isChecked())
            self.assertTrue(panel.lab_full_checkbox.isEnabled())

            # 4) Real attached disposable client -> passes, toggle stays OFF until manual operator action!
            panel.set_lab_context(fake_sel, guest_os={'family': 'linux', 'trusted': True})
            self.assertEqual(panel.status_summary()['lab_full_authority']['authority_mode'], LAB_AUTHORITY_MODE_ADVANCED_ATTESTED)
            panel.set_attached_lab_client(w.client)
            self.assertEqual(panel.status_summary()['lab_full_authority']['authority_mode'], LAB_AUTHORITY_MODE_DISPOSABLE_FULL)
            self.assertFalse(panel.lab_full_checkbox.isChecked())
            panel.lab_full_checkbox.setChecked(True)
            self.assertTrue(panel.lab_full_checkbox.isChecked())

            # 5) LabInterventionTools.execute() refuses disposable grant on SSH/unconfirmed base transport!
            fake_base = SimpleNamespace(
                transport=SimpleNamespace(),  # no HMAC .key
                capabilities={'guest_privilege': {'production_backend': False}},
                static_context={'machine_id': w.store.machine_id},
            )
            lit = LabInterventionTools.__new__(LabInterventionTools)
            lit.base = fake_base
            lit.x64dbg_gui = None
            lit.static_context = {'machine_id': w.store.machine_id}
            lit._enforce_paths = lambda action: None
            lit.privilege_manager = panel.manager
            lit.privilege_grant_id = panel.manager.active_grant(GRANT_TYPE_LAB_FULL, run_id)['grant_id']
            lit.guest_identity = panel._lab_guest_identity
            fake_ctx = SimpleNamespace(
                master=SimpleNamespace(
                    digest=run_info['target_sha256'],
                    coordinator=SimpleNamespace(run_id=run_id, fence=1),
                ),
                operation_identity={'machine': w.store.machine_id, 'task': 'lit/1'},
            )
            with self.assertRaises(PrivilegeDenied) as ctx_lit:
                lit.execute(fake_ctx, {'operation': 'lab_fs_stat', 'path': r'C:\lab'})
            self.assertEqual(ctx_lit.exception.code, 'disposable_guest_confirmation_required')
        finally:
            panel.close_resources()
            w.stop()

    def test_09_s6e_r2_f03_protected_vm114_vm116_strings_labels_and_runtime_target_vm_guard(self):
        """S6E-R2-F03: Protected VM114/VM116 (int, string '114'/'0116', labels) blocked in BOTH modes; runtime maybe_register enforces top-level target_vm_guard."""
        # 1) build_immutable_guest_identity blocks int, numeric strings, and protected labels across BOTH authority modes!
        for mode in (LAB_AUTHORITY_MODE_DISPOSABLE_FULL, LAB_AUTHORITY_MODE_ADVANCED_ATTESTED):
            for bad_hint, bad_label in (
                ({'node': 'pve1', 'vmid': 114}, ''),
                ({'node': 'pve1', 'vmid': '114'}, ''),
                ({'node': 'pve1', 'vmid': '0116'}, ''),
                ({'node': 'pve1', 'vmid': ' 116 '}, ''),
                ({'node': 'pve1', 'vmid': 220, 'name': 'VM114-REMnux'}, ''),
                ({'node': 'pve1', 'vmid': 220, 'vm_name': 'codex-sandbox'}, ''),
                ({'node': 'pve1', 'vmid': 220}, 'VM116-original'),
            ):
                with self.assertRaises(PrivilegeDenied) as ctx:
                    build_immutable_guest_identity(
                        lab_id='a1' * 16, enrollment_sha256='b' * 64, worker_id='1' * 32,
                        machine_id='2' * 32, worker_manifest_sha256='3' * 64,
                        guest_os_family='linux', transport_kind='worker_hmac_rpc',
                        lab_authority_mode=mode, display_label=bad_label,
                        proxmox_vm_hint=bad_hint,
                    )
                self.assertEqual(ctx.exception.code, 'protected_vm_forbidden', f'mode={mode} hint={bad_hint} label={bad_label}')

        # 2) maybe_register_production_guest_privilege enforces top-level target_vm_guard & profile labels/strings at runtime!
        base_gp = {
            'schema': GUEST_PRIVILEGE_PROFILE_SCHEMA,
            'enabled': True,
            'authority_mode': LAB_AUTHORITY_MODE_DISPOSABLE_FULL,
            'disposable_guest_confirmed': True,
            'host_role': ALLOWED_TRUSTED_GUEST_HOST_ROLE,
            'guest_os_family': 'linux',
            'pinned_machine_id': '4' * 32,
            'execution_root': str(self.root),
            'elevation': {'authorized': False},
        }
        bad_runtime_cases = [
            ({'target_vm_guard': {'vmid': 114, 'label': 'clone', 'disposable': True, 'rollback_guaranteed': False}, 'guest_privilege': dict(base_gp)}, 'protected_vm_forbidden'),
            ({'target_vm_guard': {'vmid': '116', 'label': 'clone', 'disposable': True, 'rollback_guaranteed': False}, 'guest_privilege': dict(base_gp)}, 'protected_vm_forbidden'),
            ({'target_vm_guard': {'vmid': 214, 'label': 'VM114-REMnux', 'disposable': True, 'rollback_guaranteed': False}, 'guest_privilege': dict(base_gp)}, 'protected_vm_forbidden'),
            ({'target_vm_guard': {'vmid': 214, 'label': 'clone', 'disposable': False, 'rollback_guaranteed': False}, 'guest_privilege': dict(base_gp)}, 'non_disposable_vm_forbidden'),
            ({'target_vm_guard': {'vmid': 214, 'label': 'clone', 'disposable': True, 'rollback_guaranteed': False}, 'guest_privilege': dict(base_gp, vmid=299)}, 'conflicting_vm_metadata'),
            ({'schema': DISPOSABLE_LAB_SERVER_SCHEMA, 'guest_privilege': dict(base_gp)}, 'missing_target_vm_guard'),
            ({'guest_privilege': dict(base_gp, vmid='114')}, 'protected_vm_forbidden'),
            ({'guest_privilege': dict(base_gp, label='REMnux-Codex')}, 'protected_vm_forbidden'),
        ]
        for cfg_case, exp_code in bad_runtime_cases:
            reg = OperationRegistry()
            with self.assertRaises(PrivilegeDenied) as ctx_rt:
                maybe_register_production_guest_privilege(
                    reg, cfg_case, guest_os_family='linux', command_runner=lambda *a, **k: {},
                )
            self.assertEqual(ctx_rt.exception.code, exp_code, f'cfg={cfg_case}')

        # Positive valid runtime registration with top-level target_vm_guard (vmid=214, disposable=True) succeeds!
        ok_reg = OperationRegistry()
        ok_be = maybe_register_production_guest_privilege(
            ok_reg,
            {
                'schema': DISPOSABLE_LAB_SERVER_SCHEMA,
                'target_vm_guard': {'vmid': 214, 'label': 'disposable-re-lab', 'disposable': True, 'rollback_guaranteed': False},
                'guest_privilege': dict(base_gp, vmid=214),
            },
            guest_os_family='linux',
            command_runner=lambda *a, **k: {},
        )
        self.assertIsNotNone(ok_be)

    def test_10_s6e_r2_f04_disposable_enrollment_schema_wired_in_labtools_and_selection(self):
        """S6E-R2-F04: DISPOSABLE_LAB_ENROLLMENT_SCHEMA accepted directly by rea_lab_selection.enrollment() & LabTools, rejecting invalid/legacy SSH impersonation while preserving Unix fixture binding."""
        from rea_lab_selection import check_binding, enrollment as sel_enrollment, worker_identity as sel_worker_identity

        ex = build_disposable_lab_full_guest_exemplar('linux')['enrollment']
        tok_file = self.root / 'disp-f04.hmac.key'
        tok_file.write_text('ef' * 32 + '\n', encoding='utf-8')
        tok_file.chmod(0o600)
        ca_file = self.root / 'disp-ca.crt'
        ca_file.write_text('-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n', encoding='utf-8')
        ca_file.chmod(0o600)
        ex['hmac_auth']['token_file'] = str(tok_file)
        ex['tls_pinning']['ca_file'] = str(ca_file)
        enr_path = self.root / 'disposable-enrollment.json'
        enr_path.write_text(json.dumps(ex, indent=2), encoding='utf-8')
        enr_path.chmod(0o600)

        # 1) rea_lab_selection.enrollment() projects DISPOSABLE_LAB_ENROLLMENT_SCHEMA to pinned TLS+HMAC profile!
        proj, locator, digest = sel_enrollment(enr_path)
        self.assertEqual(locator, ex['worker_pins']['expected_worker_id'])
        self.assertEqual(proj['endpoint'], ex['endpoint'])
        self.assertEqual(proj['expected_ca_cert_sha256'], ex['tls_pinning']['ca_cert_sha256'])
        self.assertEqual(proj['expected_server_cert_sha256'], ex['tls_pinning']['server_cert_sha256'])
        self.assertEqual(proj['min_tls_version'], 'TLSv1.3')

        # Tampering target_vm_guard inside enrollment file changes digest!
        ex2 = copy.deepcopy(ex)
        ex2['target_vm_guard']['vmid'] = 299
        enr_path2 = self.root / 'disposable-enrollment-2.json'
        enr_path2.write_text(json.dumps(ex2, indent=2), encoding='utf-8')
        enr_path2.chmod(0o600)
        _, _, digest2 = sel_enrollment(enr_path2)
        self.assertNotEqual(digest, digest2)

        # 2) LabTools.__init__ & LabTools.from_config directly accept DISPOSABLE_LAB_ENROLLMENT_SCHEMA and wire TLS pins!
        captured_transport_kwargs = {}

        class _MockPinnedTransport:
            def __init__(self, **kwargs):
                captured_transport_kwargs.update(kwargs)
                self.endpoint = kwargs['endpoint']
                self.client_id = kwargs['client_id']
                self.key = b'k' * 32

            def call(self, method, args):
                return {
                    'protocol': 'rea.lab/1',
                    'worker_id': ex['worker_pins']['expected_worker_id'],
                    'machine_id': ex['worker_pins']['expected_machine_id'],
                    'manifest_sha256': ex['worker_pins']['expected_manifest_sha256'],
                    'operations': {},
                    'inventory': {'os': 'Linux', 'architecture': 'x86_64'},
                    'guest_privilege': {
                        'production_backend': True,
                        'authority_mode': LAB_AUTHORITY_MODE_DISPOSABLE_FULL,
                        'disposable_guest_confirmed': True,
                        'enabled': True,
                    },
                }

        with mock.patch('rea_lab_client.LabTransport', _MockPinnedTransport):
            lt = LabTools.from_config(enr_path)
            self.assertEqual(lt.worker_identity['worker_id'], ex['worker_pins']['expected_worker_id'])
            self.assertEqual(captured_transport_kwargs['expected_ca_cert_sha256'], ex['tls_pinning']['ca_cert_sha256'])
            self.assertEqual(captured_transport_kwargs['expected_server_cert_sha256'], ex['tls_pinning']['server_cert_sha256'])
            self.assertEqual(captured_transport_kwargs['min_tls_version'], 'TLSv1.3')

        # 3) Invalid DISPOSABLE_LAB_ENROLLMENT_SCHEMA (VM114, mgmt CIDR, raw secret) rejected by BOTH LabTools & enrollment()!
        bad_ex = copy.deepcopy(ex)
        bad_ex['target_vm_guard']['vmid'] = 114
        bad_path = self.root / 'bad-vm114-enr.json'
        bad_path.write_text(json.dumps(bad_ex), encoding='utf-8')
        bad_path.chmod(0o600)
        with self.assertRaises(PrivilegeDenied) as c_lt:
            LabTools(bad_ex)
        self.assertEqual(c_lt.exception.code, 'protected_vm_forbidden')
        with self.assertRaises(PrivilegeDenied) as c_sel:
            sel_enrollment(bad_path)
        self.assertEqual(c_sel.exception.code, 'protected_vm_forbidden')

        # 4) Real Unix socket Worker fixture + LabTools + canonical worker_identity + check_binding!
        w = _start_disposable_linux_worker(self.root, self.target, authorize_elevation=True)
        try:
            live_id = sel_worker_identity(w.client)
            self.assertEqual(live_id['worker_id'], w.store.worker_id)
            self.assertEqual(live_id['guest_privilege']['authority_mode'], LAB_AUTHORITY_MODE_DISPOSABLE_FULL)
            self.assertTrue(live_id['guest_privilege']['disposable_guest_confirmed'])
            self.assertTrue(live_id['guest_privilege']['enabled'])
            # Legacy VM116 SSH schema cannot pass disposable enrollment validation!
            with self.assertRaises(PrivilegeDenied) as c_ssh:
                validate_disposable_lab_full_guest_enrollment({'schema': 'rea.lab-ssh-client/2'})
            self.assertEqual(c_ssh.exception.code, 'legacy_ssh_profile_not_trusted_worker')
        finally:
            w.stop()

    def test_11_windows_guest_command_runner_env_and_dispatch(self):
        """Windows guest command runner preserves System32/ComSpec/PATH, strips secrets, and dispatches on os.name=='nt'."""
        from unittest import mock
        import rea_lab_guest_privilege as gp_mod

        fake_env = {
            'SystemRoot': r'C:\Windows',
            'PATH': r'C:\Windows\System32;C:\Windows',
            'ComSpec': r'C:\Windows\System32\cmd.exe',
            'COMPUTERNAME': 'VM108-TEST',
            'GEMINI_API_KEY': 'AIzaFakeSecretShouldBeStripped1234567890',
            'OPENAI_API_KEY': 'sk-FakeSecretShouldBeStripped1234567890',
            'PVE_API_TOKEN': 'PVEAPIToken=root@pam!x=deadbeef',
        }
        cleaned = gp_mod._clean_windows_guest_env(fake_env)
        self.assertEqual(cleaned.get('SystemRoot'), r'C:\Windows')
        self.assertIn(r'C:\Windows\System32', cleaned.get('PATH', ''))
        self.assertEqual(cleaned.get('ComSpec'), r'C:\Windows\System32\cmd.exe')
        self.assertEqual(cleaned.get('COMPUTERNAME'), 'VM108-TEST')
        self.assertNotIn('GEMINI_API_KEY', cleaned)
        self.assertNotIn('OPENAI_API_KEY', cleaned)
        self.assertNotIn('PVE_API_TOKEN', cleaned)

        # Fallback defaults when env is empty
        fallback_env = gp_mod._clean_windows_guest_env({})
        self.assertEqual(fallback_env.get('SystemRoot'), r'C:\Windows')
        self.assertIn(r'C:\Windows\System32', fallback_env.get('PATH', ''))

        # Verify WindowsGuestPrivilegeBackend._run_argv dispatches to _default_windows_command_runner when os.name == 'nt'
        cfg = validate_guest_privilege_config(
            {
                'schema': 'rea.lab-guest-privilege-profile/1',
                'enabled': True,
                'authority_mode': LAB_AUTHORITY_MODE_DISPOSABLE_FULL,
                'disposable_guest_confirmed': True,
                'host_role': 'trusted_guest_vm',
                'guest_os_family': 'windows',
                'pinned_machine_id': 'a' * 32,
                'execution_root': None,
                'elevation': {'authorized': True, 'credential_source': 'windows_service_admin_context', 'account': 'NT AUTHORITY\\SYSTEM'},
            },
            expected_os_family='windows',
            target_vm_guard={'vmid': 108, 'label': 'vm108-test', 'disposable': True, 'rollback_guaranteed': False},
            require_live_probe=True,
        )
        be = WindowsGuestPrivilegeBackend(cfg, command_runner=None, require_live_probe=True)
        self.assertTrue(be.native_identity.get('enabled'))
        called = {}
        def _fake_win_runner(argv, **kwargs):
            called['argv'] = argv
            return {'exit_code': 0, 'cancelled_best_effort': False, 'timed_out': False, 'stdout': 'nt authority\\system\r\n', 'stderr': '', 'rollback_guaranteed': False}
        with mock.patch.object(gp_mod, '_looks_like_operator_or_hypervisor_host', return_value=False), \
             mock.patch.object(gp_mod.os, 'name', 'nt'), \
             mock.patch.object(gp_mod, '_default_windows_command_runner', side_effect=_fake_win_runner):
            out = be._run_argv(['cmd.exe', '/c', 'whoami'], timeout=10, elevated=True)
        self.assertEqual(called['argv'], ['cmd.exe', '/c', 'whoami'])
        self.assertEqual(out['exit_code'], 0)
        self.assertIn('system', out['stdout'].lower())


if __name__ == '__main__':
    unittest.main()
