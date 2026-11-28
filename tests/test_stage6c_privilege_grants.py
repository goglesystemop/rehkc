"""Stage 6C comprehensive positive, negative/adversarial, Worker/sandbox, and GUI tests.

Exercises real enforcement entrypoints:
- PrivilegeGrantManager (SQLite durable redacted audit, non-persistent live grants)
- LabService + LabTools over real Unix-socket HMAC RPC (`lab.guest.*` + `revoke_privilege`)
- ControlledGuestFixtureBackend (isolated temp guest fixture — ZERO VM114/VM116/host mutation)
- SelfDevExecutor with real OS-level `bubblewrap` (`bwrap`) sandbox AND fail-closed no-sandbox mode
- LabInterventionTools, AgentTools, ProxmoxLabProvider, Stage 6A rea_engineer_code_edit
- PyQt5 GoalDialog & PrivilegeGrantsPanel
"""
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import uuid
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))

from rea_agent_tools import AgentTools, validate_action
from rea_analysis import digest_file
from rea_engineer_code_edit import (
    PROJECT_KIND_EXTERNAL,
    apply_patch_to_isolated_scratch,
    build_source_edit_config,
    preview_patch_proposal,
    promote_scratch_file_to_source,
    stage_isolated_scratch,
)
from rea_lab_client import LabTools
from rea_lab_guest_privilege import (
    ControlledGuestFixtureBackend,
    GUEST_OPERATIONS,
    GUEST_OP_COMMAND_EXEC,
    GUEST_OP_FILE_DELETE,
    GUEST_OP_FILE_LIST,
    GUEST_OP_FILE_READ,
    GUEST_OP_FILE_WRITE,
    GUEST_OP_OS_CONFIG,
    GUEST_OP_PACKAGE_MANAGE,
    register_guest_privilege_operations,
)
from rea_lab_hypervisor import HypervisorProtocolError, ProxmoxLabProvider
from rea_lab_store import LabStore
from rea_lab_tools import LabInterventionTools
from rea_lab_worker import LabService, serve
from rea_operations import OperationRegistry, fingerprint
from rea_privilege_grants import (
    DEFAULT_PROTECTED_MAIN_ROOTS,
    GRANT_TYPE_LAB_FULL,
    GRANT_TYPE_SELF_DEV,
    PROMOTION_APPROVAL_SCHEMA,
    PrivilegeDenied,
    PrivilegeGrantManager,
    assess_lab_transport_support,
    build_immutable_guest_identity,
    validate_isolated_dev_workspace,
)
from rea_self_dev_executor import SelfDevExecutor, probe_os_sandbox_capability
from rea_task_store import RecoveryRequired


def _make_worker_fixture(root: Path, target_file: Path, *, guest_os_family='linux',
                         guest_elevation_authorized=False, command_delay_seconds=0.0,
                         grant_guest_full_to_client=True, workers=2):
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    secret_file = root / 'client.key'
    secret_file.write_text(secrets.token_hex(32) + '\n', encoding='utf-8')
    secret_file.chmod(0o600)
    target_sha = digest_file(target_file)
    guest_root = root / 'guest-fixture-fs'
    backend = ControlledGuestFixtureBackend(
        guest_root,
        guest_os_family=guest_os_family,
        guest_elevation_authorized=guest_elevation_authorized,
        command_delay_seconds=command_delay_seconds,
    )
    registry = OperationRegistry()
    register_guest_privilege_operations(registry, backend)
    store = LabStore(root / 'worker-state')
    client_privs = ['user', 'guest_full'] if grant_guest_full_to_client else ['user']
    clients = {
        'operator': {
            'token_file': str(secret_file),
            'realm': 'operator',
            'targets': [target_sha],
            'operations': list(GUEST_OPERATIONS),
            'privileges': client_privs,
        },
    }
    service = LabService(store, registry, {target_sha: target_file}, clients, workers=workers)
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
        guest_os_family=guest_os_family,
        transport_kind='worker_hmac_rpc',
        display_label=f'fixture-{guest_os_family}',
    )

    def shutdown():
        try:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
        except Exception:
            pass
        try:
            service.close()
        except Exception:
            pass
        try:
            cleanup()
        except Exception:
            pass
        try:
            store.close()
        except Exception:
            pass

    return SimpleNamespace(
        service=service,
        store=store,
        backend=backend,
        profile=profile,
        guest_identity=guest_identity,
        target_sha=target_sha,
        shutdown=shutdown,
    )


def _fake_ctx(run_id: str, target_sha: str, task_id: str, machine_id: str, fence: int = 1):
    coord = SimpleNamespace(owner={'pid': os.getpid()}, fence=fence)
    master = SimpleNamespace(
        run_id=run_id,
        digest=target_sha,
        coordinator=coord,
        check=lambda: None,
    )
    return SimpleNamespace(
        master=master,
        operation_identity={'run': run_id, 'task': task_id, 'machine': machine_id},
    )


class Stage6CLabFullAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir='/tmp', prefix='s6c-lab-')
        self.root = Path(self.tmp.name)
        self.target = self.root / 'sample.elf'
        self.target.write_bytes(b'\x7fELF' + b'\x00' * 128)
        self.target_sha = digest_file(self.target)
        self.run_id = uuid.uuid4().hex
        self.mgr = PrivilegeGrantManager(self.root / 'audit.sqlite')

    def tearDown(self):
        self.mgr.close()
        self.tmp.cleanup()

    def test_positive_full_in_guest_operations_and_elevation_boundary(self):
        """Real Worker RPC executes file CRUD, package manage, commands, OS config/services/registry & elevation boundary."""
        # 1. Guest WITHOUT separate guest admin/root authorization
        wf_user = _make_worker_fixture(
            self.root / 'vm-win-user', self.target,
            guest_os_family='windows', guest_elevation_authorized=False,
        )
        lab = LabTools(wf_user.profile)
        try:
            # Default OFF: executing without grant MUST fail closed!
            ctx0 = _fake_ctx(self.run_id, self.target_sha, 'guest/default-off', wf_user.store.machine_id)
            with self.assertRaises(PrivilegeDenied) as cm:
                lab.execute_guest_privileged(
                    ctx0, GUEST_OP_FILE_WRITE,
                    {'path': r'C:\Temp\blocked.txt', 'content': 'nope', 'overwrite': True, 'use_guest_elevation': False},
                    grant_manager=self.mgr, grant_id=None, guest_identity=wf_user.guest_identity,
                )
            self.assertEqual(cm.exception.code, 'default_off')

            # Operator explicitly grants Seçili LAB'da Tam Yetki
            grant = self.mgr.issue_lab_full_grant(
                run_id=self.run_id,
                target_sha256=self.target_sha,
                guest_identity=wf_user.guest_identity,
                reason='Operator approved in-guest analysis on fixture (secret Bearer sk-SECRETTOKEN1234567890)',
                consent_acknowledged=True,
                gesture_source='explicit_gui_operator_gesture',
                run_lifecycle_fence=1,
            )
            self.assertEqual(grant['grant_type'], GRANT_TYPE_LAB_FULL)
            self.assertEqual(grant['approval_epoch'], 1)
            # Confirm secret redacted in grant reason & audit trail
            self.assertNotIn('sk-SECRETTOKEN1234567890', grant['reason'])

            # File write, read, list, delete
            p_write = lab.execute_guest_privileged(
                _fake_ctx(self.run_id, self.target_sha, 'guest/fw', wf_user.store.machine_id),
                GUEST_OP_FILE_WRITE,
                {'path': r'C:\Work\note.txt', 'content': 'CONFIDENTIAL_PAYLOAD_XYZ_999', 'overwrite': True, 'use_guest_elevation': False},
                grant_manager=self.mgr, grant_id=grant['grant_id'], guest_identity=wf_user.guest_identity,
            )
            self.assertEqual(p_write['receipt']['state'], 'completed')
            self.assertEqual(p_write['body']['result']['written_bytes'], len('CONFIDENTIAL_PAYLOAD_XYZ_999'))

            p_read = lab.execute_guest_privileged(
                _fake_ctx(self.run_id, self.target_sha, 'guest/fr', wf_user.store.machine_id),
                GUEST_OP_FILE_READ,
                {'path': r'C:\Work\note.txt', 'max_bytes': 4096, 'use_guest_elevation': False},
                grant_manager=self.mgr, grant_id=grant['grant_id'], guest_identity=wf_user.guest_identity,
            )
            self.assertEqual(p_read['body']['result']['text'], 'CONFIDENTIAL_PAYLOAD_XYZ_999')

            p_list = lab.execute_guest_privileged(
                _fake_ctx(self.run_id, self.target_sha, 'guest/fl', wf_user.store.machine_id),
                GUEST_OP_FILE_LIST,
                {'path': r'C:\Work', 'use_guest_elevation': False},
                grant_manager=self.mgr, grant_id=grant['grant_id'], guest_identity=wf_user.guest_identity,
            )
            self.assertIn('note.txt', p_list['body']['result']['entries'])

            p_del = lab.execute_guest_privileged(
                _fake_ctx(self.run_id, self.target_sha, 'guest/fd', wf_user.store.machine_id),
                GUEST_OP_FILE_DELETE,
                {'path': r'C:\Work\note.txt', 'use_guest_elevation': False},
                grant_manager=self.mgr, grant_id=grant['grant_id'], guest_identity=wf_user.guest_identity,
            )
            self.assertTrue(p_del['body']['result']['deleted'])

            # Package install & remove
            p_inst = lab.execute_guest_privileged(
                _fake_ctx(self.run_id, self.target_sha, 'guest/pkg-in', wf_user.store.machine_id),
                GUEST_OP_PACKAGE_MANAGE,
                {'action': 'install', 'package_name': 'sysinternals-fixture', 'manager': 'choco', 'use_guest_elevation': False},
                grant_manager=self.mgr, grant_id=grant['grant_id'], guest_identity=wf_user.guest_identity,
            )
            self.assertEqual(p_inst['body']['result']['state'], 'installed')

            p_rm = lab.execute_guest_privileged(
                _fake_ctx(self.run_id, self.target_sha, 'guest/pkg-rm', wf_user.store.machine_id),
                GUEST_OP_PACKAGE_MANAGE,
                {'action': 'remove', 'package_name': 'sysinternals-fixture', 'manager': 'choco', 'use_guest_elevation': False},
                grant_manager=self.mgr, grant_id=grant['grant_id'], guest_identity=wf_user.guest_identity,
            )
            self.assertEqual(p_rm['body']['result']['state'], 'removed')

            # Arbitrary guest command
            p_cmd = lab.execute_guest_privileged(
                _fake_ctx(self.run_id, self.target_sha, 'guest/cmd', wf_user.store.machine_id),
                GUEST_OP_COMMAND_EXEC,
                {'shell': 'powershell', 'command': 'Get-Process | Select-Object -First 3', 'working_dir': r'C:\Work', 'timeout_seconds': 15, 'use_guest_elevation': False},
                grant_manager=self.mgr, grant_id=grant['grant_id'], guest_identity=wf_user.guest_identity,
            )
            self.assertEqual(p_cmd['body']['result']['exit_code'], 0)
            self.assertIn('guest-fixture(windows,elev=False)', p_cmd['body']['result']['stdout'])

            # OS config: service + Windows registry
            p_svc = lab.execute_guest_privileged(
                _fake_ctx(self.run_id, self.target_sha, 'guest/svc', wf_user.store.machine_id),
                GUEST_OP_OS_CONFIG,
                {'target_kind': 'service', 'target_name': 'test-svc', 'action': 'start', 'value': '', 'use_guest_elevation': False},
                grant_manager=self.mgr, grant_id=grant['grant_id'], guest_identity=wf_user.guest_identity,
            )
            self.assertEqual(p_svc['body']['result']['current_value'], 'running')

            p_reg = lab.execute_guest_privileged(
                _fake_ctx(self.run_id, self.target_sha, 'guest/reg', wf_user.store.machine_id),
                GUEST_OP_OS_CONFIG,
                {'target_kind': 'registry', 'target_name': r'HKLM\Software\AnkaReTest\Mode', 'action': 'set', 'value': 'trace', 'use_guest_elevation': False},
                grant_manager=self.mgr, grant_id=grant['grant_id'], guest_identity=wf_user.guest_identity,
            )
            self.assertEqual(p_reg['body']['result']['current_value'], 'trace')

            # Requesting guest elevation when NOT separately authorized inside guest MUST fail!
            with self.assertRaises(RecoveryRequired):
                lab.execute_guest_privileged(
                    _fake_ctx(self.run_id, self.target_sha, 'guest/elev-denied', wf_user.store.machine_id),
                    GUEST_OP_COMMAND_EXEC,
                    {'shell': 'powershell', 'command': 'whoami /priv', 'working_dir': '', 'timeout_seconds': 10, 'use_guest_elevation': True},
                    grant_manager=self.mgr, grant_id=grant['grant_id'], guest_identity=wf_user.guest_identity,
                )

            # Audit trail MUST redact confidential file content and secrets by default!
            audit_json = json.dumps(self.mgr.read_audit_events(run_id=self.run_id))
            self.assertNotIn('CONFIDENTIAL_PAYLOAD_XYZ_999', audit_json)
            self.assertNotIn('sk-SECRETTOKEN1234567890', audit_json)
        finally:
            lab.close()
            wf_user.shutdown()

        # 2. Guest WITH separate guest root/admin authorization inside that guest
        wf_admin = _make_worker_fixture(
            self.root / 'vm-linux-root', self.target,
            guest_os_family='linux', guest_elevation_authorized=True,
        )
        lab_admin = LabTools(wf_admin.profile)
        try:
            run2 = uuid.uuid4().hex
            g_admin = self.mgr.issue_lab_full_grant(
                run_id=run2, target_sha256=self.target_sha,
                guest_identity=wf_admin.guest_identity,
                reason='In-guest root-capable fixture test',
                consent_acknowledged=True, gesture_source='explicit_gui_operator_gesture',
            )
            p_elev = lab_admin.execute_guest_privileged(
                _fake_ctx(run2, self.target_sha, 'guest/elev-ok', wf_admin.store.machine_id),
                GUEST_OP_COMMAND_EXEC,
                {'shell': 'sh', 'command': 'id', 'working_dir': '/tmp', 'timeout_seconds': 10, 'use_guest_elevation': True},
                grant_manager=self.mgr, grant_id=g_admin['grant_id'], guest_identity=wf_admin.guest_identity,
            )
            self.assertTrue(p_elev['body']['result']['guest_elevation_used'])
        finally:
            lab_admin.close()
            wf_admin.shutdown()

    def test_negative_adversarial_worker_and_transport_boundaries(self):
        """Rejects swapped VM, forged/missing token, run_id swap, replay after restart, hypervisor escape, stale epoch, alternate adapters."""
        wf_a = _make_worker_fixture(self.root / 'vm-a', self.target, guest_os_family='windows')
        wf_b = _make_worker_fixture(self.root / 'vm-b', self.target, guest_os_family='windows')
        lab_a = LabTools(wf_a.profile)
        lab_b = LabTools(wf_b.profile)
        try:
            grant_a = self.mgr.issue_lab_full_grant(
                run_id=self.run_id, target_sha256=self.target_sha,
                guest_identity=wf_a.guest_identity,
                reason='Scoped strictly to Guest A',
                consent_acknowledged=True, gesture_source='explicit_gui_operator_gesture',
                run_lifecycle_fence=1,
            )
            token_a = self.mgr.export_worker_grant_token(grant_a['grant_id'], lab_a.transport.key)

            # 1) Cross-guest attack: use Guest A grant on Guest B (client & Worker both reject!)
            with self.assertRaises(PrivilegeDenied) as cm:
                lab_b.execute_guest_privileged(
                    _fake_ctx(self.run_id, self.target_sha, 'guest/cross', wf_b.store.machine_id),
                    GUEST_OP_FILE_LIST, {'path': r'C:\Work', 'use_guest_elevation': False},
                    grant_manager=self.mgr, grant_id=grant_a['grant_id'], guest_identity=wf_b.guest_identity,
                )
            self.assertEqual(cm.exception.code, 'guest_identity_mismatch')

            # Even bypassing client and calling Worker B RPC directly with Guest A's token MUST fail!
            ctx_b = _fake_ctx(self.run_id, self.target_sha, 'guest/direct-b', wf_b.store.machine_id)
            lab_b.bind(ctx_b.master)
            from rea_operations import Invocation
            bad_doc = lab_b.document(
                ctx_b.master, 'guest/direct-b',
                Invocation(GUEST_OP_FILE_LIST, {'path': r'C:\Work', 'use_guest_elevation': False, 'grant_token': token_a}, machine=wf_b.store.machine_id),
            )
            with self.assertRaises(RecoveryRequired):
                lab_b._call('submit', document=bad_doc)

            # 2) Label-only spoofing: same display_label as Guest A but swapped machine_id MUST fail!
            spoofed_identity = dict(wf_a.guest_identity, machine_id=wf_b.store.machine_id)
            with self.assertRaises(PrivilegeDenied) as cm2:
                self.mgr.verify_lab_full_grant(
                    grant_a['grant_id'], run_id=self.run_id, target_sha256=self.target_sha,
                    guest_identity=spoofed_identity,
                )
            self.assertEqual(cm2.exception.code, 'guest_identity_mismatch')

            # 3) Run ID swap & target SHA-256 swap
            with self.assertRaises(PrivilegeDenied) as cm3:
                self.mgr.verify_lab_full_grant(
                    grant_a['grant_id'], run_id=uuid.uuid4().hex, target_sha256=self.target_sha,
                    guest_identity=wf_a.guest_identity,
                )
            self.assertEqual(cm3.exception.code, 'run_id_mismatch')

            with self.assertRaises(PrivilegeDenied) as cm4:
                self.mgr.verify_lab_full_grant(
                    grant_a['grant_id'], run_id=self.run_id, target_sha256='0' * 64,
                    guest_identity=wf_a.guest_identity,
                )
            self.assertEqual(cm4.exception.code, 'target_sha256_mismatch')

            # 4) Resume/restart lifecycle fence bump & fresh process boot nonce MUST require renewed auth!
            with self.assertRaises(PrivilegeDenied) as cm5:
                self.mgr.verify_lab_full_grant(
                    grant_a['grant_id'], run_id=self.run_id, target_sha256=self.target_sha,
                    guest_identity=wf_a.guest_identity, run_lifecycle_fence=2,
                )
            self.assertEqual(cm5.exception.code, 'lifecycle_fence_mismatch')

            restarted_mgr = PrivilegeGrantManager(self.root / 'audit.sqlite', process_boot_nonce=secrets.token_hex(16))
            try:
                # Historical audit persisted, but LIVE privilege is OFF!
                self.assertIsNone(restarted_mgr.active_grant(GRANT_TYPE_LAB_FULL, self.run_id))
                self.assertGreaterEqual(len(restarted_mgr.read_audit_events(run_id=self.run_id)), 1)
                with self.assertRaises(PrivilegeDenied) as cm_r:
                    restarted_mgr.verify_lab_full_grant(
                        grant_a['grant_id'], run_id=self.run_id, target_sha256=self.target_sha,
                        guest_identity=wf_a.guest_identity,
                    )
                self.assertEqual(cm_r.exception.code, 'restart_requires_renewal')
            finally:
                restarted_mgr.close()

            # 5) Hypervisor & Kubuntu host escape attempts MUST fail closed!
            for bad_cmd in (
                'qm destroy 114',
                'curl -k https://proxmox/api2/json/nodes/pve/qemu/114/status/stop',
                'cat /etc/pve/qemu-server/114.conf',
                'rm -rf /home/poyrazhkc/.local/share/rehkc',
                'cat /home/poyrazhkc/.codex/auth.json',
            ):
                with self.assertRaises(PrivilegeDenied):
                    lab_a.execute_guest_privileged(
                        _fake_ctx(self.run_id, self.target_sha, 'guest/esc-' + uuid.uuid4().hex[:6], wf_a.store.machine_id),
                        GUEST_OP_COMMAND_EXEC,
                        {'shell': 'sh', 'command': bad_cmd, 'working_dir': '', 'timeout_seconds': 5, 'use_guest_elevation': False},
                        grant_manager=self.mgr, grant_id=grant_a['grant_id'], guest_identity=wf_a.guest_identity,
                    )

            # ProxmoxLabProvider itself MUST still refuse every mutating/hypervisor endpoint!
            for method, path in (
                ('POST', '/nodes/pve/qemu/114/status/stop'),
                ('DELETE', '/nodes/pve/qemu/114'),
                ('POST', '/nodes/pve/qemu/114/snapshot'),
                ('PUT', '/nodes/pve/qemu/114/config'),
            ):
                with self.assertRaises(HypervisorProtocolError):
                    ProxmoxLabProvider._validate_readonly_request(method, path)

            # 6) Alternate adapter route (local static AgentTools / Ghidra / radare) MUST refuse lab.guest.* & self_dev.*
            for op_name in ('lab.guest.command_exec', 'self_dev.command_exec'):
                with self.assertRaises(PermissionError):
                    validate_action({'operation': op_name, 'command': 'id'})

            # 7) Unsupported transports fail closed
            for bad_transport in ('proxmox_qga_passive', 'proxmox_api_only', 'unauthenticated_ssh', 'local_host'):
                sup = assess_lab_transport_support(bad_transport, worker_authenticated=True)
                self.assertFalse(sup['supported'])
                self.assertEqual(sup['status'], 'blocked_unsupported_transport')
            self.assertFalse(assess_lab_transport_support('worker_hmac_rpc', worker_authenticated=False)['supported'])

            # 8) Prompt injection / model auto-grant / profile load / fallback auto-grant MUST fail!
            for bad_src in ('model_request', 'profile_load', 'api_auto', 'model_switch', 'copied_config', 'fallback', 'restored_run', 'prompt_injection'):
                with self.assertRaises(PrivilegeDenied) as cm_auto:
                    self.mgr.issue_lab_full_grant(
                        run_id=self.run_id, target_sha256=self.target_sha,
                        guest_identity=wf_a.guest_identity, reason='injected auto grant',
                        consent_acknowledged=True, gesture_source=bad_src,
                    )
                self.assertEqual(cm_auto.exception.code, 'auto_grant_forbidden')

            with self.assertRaises(PrivilegeDenied) as cm_actor:
                self.mgr.issue_lab_full_grant(
                    run_id=self.run_id, target_sha256=self.target_sha,
                    guest_identity=wf_a.guest_identity, reason='assistant self grant',
                    consent_acknowledged=True, gesture_source='explicit_gui_operator_gesture',
                    actor='assistant-engineer',
                )
            self.assertEqual(cm_actor.exception.code, 'non_operator_actor')

            # 9) Stale epoch replay on Worker after revocation + re-issue
            old_token = token_a
            self.mgr.revoke_grant(grant_a['grant_id'], reason='operator_test_revoke')
            ctx_rev = _fake_ctx(self.run_id, self.target_sha, 'guest/after-rev', wf_a.store.machine_id)
            lab_a.bind(ctx_rev.master)
            lab_a.revoke_guest_privilege(grant_a['grant_id'], min_epoch=2)
            # Direct Worker submit with revoked old_token MUST fail!
            stale_doc = lab_a.document(
                ctx_rev.master, 'guest/stale-replay',
                Invocation(GUEST_OP_FILE_LIST, {'path': r'C:\Work', 'use_guest_elevation': False, 'grant_token': old_token}, machine=wf_a.store.machine_id),
            )
            with self.assertRaises(RecoveryRequired):
                lab_a._call('submit', document=stale_doc)
        finally:
            lab_a.close()
            lab_b.close()
            wf_a.shutdown()
            wf_b.shutdown()

    def test_race_revocation_cancels_queued_and_signals_inflight_with_transparent_status(self):
        """Immediate revocation blocks new work, cancels queued Worker op, signals in-flight op, never fakes rollback."""
        wf = _make_worker_fixture(
            self.root / 'vm-revoke', self.target,
            guest_os_family='linux', command_delay_seconds=1.2, workers=1,
        )
        lab = LabTools(wf.profile)
        try:
            grant = self.mgr.issue_lab_full_grant(
                run_id=self.run_id, target_sha256=self.target_sha,
                guest_identity=wf.guest_identity, reason='Revocation race test',
                consent_acknowledged=True, gesture_source='explicit_gui_operator_gesture',
            )
            token = self.mgr.export_worker_grant_token(
                grant['grant_id'], lab.transport.key,
                worker_session=lab.capabilities['runtime']['session'],
            )
            ctx1 = _fake_ctx(self.run_id, self.target_sha, 'guest/inflight-1', wf.store.machine_id)
            lab.bind(ctx1.master)

            from rea_operations import Invocation
            doc1 = lab.document(
                ctx1.master, 'guest/inflight-1',
                Invocation(GUEST_OP_COMMAND_EXEC, {
                    'shell': 'sh', 'command': 'sleep 5', 'working_dir': '/tmp',
                    'timeout_seconds': 10, 'use_guest_elevation': False, 'grant_token': token,
                }, machine=wf.store.machine_id),
            )
            doc2 = lab.document(
                ctx1.master, 'guest/queued-2',
                Invocation(GUEST_OP_COMMAND_EXEC, {
                    'shell': 'sh', 'command': 'echo should_not_run', 'working_dir': '/tmp',
                    'timeout_seconds': 10, 'use_guest_elevation': False, 'grant_token': token,
                }, machine=wf.store.machine_id),
            )
            # Submit both (workers=1 => doc1 starts running, doc2 stays queued in 'accepted')
            lab._call('submit', document=doc1)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if lab._call('status', operation_id=doc1['operation_id'])['state'] == 'running':
                    break
                time.sleep(0.02)
            lab._call('submit', document=doc2)
            self.assertEqual(lab._call('status', operation_id=doc2['operation_id'])['state'], 'accepted')

            # Register worker revocation callback on manager & revoke immediately!
            self.mgr.register_inflight(
                grant['grant_id'], doc1['operation_id'],
                lambda: lab.revoke_guest_privilege(grant['grant_id'], min_epoch=grant['approval_epoch'] + 1),
            )
            rev = self.mgr.revoke_grant(grant['grant_id'], reason='operator_emergency_stop')
            self.assertTrue(rev['revoked'])
            self.assertTrue(rev['new_work_blocked'])
            self.assertFalse(rev['rollback_guaranteed'])
            self.assertIn('best_effort', rev['cancellation_semantics'])

            # Queued op doc2 MUST be cancelled (never executed)!
            self.assertEqual(lab._call('status', operation_id=doc2['operation_id'])['state'], 'cancelled')

            # In-flight op doc1 MUST finish quickly with transparent cancelled_best_effort=True!
            pkt1 = lab.wait(ctx1.master, doc1)
            self.assertTrue(pkt1['body']['result']['cancelled_best_effort'])
            self.assertFalse(pkt1['body']['result']['rollback_guaranteed'])

            # Subsequent new work MUST fail closed!
            with self.assertRaises(PrivilegeDenied) as cm_new:
                lab.execute_guest_privileged(
                    _fake_ctx(self.run_id, self.target_sha, 'guest/after-revoke', wf.store.machine_id),
                    GUEST_OP_FILE_LIST, {'path': '/tmp', 'use_guest_elevation': False},
                    grant_manager=self.mgr, grant_id=grant['grant_id'], guest_identity=wf.guest_identity,
                )
            self.assertEqual(cm_new.exception.code, 'grant_revoked')
        finally:
            lab.close()
            wf.shutdown()

    def test_adversarial_privilege_downgrade_aborted_run_stale_ui_and_lab_intervention_gate(self):
        """Worker without guest_full privilege rejects even valid token; aborted run & stale UI epoch fail closed; LabInterventionTools enforces grant."""
        # 1) Privilege downgrade: Worker client has ONLY ['user'] (no 'guest_full') -> MUST reject!
        wf_low = _make_worker_fixture(
            self.root / 'vm-downgrade', self.target,
            guest_os_family='linux', grant_guest_full_to_client=False,
        )
        lab_low = LabTools(wf_low.profile)
        try:
            g_low = self.mgr.issue_lab_full_grant(
                run_id=self.run_id, target_sha256=self.target_sha,
                guest_identity=wf_low.guest_identity, reason='Downgrade test',
                consent_acknowledged=True, gesture_source='explicit_gui_operator_gesture',
            )
            with self.assertRaises(RecoveryRequired):
                lab_low.execute_guest_privileged(
                    _fake_ctx(self.run_id, self.target_sha, 'guest/downgrade', wf_low.store.machine_id),
                    GUEST_OP_FILE_LIST, {'path': '/tmp', 'use_guest_elevation': False},
                    grant_manager=self.mgr, grant_id=g_low['grant_id'], guest_identity=wf_low.guest_identity,
                )
        finally:
            lab_low.close()
            wf_low.shutdown()

        # 2) Aborted/cancelled/completed run immediately invalidates live grant!
        wf_ok = _make_worker_fixture(self.root / 'vm-abort', self.target, guest_os_family='windows')
        try:
            run_ab = uuid.uuid4().hex
            g_ab = self.mgr.issue_lab_full_grant(
                run_id=run_ab, target_sha256=self.target_sha,
                guest_identity=wf_ok.guest_identity, reason='Abort lifecycle test',
                consent_acknowledged=True, gesture_source='explicit_gui_operator_gesture',
            )
            with self.assertRaises(PrivilegeDenied) as cm_ab:
                self.mgr.verify_lab_full_grant(
                    g_ab['grant_id'], run_id=run_ab, target_sha256=self.target_sha,
                    guest_identity=wf_ok.guest_identity, run_state='aborted',
                )
            self.assertEqual(cm_ab.exception.code, 'run_not_active')
            # Grant is now revoked even if caller retries with run_state='active'!
            with self.assertRaises(PrivilegeDenied) as cm_ab2:
                self.mgr.verify_lab_full_grant(
                    g_ab['grant_id'], run_id=run_ab, target_sha256=self.target_sha,
                    guest_identity=wf_ok.guest_identity, run_state='active',
                )
            self.assertEqual(cm_ab2.exception.code, 'grant_revoked')

            # 3) Stale UI: grant1 superseded by grant2 -> grant1 & old epoch rejected!
            run_st = uuid.uuid4().hex
            g1 = self.mgr.issue_lab_full_grant(
                run_id=run_st, target_sha256=self.target_sha,
                guest_identity=wf_ok.guest_identity, reason='Epoch 1 grant',
                consent_acknowledged=True, gesture_source='explicit_gui_operator_gesture',
            )
            g2 = self.mgr.issue_lab_full_grant(
                run_id=run_st, target_sha256=self.target_sha,
                guest_identity=wf_ok.guest_identity, reason='Epoch 2 renewed grant',
                consent_acknowledged=True, gesture_source='explicit_gui_operator_gesture',
            )
            self.assertGreater(g2['approval_epoch'], g1['approval_epoch'])
            with self.assertRaises(PrivilegeDenied):
                self.mgr.verify_lab_full_grant(
                    g1['grant_id'], run_id=run_st, target_sha256=self.target_sha,
                    guest_identity=wf_ok.guest_identity,
                )
            with self.assertRaises(PrivilegeDenied) as cm_ep:
                self.mgr.verify_lab_full_grant(
                    g2['grant_id'], run_id=run_st, target_sha256=self.target_sha,
                    guest_identity=wf_ok.guest_identity, approval_epoch=g1['approval_epoch'],
                )
            self.assertEqual(cm_ep.exception.code, 'stale_epoch')

            # 4) LabInterventionTools.execute enforces attached PrivilegeGrantManager BEFORE any SSH call!
            ssh_called = {'n': 0}

            class _BoomSsh:
                def invoke(self, *a, **kw):
                    ssh_called['n'] += 1
                    raise AssertionError('SSH must NEVER be invoked when privilege grant is denied!')

            binding = {
                'lab_id': wf_ok.guest_identity['lab_id'],
                'enrollment_sha256': wf_ok.guest_identity['enrollment_sha256'],
                'worker': {
                    'worker_id': wf_ok.guest_identity['worker_id'],
                    'machine_id': wf_ok.guest_identity['machine_id'],
                    'manifest_sha256': wf_ok.guest_identity['worker_manifest_sha256'],
                    'os': 'Windows',
                    'architecture': 'AMD64',
                },
            }
            base_tools = SimpleNamespace(
                ida=None, analysis_allowlist=frozenset(), capabilities={'operations': {}},
                worker_identity={'worker_id': wf_ok.guest_identity['worker_id'], 'machine_id': wf_ok.guest_identity['machine_id']},
                static_context={'machine_id': wf_ok.guest_identity['machine_id']},
                engine='lab-worker:fixture',
            )
            self.mgr.revoke_grant(g2['grant_id'], reason='revoke before ssh dispatch')
            lit = LabInterventionTools(
                None, binding, base_tools, ssh_transport=_BoomSsh(),
                guest_os_context={'family': 'windows', 'trusted': True, 'os': 'Windows', 'architecture': 'AMD64', 'arch_canonical': 'x64'},
                privilege_manager=self.mgr, privilege_grant_id=g2['grant_id'],
                guest_identity=wf_ok.guest_identity,
            )
            ctx_lit = _fake_ctx(run_st, self.target_sha, 'stage-000/lab_terminal_exec', wf_ok.guest_identity['machine_id'])
            ctx_lit.master.coordinator.run_id = run_st
            with self.assertRaises(PrivilegeDenied) as cm_lit:
                lit.execute(ctx_lit, {
                    'operation': 'lab_terminal_exec', 'interpreter': 'powershell',
                    'input_text': 'whoami', 'working_dir': '', 'timeout_seconds': 5,
                })
            self.assertEqual(cm_lit.exception.code, 'grant_revoked')
            self.assertEqual(ssh_called['n'], 0)
        finally:
            wf_ok.shutdown()


class Stage6CSelfDevelopmentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='ankare-s6c-selfdev-')
        self.root = Path(self.tmp.name)
        self.target = self.root / 'sample.elf'
        self.target.write_bytes(b'\x7fELF' + b'\x00' * 128)
        self.target_sha = digest_file(self.target)
        self.run_id = uuid.uuid4().hex
        self.isolated_ws = self.root / 'isolated-ankare-copy'
        self.isolated_ws.mkdir(mode=0o700)
        (self.isolated_ws / 'hello.py').write_text('def add(a, b):\n    return a + b\n', encoding='utf-8')
        self.fake_main = self.root / 'protected-main-checkout'
        self.fake_main.mkdir(mode=0o700)
        (self.fake_main / 'main_file.py').write_text('MAIN = True\n', encoding='utf-8')
        self.mgr = PrivilegeGrantManager(self.root / 'audit.sqlite')
        self.executor = SelfDevExecutor(self.mgr, protected_main_roots=(str(self.fake_main),))

    def tearDown(self):
        self.mgr.close()
        self.tmp.cleanup()

    def test_positive_isolated_edits_and_real_bubblewrap_sandbox_isolation(self):
        """Real OS-level bubblewrap runs build/test in isolated copy while hiding host secrets, main repo & stable REHKC."""
        cap = probe_os_sandbox_capability()
        self.assertTrue(cap['available'], f'Expected bubblewrap on host: {cap}')
        self.assertEqual(cap['engine'], 'bubblewrap')
        self.assertEqual(cap['mode'], 'full_os_sandbox')

        # Default OFF: cannot edit or run commands before grant!
        with self.assertRaises(PrivilegeDenied) as cm0:
            self.executor.write_file(
                None, run_id=self.run_id, target_sha256=self.target_sha,
                workspace_root=self.isolated_ws, rel_path='hello.py', content='x = 1\n',
            )
        self.assertEqual(cm0.exception.code, 'default_off')

        # Operator explicitly grants AnkaRe'yi Geliştirme Yetkisi
        grant = self.mgr.issue_self_dev_grant(
            run_id=self.run_id, target_sha256=self.target_sha,
            workspace_root=self.isolated_ws, workspace_kind='isolated_dev_copy',
            reason='Operator approved isolated self-dev feature & test run',
            consent_acknowledged=True, gesture_source='explicit_gui_operator_gesture',
            protected_main_roots=(str(self.fake_main),),
        )
        self.assertEqual(grant['enforcement_mode'], 'full_os_sandbox')
        self.assertFalse(grant['promotion_authorized'])

        # Actual file edit inside isolated copy
        wres = self.executor.write_file(
            grant['grant_id'], run_id=self.run_id, target_sha256=self.target_sha,
            workspace_root=self.isolated_ws, rel_path='hello.py',
            content='def add(a, b):\n    return a + b + 1\n',
        )
        self.assertFalse(wres['promotion_performed'])
        self.assertIn('return a + b + 1', (self.isolated_ws / 'hello.py').read_text(encoding='utf-8'))

        # Run real Python test INSIDE bubblewrap sandbox AND probe host/env/RO containment!
        os.environ['ANKARE_TEST_SECRET_ENV'] = 'SHOULD_NOT_LEAK_INTO_BWRAP'
        try:
            probe_script = (
                "import os, pathlib, sys; "
                "import hello; assert hello.add(2, 3) == 6; "
                "assert os.environ.get('ANKARE_TEST_SECRET_ENV') is None; "
                "assert not pathlib.Path('/home/poyrazhkc/.codex').exists(); "
                "assert not pathlib.Path('/home/poyrazhkc/.local/share/rehkc').exists(); "
                f"assert not pathlib.Path({str(self.fake_main)!r}).exists(); "
                "pathlib.Path('/workspace/sandbox_wrote.txt').write_text('ok'); "
                "print('SANDBOX_VERIFIED_OK')"
            )
            cmd_res = self.executor.run_sandboxed_command(
                grant['grant_id'], run_id=self.run_id, target_sha256=self.target_sha,
                workspace_root=self.isolated_ws,
                argv=['/usr/bin/python3', '-c', probe_script],
                timeout_seconds=15,
            )
        finally:
            os.environ.pop('ANKARE_TEST_SECRET_ENV', None)

        self.assertEqual(cmd_res['exit_code'], 0, cmd_res['stderr'])
        self.assertTrue(cmd_res['sandbox_enforced'])
        self.assertIn('SANDBOX_VERIFIED_OK', cmd_res['stdout'])
        self.assertEqual((self.isolated_ws / 'sandbox_wrote.txt').read_text(), 'ok')
        # Protected main checkout completely untouched
        self.assertEqual((self.fake_main / 'main_file.py').read_text(), 'MAIN = True\n')

        # Turning on AnkaRe'yi Geliştirme Yetkisi MUST NOT authorize promotion/merge/install/commit/push!
        for action_name in ('merge_to_main', 'install_stable', 'git_push', 'publish_release', 'modify_service'):
            with self.assertRaises(PrivilegeDenied):
                self.executor.attempt_promotion(
                    grant['grant_id'], run_id=self.run_id, target_sha256=self.target_sha,
                    destination_root=self.fake_main, promotion_action=action_name,
                )

        # Even with a separate promotion approval, stable REHKC & archives are ALWAYS hard-forbidden!
        sep_approval = {
            'schema': PROMOTION_APPROVAL_SCHEMA,
            'actor': 'operator',
            'explicit_separate_promotion_approved': True,
            'run_id': self.run_id,
            'grant_id': grant['grant_id'],
        }
        with self.assertRaises(PrivilegeDenied) as cm_stable:
            self.executor.attempt_promotion(
                grant['grant_id'], run_id=self.run_id, target_sha256=self.target_sha,
                destination_root=Path.home() / '.local/share/rehkc/current',
                promotion_action='merge_to_main', separate_promotion_approval=sep_approval,
            )
        self.assertEqual(cm_stable.exception.code, 'protected_target_forbidden')

    def test_negative_escapes_symlinks_hardlinks_inode_swap_and_no_os_sandbox_fail_closed(self):
        """Rejects forbidden workspaces, path traversal, symlinks, hardlinks, inode swap, host commands & missing OS sandbox."""
        # 1) Forbidden workspaces rejected at issuance
        for bad_ws in (
            self.fake_main,
            Path('/etc'),
            Path.home(),
            Path(DEFAULT_PROTECTED_MAIN_ROOTS[0]),
        ):
            if bad_ws.exists():
                with self.assertRaises(PrivilegeDenied):
                    validate_isolated_dev_workspace(bad_ws, protected_main_roots=(str(self.fake_main),))

        # Archive directory name pattern rejected
        fake_archive = self.root / 'ankare-product-stage6b-fake'
        fake_archive.mkdir()
        with self.assertRaises(PrivilegeDenied):
            validate_isolated_dev_workspace(fake_archive)

        # 2) Valid grant -> test symlink, hardlink, traversal, .git/hooks, forbidden commands
        grant = self.mgr.issue_self_dev_grant(
            run_id=self.run_id, target_sha256=self.target_sha,
            workspace_root=self.isolated_ws, workspace_kind='isolated_dev_copy',
            reason='Adversarial escape tests', consent_acknowledged=True,
            gesture_source='explicit_gui_operator_gesture',
            protected_main_roots=(str(self.fake_main),),
        )
        # Traversal & absolute paths & .git/hooks
        for bad_rel in ('../protected-main-checkout/main_file.py', '/etc/passwd', '.git/hooks/post-checkout', '.git/config'):
            with self.assertRaises(PrivilegeDenied):
                self.executor.write_file(
                    grant['grant_id'], run_id=self.run_id, target_sha256=self.target_sha,
                    workspace_root=self.isolated_ws, rel_path=bad_rel, content='evil',
                )

        # Symlink inside workspace pointing outside
        outside = self.root / 'outside.txt'
        outside.write_text('ORIGINAL_OUTSIDE', encoding='utf-8')
        sym = self.isolated_ws / 'evil_link.py'
        sym.symlink_to(outside)
        with self.assertRaises(PrivilegeDenied):
            self.executor.write_file(
                grant['grant_id'], run_id=self.run_id, target_sha256=self.target_sha,
                workspace_root=self.isolated_ws, rel_path='evil_link.py', content='HACKED',
            )
        self.assertEqual(outside.read_text(), 'ORIGINAL_OUTSIDE')

        # Hardlink inside workspace
        hl = self.isolated_ws / 'evil_hardlink.py'
        os.link(outside, hl)
        with self.assertRaises(PrivilegeDenied):
            self.executor.write_file(
                grant['grant_id'], run_id=self.run_id, target_sha256=self.target_sha,
                workspace_root=self.isolated_ws, rel_path='evil_hardlink.py', content='HACKED',
            )
        self.assertEqual(outside.read_text(), 'ORIGINAL_OUTSIDE')

        # Forbidden host elevation / git push / network commands
        for bad_argv in (['sudo', 'id'], ['pkexec', 'id'], ['git', 'push', 'origin', 'main'], ['git', 'commit', '-m', 'x'], ['qm', 'stop', '114']):
            with self.assertRaises(PrivilegeDenied):
                self.executor.run_sandboxed_command(
                    grant['grant_id'], run_id=self.run_id, target_sha256=self.target_sha,
                    workspace_root=self.isolated_ws, argv=bad_argv,
                )

        # Directory inode swap TOCTOU detection
        moved_away = self.root / 'moved-away'
        self.isolated_ws.rename(moved_away)
        self.isolated_ws.mkdir(mode=0o700)
        with self.assertRaises(PrivilegeDenied) as cm_swap:
            self.executor.write_file(
                grant['grant_id'], run_id=self.run_id, target_sha256=self.target_sha,
                workspace_root=self.isolated_ws, rel_path='x.py', content='x',
            )
        self.assertEqual(cm_swap.exception.code, 'workspace_swapped')

        # 3) Fail-closed when OS sandbox is unavailable!
        ws2 = self.root / 'isolated-ws-nosandbox'
        ws2.mkdir(mode=0o700)
        no_sb = probe_os_sandbox_capability(force_unavailable_reason='userns disabled by kernel policy')
        self.assertFalse(no_sb['available'])
        self.assertEqual(no_sb['mode'], 'limited_no_os_sandbox')
        exec_limited = SelfDevExecutor(self.mgr, sandbox_probe_override=no_sb)
        run2 = uuid.uuid4().hex
        g_lim = self.mgr.issue_self_dev_grant(
            run_id=run2, target_sha256=self.target_sha,
            workspace_root=ws2, workspace_kind='isolated_dev_copy',
            reason='Limited mode test', consent_acknowledged=True,
            gesture_source='explicit_gui_operator_gesture',
            os_sandbox_status=no_sb,
        )
        self.assertEqual(g_lim['enforcement_mode'], 'limited_no_os_sandbox')
        with self.assertRaises(PrivilegeDenied) as cm_nosb:
            exec_limited.run_sandboxed_command(
                g_lim['grant_id'], run_id=run2, target_sha256=self.target_sha,
                workspace_root=ws2, argv=['/bin/echo', 'must_fail_closed'],
            )
        self.assertEqual(cm_nosb.exception.code, 'os_sandbox_unavailable')

    def test_inflight_bwrap_revocation_kills_process_and_reports_honest_status(self):
        """Revoking AnkaRe'yi Geliştirme Yetkisi mid-command kills bwrap process group & blocks subsequent calls."""
        grant = self.mgr.issue_self_dev_grant(
            run_id=self.run_id, target_sha256=self.target_sha,
            workspace_root=self.isolated_ws, workspace_kind='isolated_dev_copy',
            reason='Revocation mid-command test', consent_acknowledged=True,
            gesture_source='explicit_gui_operator_gesture',
            protected_main_roots=(str(self.fake_main),),
        )
        holder = {}

        def _run():
            holder['res'] = self.executor.run_sandboxed_command(
                grant['grant_id'], run_id=self.run_id, target_sha256=self.target_sha,
                workspace_root=self.isolated_ws,
                argv=['/usr/bin/python3', '-c', 'import time; time.sleep(10)'],
                timeout_seconds=15,
            )

        t = threading.Thread(target=_run)
        t.start()
        time.sleep(0.35)
        rev = self.mgr.revoke_grant(grant['grant_id'], reason='operator_stop_self_dev')
        t.join(timeout=5)
        self.assertTrue(rev['revoked'])
        self.assertFalse(rev['rollback_guaranteed'])
        self.assertTrue(holder['res']['cancelled_by_revocation'])
        # Subsequent command MUST fail closed
        with self.assertRaises(PrivilegeDenied) as cm:
            self.executor.run_sandboxed_command(
                grant['grant_id'], run_id=self.run_id, target_sha256=self.target_sha,
                workspace_root=self.isolated_ws, argv=['/bin/true'],
            )
        self.assertEqual(cm.exception.code, 'grant_revoked')

    def test_four_independent_combinations_cross_grant_bleed_and_stage6a_intact(self):
        """All 4 combinations (neither, lab_only, self_dev_only, both) stay strictly independent; Stage 6A intact when OFF."""
        guest_id = build_immutable_guest_identity(
            lab_id=uuid.uuid4().hex, enrollment_sha256='a' * 64,
            worker_id=uuid.uuid4().hex, machine_id=uuid.uuid4().hex,
            worker_manifest_sha256='b' * 64, guest_os_family='linux',
            transport_kind='worker_hmac_rpc',
        )
        # 1) Neither
        self.assertEqual(self.mgr.status_matrix(self.run_id)['combination'], 'neither')

        # 2) LAB only -> self-dev remains OFF and LAB grant cannot authorize self-dev!
        g_lab = self.mgr.issue_lab_full_grant(
            run_id=self.run_id, target_sha256=self.target_sha, guest_identity=guest_id,
            reason='LAB only test', consent_acknowledged=True, gesture_source='explicit_gui_operator_gesture',
        )
        self.assertEqual(self.mgr.status_matrix(self.run_id)['combination'], 'lab_only')
        with self.assertRaises(PrivilegeDenied) as cm_bleed1:
            self.executor.write_file(
                g_lab['grant_id'], run_id=self.run_id, target_sha256=self.target_sha,
                workspace_root=self.isolated_ws, rel_path='hello.py', content='bleed',
            )
        self.assertEqual(cm_bleed1.exception.code, 'cross_grant_bleed')

        # 3) Both -> independent scopes; revoking LAB keeps self-dev active!
        g_dev = self.mgr.issue_self_dev_grant(
            run_id=self.run_id, target_sha256=self.target_sha,
            workspace_root=self.isolated_ws, workspace_kind='isolated_dev_copy',
            reason='Both test', consent_acknowledged=True, gesture_source='explicit_gui_operator_gesture',
            protected_main_roots=(str(self.fake_main),),
        )
        self.assertEqual(self.mgr.status_matrix(self.run_id)['combination'], 'both')
        # Self-dev grant cannot authorize LAB!
        with self.assertRaises(PrivilegeDenied) as cm_bleed2:
            self.mgr.verify_lab_full_grant(
                g_dev['grant_id'], run_id=self.run_id, target_sha256=self.target_sha,
                guest_identity=guest_id,
            )
        self.assertEqual(cm_bleed2.exception.code, 'cross_grant_bleed')

        # 4) Revoke LAB -> self_dev_only (self-dev still works!)
        self.mgr.revoke_grant(g_lab['grant_id'], reason='revoke lab only')
        self.assertEqual(self.mgr.status_matrix(self.run_id)['combination'], 'self_dev_only')
        self.assertIsNotNone(self.mgr.verify_self_dev_grant(
            g_dev['grant_id'], run_id=self.run_id, target_sha256=self.target_sha, workspace_root=self.isolated_ws,
        ))
        self.mgr.revoke_grant(g_dev['grant_id'], reason='revoke self-dev')
        self.assertEqual(self.mgr.status_matrix(self.run_id)['combination'], 'neither')

        # 5) Yardımcı Mühendis dev request NEVER self-approves!
        req = self.mgr.record_engineer_dev_request(
            run_id=self.run_id, target_sha256=self.target_sha,
            proposed_feature_or_fix='Add ELF section entropy helper',
            reason='Needed for packed binary triage',
            intended_workspace=str(self.isolated_ws),
            proposed_files=['app/rea_analysis.py'],
            scope_summary='Single pure helper function + unit test',
        )
        self.assertFalse(req['self_approved'])
        self.assertFalse(req['auto_grant_enabled'])
        self.assertIsNone(self.mgr.active_grant(GRANT_TYPE_SELF_DEV, self.run_id))

        # 6) Stage 6A bounded scratch code-edit remains 100% intact when self-dev grant is OFF!
        ext_src = self.root / 'stage6a-src'
        ext_scr = self.root / 'stage6a-scratch'
        ext_src.mkdir(mode=0o700)
        (ext_src / 'calc.py').write_text('def f(x):\n    return x + 1\n', encoding='utf-8')
        cfg = build_source_edit_config(ext_src, ['calc.py'], ext_scr, project_kind=PROJECT_KIND_EXTERNAL, allow_promotion=False)
        stage_isolated_scratch(cfg)
        patch = {
            'rel_path': 'calc.py',
            'expected_base_sha256': cfg['pinned_file_hashes']['calc.py'],
            'hunks': [{'expected_original': 'return x + 1', 'replacement': 'return x + 2', 'rationale': 'Stage 6A check'}],
        }
        prev = preview_patch_proposal(cfg, patch)
        self.assertTrue(prev['admissible'])
        applied = apply_patch_to_isolated_scratch(cfg, patch, backup_dir=self.root / 's6a-bak', backup_tag='t1')
        self.assertFalse(applied['live_source_modified'])
        # Promotion stays OFF by default in Stage 6A
        with self.assertRaises(RecoveryRequired):
            promote_scratch_file_to_source(
                cfg, 'calc.py', expected_scratch_sha256=applied['after_sha256'],
                backup_dir=self.root / 's6a-bak', backup_tag='p1',
            )


class Stage6CGuiPanelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
        from PyQt5.QtWidgets import QApplication
        cls.app = QApplication.instance() or QApplication(['test_stage6c'])

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='ankare-s6c-gui-')
        self.root = Path(self.tmp.name)
        self.target = self.root / 'sample.elf'
        self.target.write_bytes(b'\x7fELF' + b'\x00' * 128)
        self.target_sha = digest_file(self.target)
        self.isolated_ws = self.root / 'isolated-dev'
        self.isolated_ws.mkdir(mode=0o700)
        self.fake_main = self.root / 'orig-main'
        self.fake_main.mkdir(mode=0o700)

    def tearDown(self):
        self.tmp.cleanup()

    def test_gui_privilege_panel_defaults_consent_independence_revocation_reopen_and_model_switch(self):
        from rehkc_privilege_panel import PrivilegeGrantsPanel

        confirm_decisions = {'allow': True}

        def _confirm(kind, ctx):
            return {
                'confirmed': confirm_decisions['allow'],
                'consent_acknowledged': confirm_decisions['allow'],
                'reason': f'Operator GUI confirmed {kind}',
            }

        panel = PrivilegeGrantsPanel(
            audit_db_path=self.root / 'gui-audit.sqlite',
            protected_main_roots=(str(self.fake_main),),
            confirm_callback=_confirm,
        )
        try:
            # 1) Default OFF & disabled when no target/LAB/workspace selected
            self.assertFalse(panel.lab_full_checkbox.isChecked())
            self.assertFalse(panel.self_dev_checkbox.isChecked())
            self.assertFalse(panel.lab_full_checkbox.isEnabled())
            self.assertFalse(panel.self_dev_checkbox.isEnabled())
            self.assertEqual(panel.lab_full_checkbox.text(), "Seçili LAB'da Tam Yetki")
            self.assertEqual(panel.self_dev_checkbox.text(), "AnkaRe'yi Geliştirme Yetkisi")

            # Bind target + active run + valid LAB
            run_id = uuid.uuid4().hex
            panel.set_task_context(run_id=run_id, target_sha256=self.target_sha, run_state='active')
            selection = {
                'profile': str(self.root / 'lab.json'),
                'binding': {
                    'lab_id': uuid.uuid4().hex,
                    'enrollment_sha256': 'c' * 64,
                    'worker': {
                        'worker_id': uuid.uuid4().hex,
                        'machine_id': uuid.uuid4().hex,
                        'manifest_sha256': 'd' * 64,
                        'os': 'Windows',
                        'architecture': 'AMD64',
                        'operations': [],
                        'operations_sha256': 'e' * 64,
                    },
                },
            }
            panel.set_lab_context(selection, guest_os={'family': 'windows', 'trusted': True})
            self.assertTrue(panel.lab_full_checkbox.isEnabled())
            self.assertFalse(panel.lab_full_checkbox.isChecked())

            # Rejected forbidden workspace (original main) keeps self-dev disabled!
            panel.self_dev_workspace_edit.setText(str(self.fake_main))
            self.assertFalse(panel.self_dev_checkbox.isEnabled())
            self.assertIn('ENGELLİ', panel.self_dev_scope_label.text())

            # Valid isolated workspace enables self-dev checkbox (still OFF!)
            panel.self_dev_workspace_edit.setText(str(self.isolated_ws))
            self.assertTrue(panel.self_dev_checkbox.isEnabled())
            self.assertFalse(panel.self_dev_checkbox.isChecked())

            # Cancelled confirmation leaves checkbox OFF
            confirm_decisions['allow'] = False
            panel.lab_full_checkbox.setChecked(True)
            self.assertFalse(panel.lab_full_checkbox.isChecked())
            self.assertEqual(panel.status_summary()['combination'], 'neither')

            # Confirmed operator gesture enables LAB only
            confirm_decisions['allow'] = True
            panel.lab_full_checkbox.setChecked(True)
            self.assertTrue(panel.lab_full_checkbox.isChecked())
            self.assertFalse(panel.self_dev_checkbox.isChecked())
            self.assertEqual(panel.status_summary()['combination'], 'lab_only')

            # Yardımcı Mühendis dev request shows banner but NEVER flips self-dev checkbox!
            req = panel.manager.record_engineer_dev_request(
                run_id=run_id, target_sha256=self.target_sha,
                proposed_feature_or_fix='Add PE overlay analyzer',
                reason='Target contains appended overlay',
                intended_workspace=str(self.isolated_ws),
                proposed_files=['app/rea_analysis.py'],
                scope_summary='Isolated helper + tests',
            )
            panel.present_engineer_dev_request(req)
            self.assertFalse(panel.dev_request_container.isHidden())
            self.assertFalse(panel.self_dev_checkbox.isChecked())

            # Operator explicitly enables self-dev -> BOTH active independently
            panel.self_dev_checkbox.setChecked(True)
            self.assertTrue(panel.self_dev_checkbox.isChecked())
            self.assertEqual(panel.status_summary()['combination'], 'both')

            # Model switch MUST NOT change either grant!
            panel.on_model_switched()
            self.assertEqual(panel.status_summary()['combination'], 'both')

            # Clearing LAB revokes LAB grant ONLY; self-dev stays active!
            panel.set_lab_context(None)
            self.assertFalse(panel.lab_full_checkbox.isChecked())
            self.assertTrue(panel.self_dev_checkbox.isChecked())
            self.assertEqual(panel.status_summary()['combination'], 'self_dev_only')

            # One-step revocation disables self-dev
            panel.self_dev_revoke_button.click()
            self.assertFalse(panel.self_dev_checkbox.isChecked())
            self.assertEqual(panel.status_summary()['combination'], 'neither')

            # Reopen run: historical audit persists, BOTH live checkboxes remain OFF!
            panel.load_reopened_run(self.root / 'gui-audit.sqlite', run_id, target_sha256=self.target_sha, run_state='paused')
            self.assertFalse(panel.lab_full_checkbox.isChecked())
            self.assertFalse(panel.self_dev_checkbox.isChecked())
            self.assertGreaterEqual(len(panel._historical_audit_events), 4)
            self.assertIn('canlı yetkiler varsayılan KAPALI', panel.audit_status_label.text())
        finally:
            panel.close_resources()
            panel.close()

    def test_goal_dialog_wires_independent_privilege_panel_and_preserves_defaults(self):
        """GoalDialog mounts PrivilegeGrantsPanel with BOTH toggles default OFF, independent of model/cloud defaults."""
        from rehkc_goal_ui import GoalDialog

        old_cfg = os.environ.get('REHKC_CONFIG_DIR')
        old_data = os.environ.get('REHKC_DATA_DIR')
        os.environ['REHKC_CONFIG_DIR'] = str(self.root / 'cfg')
        os.environ['REHKC_DATA_DIR'] = str(self.root / 'data')
        try:
            dlg = GoalDialog(None, str(self.target), '', {})
            try:
                self.assertTrue(hasattr(dlg, 'privilege_panel'))
                pp = dlg.privilege_panel
                self.assertFalse(pp.lab_full_checkbox.isChecked())
                self.assertFalse(pp.self_dev_checkbox.isChecked())
                # Cloud consent & auto_fallback remain default OFF
                self.assertFalse(dlg.role_panel.auto_fallback.isChecked())
                self.assertFalse(any(dlg.role_panel._transfer_grants().values()))
                # Model switch does not turn on either privilege
                dlg.provider.setCurrentText('ollama')
                dlg.model.setText('some-other-model')
                self.assertFalse(pp.lab_full_checkbox.isChecked())
                self.assertFalse(pp.self_dev_checkbox.isChecked())
                # new() keeps both OFF
                dlg.new()
                self.assertFalse(pp.lab_full_checkbox.isChecked())
                self.assertFalse(pp.self_dev_checkbox.isChecked())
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
