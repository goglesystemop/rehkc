"""Comprehensive unit & integration tests for selected-LAB terminal, FS, and RE tools."""
import copy
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

os.environ['QT_QPA_PLATFORM'] = 'offscreen'
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))

from PyQt5.QtWidgets import QApplication

from rea_agent_tools import validate_action
from rea_decision_repair import DecisionRejected, validate_decision
from rea_durable_analysis import configuration_for, local_authority, registry_for
from rea_lab_ssh import ECHO
from rea_lab_tools import (
    ALL_CATALOG_TOOL_IDS,
    LAB_TOOL_OPERATIONS,
    MANIFEST_SCHEMA,
    RESPONSE_SCHEMA,
    VERSION,
    LabInterventionTools,
    SshLabToolTransport,
    assert_path_allowed,
    encode_operation,
    template_sha256,
    template_source,
    validate_lab_tool_action,
    validate_windows_literal_path,
)
from rea_llm_orchestration import LlmAnalysis, action_key
from rea_model_adapter import LocalModelAdapter
from rea_operations import Invocation, OperationRegistry, fingerprint
from rea_orchestrator import EvidenceStore
from rea_role_policy import LEGACY_SCHEMA, admit_native, validate_policy
from rea_run_coordinator import RunCoordinator
from rea_task_store import RecoveryRequired
from rehkc_goal_ui import GoalDialog
from rehkc_lab_ui import LabDialog
from rehkc_role_panel import RolePanel
from test_role_panel import entries


class FakeSshToolTransport:
    """In-memory deterministic LAB tool transport for offline unit/integration tests."""

    def __init__(self, *, fail_with=None, host_name='TEST-LAB-VM'):
        self.calls = []
        self.fail_with = fail_with
        self.host_name = host_name
        self.template_sha256 = template_sha256()
        self.files = {}

    def invoke(self, operation, operation_id, parameters, *, protected_paths=(), allowed_write_roots=(),
               catalog=None, resolved_executable=None, timeout=65, check=lambda: None):
        self.calls.append(dict(
            operation=operation, operation_id=operation_id, parameters=copy.deepcopy(parameters),
            protected_paths=list(protected_paths), allowed_write_roots=list(allowed_write_roots),
            catalog=catalog, resolved_executable=resolved_executable,
        ))
        if self.fail_with is not None:
            raise self.fail_with
        if operation == 'lab_tools_discover':
            data = {
                'tools': [
                    {'id': 'powershell', 'category': 'terminal', 'state': 'available',
                     'resolved_path': r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe', 'candidates': []},
                    {'id': 'strings', 'category': 'binary_analysis', 'state': 'available',
                     'resolved_path': r'C:\ProgramData\chocolatey\bin\strings.exe', 'candidates': []},
                    {'id': 'windbg', 'category': 'debugger', 'state': 'unavailable',
                     'resolved_path': None, 'candidates': []},
                ],
                'runtime_executed': False,
            }
        elif operation == 'lab_terminal_exec':
            out_text = 'LAB_OK:' + parameters['input_text'][:40]
            data = {
                'interpreter': parameters['interpreter'],
                'executable': r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe',
                'pid': 4242, 'working_dir': parameters['working_dir'],
                'started_utc': '2026-11-22T06:00:00Z', 'ended_utc': '2026-11-22T06:00:01Z',
                'elapsed_ms': 42, 'timed_out': False, 'exit_code': 0,
                'stdout': out_text, 'stdout_bytes': len(out_text), 'stdout_truncated': False,
                'stdout_sha256': hashlib.sha256(out_text.encode()).hexdigest(),
                'stderr': '', 'stderr_bytes': 0, 'stderr_truncated': False,
                'stderr_sha256': hashlib.sha256(b'').hexdigest(),
            }
        elif operation == 'lab_fs_write':
            raw = parameters['content'].encode('utf-8')
            sha = hashlib.sha256(raw).hexdigest()
            before = {'exists': False, 'type': 'absent', 'size_bytes': None, 'sha256': None, 'mtime_utc': None}
            after = {'exists': True, 'type': 'file', 'size_bytes': len(raw), 'sha256': sha, 'mtime_utc': '2026-11-22T06:00:01Z'}
            self.files[parameters['path'].lower()] = raw
            data = {'path': parameters['path'], 'bytes_written': len(raw), 'before': before, 'after': after}
        elif operation == 'lab_fs_read':
            raw = self.files.get(parameters['path'].lower(), b'hello')
            data = {'path': parameters['path'], 'encoding': parameters['encoding'], 'bytes_read': len(raw),
                    'file_size': len(raw), 'truncated': False,
                    'sha256': hashlib.sha256(raw).hexdigest(), 'content': raw.decode('utf-8')}
        elif operation == 'lab_fs_hash':
            raw = self.files.get(parameters['path'].lower(), b'hello')
            data = {'path': parameters['path'], 'size_bytes': len(raw),
                    'sha256': hashlib.sha256(raw).hexdigest(), 'mtime_utc': '2026-11-22T06:00:01Z'}
        elif operation == 'lab_tool_run':
            data = {
                'tool_id': parameters['tool_id'], 'executable': resolved_executable,
                'executable_sha256': '1' * 64, 'args': list(parameters['args']),
                'pid': 5151, 'working_dir': parameters['working_dir'],
                'started_utc': '2026-11-22T06:00:00Z', 'ended_utc': '2026-11-22T06:00:01Z',
                'elapsed_ms': 18, 'timed_out': False, 'exit_code': 0,
                'stdout': 'TOOL_OUT', 'stdout_bytes': 8, 'stdout_truncated': False,
                'stdout_sha256': hashlib.sha256(b'TOOL_OUT').hexdigest(),
                'stderr': '', 'stderr_bytes': 0, 'stderr_truncated': False,
                'stderr_sha256': hashlib.sha256(b'').hexdigest(),
            }
        else:
            data = {'ok': True, 'op': operation}
        return dict(
            response=dict(
                schema=RESPONSE_SCHEMA, version=VERSION, operation=operation,
                operation_id=operation_id, nonce='n' * 32, echo=ECHO,
                observed_utc='2026-11-22T06:00:01Z', host_name=self.host_name,
                account='TEST-LAB-VM\\rea-lab', elevated=True,
                powershell_version='5.1.19041.3803', data=data,
            ),
            transport=dict(
                mode='mocked_fixture_transport', host_key_sha256='SHA256:' + 'A' * 43,
                template_sha256=self.template_sha256, operation=operation,
                elapsed_seconds=0.05, stdout_sha256='2' * 64, stderr_sha256='3' * 64,
                remote_cancellation_confirmed=False,
            ),
        )


class LabToolsSchemaAndPathTests(unittest.TestCase):
    def test_all_eleven_template_operations_compile_within_openssh_budget(self):
        src = template_source()
        for op in LAB_TOOL_OPERATIONS:
            enc = encode_operation(src, op)
            self.assertLessEqual(len(enc), 7600, f'{op} exceeded OpenSSH argv budget')

    def test_path_validation_rejects_traversal_unc_ads_wildcards_and_slashes(self):
        good = [r'C:\Users\rea-lab\AppData\Local\Temp\test.txt', r'D:\Work\sub\file_1.bin']
        for path in good:
            self.assertTrue(validate_windows_literal_path(path))
        bad = [
            '', 'relative.txt', '/etc/passwd', r'C:/Users/rea-lab/file.txt',
            r'C:\Users\..\Windows\win.ini', r'C:\Users\.\a.txt',
            r'\\server\share\file.txt', r'\\?\C:\Windows\System32\cmd.exe',
            r'C:\Temp\file.txt:ads', r'C:\Temp\*.txt', r'C:\Temp\a?.txt',
            'C:\\Temp\\bad\x00.txt', 'C:\\Temp\\bad\n.txt', 'C:\\Temp\\a|b.txt',
        ]
        for path in bad:
            with self.subTest(path=path), self.assertRaises(ValueError):
                validate_windows_literal_path(path)

    def test_windows_aliases_and_device_names_refused_before_remote_transport(self):
        # Confirmed against real VM116: PROGRA~1 aliases Program Files;
        # Windows. resolves to Windows. These must not bypass text path guards.
        aliases = [
            r'C:\PROGRA~1\IDA\ida.exe',
            r'C:\Windows.\System32\drivers\etc\hosts',
            r'C:\Windows \System32\bad.txt',
            r'C:\Users\rea-lab\AppData\Local\REA-W4B-IDA-u7h0cd4s.\notepad.exe',
            r'C:\Temp\NUL',
            r'C:\Temp\CON.txt',
            r'C:\Temp\COM1.log',
            r'C:\Temp\LPT9',
            r'C:\Temp\double\\slash.txt',
        ]
        for value in aliases:
            with self.subTest(alias=value), self.assertRaises(ValueError):
                validate_windows_literal_path(value)
        for name in LAB_TOOL_OPERATIONS:
            self.assertIn('Noncanonical segment', template_source())
            self.assertLessEqual(len(encode_operation(template_source(), name)), 7600)

    def test_protected_paths_system_roots_and_write_root_crossing_refused(self):
        prot = [r'C:\Users\rea-lab\AppData\Local\REA-W4B-IDA-u7h0cd4s\notepad.exe']
        roots = [r'C:\Users\rea-lab\AppData\Local\Temp\REA-WORK-1']
        # Allowed inside temp root
        assert_path_allowed(r'C:\Users\rea-lab\AppData\Local\Temp\REA-WORK-1\a.txt',
                            write=True, protected=prot, allowed_write_roots=roots)
        for blocked in (
            r'C:\Windows\System32\evil.dll',
            r'C:\Program Files\IDA Professional 9.5\ida.exe',
            r'C:\Program Files (x86)\foo.txt',
            r'C:\ProgramData\ssh\sshd_config',
            r'C:\ProgramData\REA-Lab-132f4883659d4995b58606e1c0ab3e4f\manifest.json',
            r'C:\Users\rea-lab\AppData\Local\REA-W4B-IDA-u7h0cd4s\notepad.exe',
            r'C:\Users\rea-lab\AppData\Local\Temp\OTHER\escape.txt',
            r'C:\Users\rea-lab\AppData\Local\Temp\REA-WORK-1',  # root itself
            r'C:\Users\rea-lab\AppData\Local\Temp\REA-WORK-10\prefix-trick.txt',
            'C:\\',
        ):
            with self.subTest(blocked=blocked), self.assertRaises(ValueError):
                assert_path_allowed(blocked, write=True, check_ancestors=True,
                                    protected=prot, allowed_write_roots=roots)
        # Ancestor directory of protected file cannot be moved/removed
        with self.assertRaises(ValueError):
            assert_path_allowed(r'C:\Users\rea-lab\AppData\Local\REA-W4B-IDA-u7h0cd4s',
                                write=True, check_ancestors=True, protected=prot)

    def test_typed_action_validation_rejects_bad_args_and_unknown_tools(self):
        valid_actions = [
            dict(operation='lab_terminal_exec', interpreter='powershell', input_text='Write-Output ok',
                 working_dir='', timeout_seconds=10),
            dict(operation='lab_terminal_exec', interpreter='cmd', input_text='echo ok',
                 working_dir='', timeout_seconds=10),
            dict(operation='lab_fs_list', path=r'C:\Users\rea-lab\AppData\Local\Temp', max_entries=20),
            dict(operation='lab_fs_stat', path=r'C:\Windows\System32\notepad.exe'),
            dict(operation='lab_fs_read', path=r'C:\Temp\a.txt', max_bytes=1024, encoding='utf8'),
            dict(operation='lab_fs_hash', path=r'C:\Windows\System32\notepad.exe'),
            dict(operation='lab_fs_write', path=r'C:\Temp\a.txt', content='hello', encoding='utf8', overwrite=True),
            dict(operation='lab_fs_copy', source_path=r'C:\Temp\a.txt', dest_path=r'C:\Temp\b.txt', overwrite=False),
            dict(operation='lab_fs_move', source_path=r'C:\Temp\b.txt', dest_path=r'C:\Temp\c.txt', overwrite=True),
            dict(operation='lab_fs_remove', path=r'C:\Temp\c.txt'),
            dict(operation='lab_tools_discover', tool_ids=['ida', 'strings']),
            dict(operation='lab_tool_run', tool_id='strings', args=['-n', '8', r'C:\Temp\a.txt'],
                 working_dir='', timeout_seconds=15),
        ]
        for act in valid_actions:
            validate_action(act)
            validate_lab_tool_action(act)
        invalid_actions = [
            dict(operation='lab_terminal_exec', interpreter='bash', input_text='id', working_dir='', timeout_seconds=10),
            dict(operation='lab_terminal_exec', interpreter='cmd', input_text='echo a\necho b', working_dir='', timeout_seconds=10),
            dict(operation='lab_terminal_exec', interpreter='powershell', input_text='a\x00b', working_dir='', timeout_seconds=10),
            dict(operation='lab_terminal_exec', interpreter='powershell', input_text='id', working_dir='', timeout_seconds=999),
            dict(operation='lab_terminal_exec', interpreter='powershell', input_text='id', working_dir='', timeout_seconds=10, extra=1),
            dict(operation='lab_fs_write', path=r'C:\Temp\a.txt', content='not-base64!!!', encoding='base64', overwrite=True),
            dict(operation='lab_fs_write', path=r'C:\Temp\a.txt', content='A' * 70000, encoding='utf8', overwrite=True),
            dict(operation='lab_fs_copy', source_path=r'C:\Temp\a.txt', dest_path=r'C:\temp\a.txt', overwrite=True),
            dict(operation='lab_tools_discover', tool_ids=['ida', 'ida']),
            dict(operation='lab_tools_discover', tool_ids=['nonexistent_tool']),
            dict(operation='lab_tool_run', tool_id='powershell', args=[], working_dir='', timeout_seconds=10),
            dict(operation='lab_tool_run', tool_id='strings', args=['ok\nbad'], working_dir='', timeout_seconds=10),
        ]
        for act in invalid_actions:
            with self.subTest(act=act), self.assertRaises(ValueError):
                validate_lab_tool_action(act)

    def test_host_command_injection_payload_never_enters_ssh_argv(self):
        reg = {
            'transport': {
                'mode': 'endpoint', 'host': '192.0.2.10', 'port': 22, 'user': 'rea-lab',
                'known_hosts_file': '/tmp/known_hosts', 'host_key_sha256': 'SHA256:' + 'A' * 43,
                'launcher': 'powershell.exe',
            }
        }
        transport = SshLabToolTransport(reg)
        captured = {}
        payload_text = '$(touch /tmp/kubuntu_pwned); id && cat /etc/passwd | `uname -a`'

        def fake_bounded(cmd, stdin_bytes, out_lim, err_lim, timeout, check):
            captured['cmd'] = list(cmd)
            captured['stdin'] = json.loads(stdin_bytes.decode('utf-8'))
            resp = dict(
                schema=RESPONSE_SCHEMA, version=VERSION, operation='lab_terminal_exec',
                operation_id=captured['stdin']['operation_id'],
                nonce=captured['stdin']['nonce'], echo=ECHO,
                observed_utc='2026-11-22T06:00:01Z', host_name='VM',
                account='VM\\rea-lab', elevated=False, powershell_version='5.1',
                data={'exit_code': 0},
            )
            return 0, json.dumps(resp).encode('utf-8'), b''

        with patch.object(transport.observer, '_pin', return_value=('ssh-ed25519', 'AAAA')), \
             patch('rea_lab_tools.bounded_process', side_effect=fake_bounded):
            transport.invoke('lab_terminal_exec', 'a' * 64, dict(
                interpreter='powershell', input_text=payload_text, working_dir='', timeout_seconds=10))
        joined_argv = ' '.join(captured['cmd'])
        self.assertNotIn('kubuntu_pwned', joined_argv)
        self.assertNotIn('/etc/passwd', joined_argv)
        self.assertNotIn('uname', joined_argv)
        self.assertEqual(captured['stdin']['parameters']['input_text'], payload_text)


class LabToolsAuthorityAndRecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.target = self.root / 'notepad.exe'
        self.target.write_bytes(b'MZ' + b'LAB_TOOLS_FIXTURE' * 40)
        self.sha = hashlib.sha256(self.target.read_bytes()).hexdigest()
        self.machine = '3' * 32
        self.lab_id = '1' * 32
        self.worker_id = '2' * 32
        self.binding = dict(
            lab_id=self.lab_id,
            enrollment_sha256='4' * 64,
            worker=dict(
                worker_id=self.worker_id, machine_id=self.machine,
                manifest_sha256='5' * 64, os='Windows', architecture='AMD64',
                operations=['lab.file.sha256'], operations_sha256='6' * 64,
            ),
        )
        self.panel = RolePanel(lambda: ('lmstudio', 'http://127.0.0.1:1234', 'model-0'))
        self.addCleanup(self.panel.close)
        self.panel.set_catalog(entries(2))

    def _policy(self, granted_roles=('analyst',)):
        for role, row in self.panel.rows.items():
            row['authority'].setChecked(role in granted_roles)
        return self.panel.document(self.sha)

    def _setup_run(self, policy, *, transport=None, allowed_write_roots=()):
        fake_transport = transport or FakeSshToolTransport()
        base = Mock()
        base.ida = None
        base.lab = Mock()
        base.lab.capabilities = {
            'worker_id': self.worker_id, 'machine_id': self.machine, 'manifest_sha256': '5' * 64,
        }
        base.lab.transport.call.return_value = dict(base.lab.capabilities)
        base.worker_identity = dict(base.lab.capabilities)
        base.capabilities = {'operations': {}}
        base.engine = 'lab-worker:' + self.worker_id
        base.analysis_allowlist = frozenset()
        base.static_context = dict(
            lab_id=self.lab_id, worker_id=self.worker_id, machine_id=self.machine, os='Windows', operations=[],
        )
        base.register_durable_operations = Mock()
        base.close = Mock(return_value=True)
        tools = LabInterventionTools(
            self.root / 'enroll.json', self.binding, base,
            ssh_transport=fake_transport,
            protected_paths=[r'C:\Users\rea-lab\AppData\Local\REA-W4B-IDA-u7h0cd4s\notepad.exe'],
            allowed_write_roots=allowed_write_roots,
        )
        tools.bind = Mock()  # Verified separately via check_binding tests
        model = LocalModelAdapter('lmstudio', 'http://127.0.0.1:1234', 'model-0')
        reg = registry_for(tools, model)
        cfg = dict(
            configuration_for(tools, model, 'LAB tools test'),
            native_dispatch_limit=2,
            role_policy=policy,
            lab_selection=self.binding,
            review_order='analysis_before_critic',
        )
        auth = local_authority(reg, self.machine)
        store = EvidenceStore(self.root / ('state-' + hashlib.sha256(str(len(os.listdir(self.root))).encode()).hexdigest()[:8] + '.sqlite'))
        self.addCleanup(store.close)
        coord = RunCoordinator(self.target, store, reg, auth, configuration=cfg)
        self.addCleanup(coord.close)
        return coord, tools, fake_transport, store, reg, auth, cfg

    def _run_action(self, coord, tools, action, task_id, *, role='analyst', machine=None, decision_actions=None):
        parent = coord.master.record(role, 'agent_decision', {
            'role': role, 'decision': {'actions': decision_actions if decision_actions is not None else [action]},
        })
        inv = Invocation('analysis.' + action['operation'],
                         {k: v for k, v in action.items() if k != 'operation'},
                         machine=machine or self.machine, evidence_refs=(parent,))

        def handler(ctx, params):
            ctx.decision_evidence = parent
            admit_native(coord, ctx, action)
            return tools.execute(ctx, action)

        return coord.execute(task_id, inv, handler=handler)

    def test_disabled_grant_and_owner_role_mismatch_and_tamper_refused(self):
        act = dict(operation='lab_terminal_exec', interpreter='powershell',
                   input_text='Write-Output ok', working_dir='', timeout_seconds=10)
        # 1. Disabled grant (OFF)
        coord, tools, tr, *_ = self._setup_run(self._policy(()))
        with self.assertRaises(RecoveryRequired):
            self._run_action(coord, tools, act, 'off-0')
        self.assertEqual(len(tr.calls), 0)

        # 2. Owner role mismatch (planner has grant, analyst executes)
        coord2, tools2, tr2, *_ = self._setup_run(self._policy(('planner',)))
        with self.assertRaises(RecoveryRequired):
            self._run_action(coord2, tools2, act, 'mismatch-0', role='analyst')
        self.assertEqual(len(tr2.calls), 0)

        # 3. Tampered action (decision listed different action than executed)
        coord3, tools3, tr3, *_ = self._setup_run(self._policy(('analyst',)))
        other = dict(act, input_text='Write-Output different')
        with self.assertRaises(RecoveryRequired):
            self._run_action(coord3, tools3, act, 'tamper-0', decision_actions=[other])
        self.assertEqual(len(tr3.calls), 0)

        # 4. Foreign machine and local Kubuntu host rejected
        for bad_machine in ('local', '9' * 32):
            with self.subTest(bad_machine=bad_machine), self.assertRaises(RecoveryRequired):
                self._run_action(coord3, tools3, act, 'foreign-' + bad_machine[:4], machine=bad_machine)
        self.assertEqual(len(tr3.calls), 0)

        # 5. Legacy policy /1 cannot enable full_intervention
        legacy = copy.deepcopy(self._policy(('analyst',)))
        legacy['schema'] = LEGACY_SCHEMA
        with self.assertRaises(ValueError):
            validate_policy(legacy, self.sha)

    def test_decision_author_and_task_parent_are_both_required(self):
        action = dict(operation='lab_terminal_exec', interpreter='powershell',
                      input_text='Write-Output ok', working_dir='', timeout_seconds=10)
        coord, tools, tr, *_ = self._setup_run(self._policy(('analyst',)))

        # A planner-created evidence object cannot impersonate analyst merely
        # by writing role='analyst' in its payload.
        forged = coord.master.record('planner', 'agent_decision', {
            'role': 'analyst', 'decision': {'actions': [action]},
        })
        good = coord.master.record('analyst', 'agent_decision', {
            'role': 'analyst', 'decision': {'actions': [action]},
        })

        def invoke(task, cited_evidence, claimed_source):
            invocation = Invocation('analysis.' + action['operation'],
                                    {k: v for k, v in action.items() if k != 'operation'},
                                    machine=self.machine, evidence_refs=cited_evidence)
            def handler(ctx, _):
                ctx.decision_evidence = claimed_source
                admit_native(coord, ctx, action)
                return tools.execute(ctx, action)
            return coord.execute(task, invocation, handler=handler)

        with self.assertRaises(RecoveryRequired):
            invoke('forged-role', (forged,), forged)
        self.assertEqual(tr.calls, [])

        # A real, granted decision must also be a parent cited by the task.
        with self.assertRaises(RecoveryRequired):
            invoke('uncited-decision', (forged,), good)
        self.assertEqual(tr.calls, [])

    def test_allowed_grant_executes_and_replays_without_redispatch(self):
        coord, tools, tr, *_ = self._setup_run(
            self._policy(('analyst',)),
            allowed_write_roots=[r'C:\Users\rea-lab\AppData\Local\Temp\REA-TEST'],
        )
        act1 = dict(operation='lab_tools_discover', tool_ids=[])
        act2 = dict(operation='lab_terminal_exec', interpreter='powershell',
                    input_text='Write-Output hi', working_dir='', timeout_seconds=10)
        act3 = dict(operation='lab_fs_write', path=r'C:\Users\rea-lab\AppData\Local\Temp\REA-TEST\note.txt',
                    content='hello lab', encoding='utf8', overwrite=True)
        r1 = self._run_action(coord, tools, act1, 'task-1')
        r2 = self._run_action(coord, tools, act2, 'task-2')
        r3 = self._run_action(coord, tools, act3, 'task-3')
        self.assertEqual(len(tr.calls), 3)
        self.assertEqual(r1['engine'], 'windows-lab-tools')
        self.assertEqual(r2['result']['exit_code'], 0)
        self.assertEqual(r3['result']['bytes_written'], 9)
        self.assertTrue(r3['result']['after']['sha256'])
        # Replay completed task -> MUST NOT redispatch
        dec_id = coord.master.store.read(coord.run_id, coord.master.digest, 'agent_decision')[-1]['id']
        inv3 = Invocation('analysis.lab_fs_write', {k: v for k, v in act3.items() if k != 'operation'},
                          machine=self.machine, evidence_refs=(dec_id,))
        replayed = coord.execute('task-3', inv3, handler=lambda *_: self.fail('Must not redispatch'))
        self.assertEqual(replayed, r3)
        self.assertEqual(len(tr.calls), 3)

    def test_timeout_post_send_stays_unresolved_and_never_auto_retries(self):
        tr = FakeSshToolTransport(fail_with=RecoveryRequired('LAB tool timed out after send; unresolved'))
        coord, tools, _, store, reg, auth, cfg = self._setup_run(self._policy(('analyst',)), transport=tr)
        act = dict(operation='lab_terminal_exec', interpreter='powershell',
                   input_text='Start-Sleep 99', working_dir='', timeout_seconds=5)
        with self.assertRaisesRegex(RecoveryRequired, 'timed out'):
            self._run_action(coord, tools, act, 'timeout-task')
        self.assertEqual(len(tr.calls), 1)
        # Pre-send dispatch fence exists, no completion committed
        dispatches = coord.journal.db.execute(
            "SELECT count(*) FROM durable_checkpoints WHERE run=? AND key LIKE 'lab-tool-dispatch/%'",
            (coord.run_id,)).fetchone()[0]
        self.assertEqual(dispatches, 1)
        self.assertEqual(len(store.read(coord.run_id, self.sha, 'lab_tool_completion')), 0)
        # Re-executing same task on resume MUST NOT redispatch: recovery returns wait -> approval_required
        tr.fail_with = None
        dec_id = store.read(coord.run_id, self.sha, 'agent_decision')[0]['id']
        inv = Invocation('analysis.lab_terminal_exec', {k: v for k, v in act.items() if k != 'operation'},
                         machine=self.machine, evidence_refs=(dec_id,))
        with self.assertRaises(RecoveryRequired):
            coord.execute('timeout-task', inv)
        self.assertEqual(len(tr.calls), 1)  # Still 1! Never retried!
        self.assertEqual(coord.journal.tasks(coord.run_id)['timeout-task']['state'], 'approval_required')

    def test_recovery_after_committed_terminal_completes_without_redispatch(self):
        coord, tools, tr, store, reg, auth, cfg = self._setup_run(self._policy(('analyst',)))
        act = dict(operation='lab_fs_hash', path=r'C:\Windows\System32\notepad.exe')
        parent = coord.master.record('analyst', 'agent_decision', {'role': 'analyst', 'decision': {'actions': [act]}})
        inv = Invocation('analysis.lab_fs_hash', {'path': act['path']}, machine=self.machine, evidence_refs=(parent,))

        def crash_after_commit(ctx, params):
            ctx.decision_evidence = parent
            admit_native(coord, ctx, act)
            tools.execute(ctx, act)
            raise RecoveryRequired('Simulated crash after terminal commit before task finish')

        with self.assertRaisesRegex(RecoveryRequired, 'Simulated crash'):
            coord.execute('crash-after-commit', inv, handler=crash_after_commit)
        self.assertEqual(len(tr.calls), 1)
        # Recovery replays committed terminal and finishes task with ZERO additional transport calls
        recovered = coord.execute('crash-after-commit', inv,
                                  handler=lambda *_: self.fail('Must not redispatch after committed terminal'))
        self.assertEqual(len(tr.calls), 1)
        self.assertEqual(coord.journal.tasks(coord.run_id)['crash-after-commit']['state'], 'completed')
        self.assertEqual(recovered['operation'], 'lab_fs_hash')

    def test_scripted_agent_loop_plans_and_executes_four_distinct_lab_tools(self):
        coord, tools, tr, store, *_ = self._setup_run(
            self._policy(('analyst',)),
            allowed_write_roots=[r'C:\Users\rea-lab\AppData\Local\Temp\REA-AGENT'],
        )
        model = LocalModelAdapter('lmstudio', 'http://127.0.0.1:1234', 'model-0')
        actions = [
            dict(operation='lab_tools_discover', tool_ids=[]),
            dict(operation='lab_terminal_exec', interpreter='powershell',
                 input_text='Write-Output hello', working_dir='', timeout_seconds=10),
            dict(operation='lab_fs_write', path=r'C:\Users\rea-lab\AppData\Local\Temp\REA-AGENT\a.txt',
                 content='abc', encoding='utf8', overwrite=True),
            dict(operation='lab_tool_run', tool_id='strings', args=['-n', '4', r'C:\Users\rea-lab\AppData\Local\Temp\REA-AGENT\a.txt'],
                 working_dir='', timeout_seconds=10),
        ]
        # Verify distinct action keys (no collision between different lab_* actions)
        self.assertEqual(len({action_key(a) for a in actions}), 4)

        def scripted(messages, schema, **kw):
            body = json.loads(messages[-1]['content'])
            role = body['role']
            refs = [e['id'] for e in body['evidence']]
            chosen = actions if role in ('planner', 'analyst') else []
            val = dict(rationale='Execute 4 LAB tools', evidence_refs=refs[-2:],
                       hypotheses=['LAB tools work'], actions=chosen, assessment='sufficient')
            validate_decision(val, schema, body.get('decision_constraints', {}).get('required_evidence_refs', ()), None)
            return dict(value=val, model='model-0', transport=model.identity, usage={})

        with patch.object(model, 'complete', side_effect=scripted):
            report = LlmAnalysis(coord.master, model, tools, 'Run LAB tools', rounds=1, ordered_review=True).run()
        self.assertEqual(report['status'], 'partial')
        self.assertEqual(report['budget']['tool_calls'], 4)
        # 4 tool executions + 1 internal catalog resolution for lab_tool_run = 5 calls
        self.assertEqual([c['operation'] for c in tr.calls],
                         ['lab_tools_discover', 'lab_terminal_exec', 'lab_fs_write', 'lab_tools_discover', 'lab_tool_run'])
        self.assertEqual(len(store.read(coord.run_id, self.sha, 'lab_tool_completion')), 4)
        self.assertEqual(len(store.read(coord.run_id, self.sha, 'tool_result')), 4)
        # Verify SQLite integrity
        self.assertEqual(store.db.execute('PRAGMA integrity_check').fetchone()[0], 'ok')

    def test_gui_displays_lab_tools_capabilities_and_renders_observations(self):
        dialog = GoalDialog()
        self.addCleanup(dialog.close)
        discovered = dict(supported=True, host_name='DESKTOP-LAB', account='DESKTOP-LAB\\rea-lab',
                          powershell_version='5.1', available=['powershell', 'cmd', 'ida', 'strings'],
                          unavailable=['windbg'], blocked=[], tools=[])
        dialog._set_lab(dict(profile=str(self.root / 'enroll.json'), binding=self.binding), None, discovered)
        self.assertIn('4 araç', dialog.lab_status.text())
        self.assertIn('KAPALI', dialog.role_panel.lab_capability_notice.text())
        self.assertIn('windbg', dialog.role_panel.lab_capability_notice.text())
        dialog.role_panel.rows['analyst']['authority'].setChecked(True)
        notice = dialog.role_panel.lab_capability_notice.text()
        self.assertIn('LAB geniş AÇIK', notice)
        self.assertIn('PowerShell/CMD', notice)
        self.assertIn('OS sandbox değildir', notice)
        # Verify observation rendering helper
        rendered = GoalDialog._render_lab_tool_observations({'evidence': [{
            'id': 7, 'kind': 'tool_result', 'payload': {
                'result': {
                    'engine': 'windows-lab-tools', 'operation': 'lab_terminal_exec', 'version': '1',
                    'host_name': 'DESKTOP-LAB', 'account': 'DESKTOP-LAB\\rea-lab', 'evidence_ref': 6,
                    'provenance': {'lab_id': self.lab_id, 'machine_id': self.machine, 'role': 'analyst', 'decision_evidence': 5},
                    'lab_operation': {'operation_id': 'f' * 64},
                    'result': {'exit_code': 0, 'timed_out': False, 'elapsed_ms': 15, 'stdout': 'HELLO_VM', 'stderr': ''},
                }
            }
        }]})
        self.assertIn('HELLO_VM', rendered)
        self.assertIn('SEÇİLİ WINDOWS LAB', rendered)

    def test_tampered_observation_fails_recovery_and_duplicate_dispatch_refused(self):
        coord, tools, tr, store, *_ = self._setup_run(self._policy(('analyst',)))
        act = dict(operation='lab_fs_hash', path=r'C:\Windows\System32\notepad.exe')
        parent = coord.master.record('analyst', 'agent_decision', {'role': 'analyst', 'decision': {'actions': [act]}})
        inv = Invocation('analysis.lab_fs_hash', {'path': act['path']}, machine=self.machine, evidence_refs=(parent,))

        def crash_after_commit(ctx, params):
            ctx.decision_evidence = parent
            admit_native(coord, ctx, act)
            tools.execute(ctx, act)
            raise RecoveryRequired('Crash before finish')

        with self.assertRaisesRegex(RecoveryRequired, 'Crash before finish'):
            coord.execute('tamper-rec', inv, handler=crash_after_commit)
        # Tamper with the stored lab_tool_observation payload hash check
        obs_row = store.read(coord.run_id, self.sha, 'lab_tool_observation')[0]
        bad_payload = dict(obs_row['payload'], host_name='TAMPERED-HOST')
        raw = json.dumps(bad_payload, sort_keys=True, ensure_ascii=False)
        store.db.execute('UPDATE evidence SET payload=?, digest=? WHERE id=?',
                         (raw, hashlib.sha256(raw.encode()).hexdigest(), obs_row['id']))
        store.db.commit()
        with self.assertRaisesRegex(RecoveryRequired, 'integrity mismatch'):
            coord.execute('tamper-rec', inv)
        self.assertEqual(len(tr.calls), 1)

    def test_lab_dialog_displays_discovered_available_and_missing_tools(self):
        from rea_lab_selection import ProfileCatalog
        cat = ProfileCatalog(self.root / 'cat')
        enroll = self.root / 'enroll.json'
        enroll.write_text(json.dumps(dict(
            endpoint='https://lab.example.invalid/rpc', expected_worker_id='2' * 32,
            token_file=str(self.root / 'k'), client_id='op',
        )))
        enroll.chmod(0o600)
        entry = cat.add(enroll, 'VM116')
        dlg = LabDialog(catalog=cat, choose=True)
        self.addCleanup(dlg.close)
        reply = dict(
            lab_id=self.lab_id, enrollment_sha256=entry['sha256'], ready=True,
            worker=self.binding['worker'],
            lab_tools=dict(
                supported=True, host_name='DESKTOP-NJBULQ6', account='DESKTOP-NJBULQ6\\rea-lab',
                powershell_version='5.1', available=['powershell', 'cmd', 'ida', 'x64dbg'],
                unavailable=['windbg'], blocked=[], tools=[],
            ),
        )
        from PyQt5.QtCore import QProcess
        with patch.object(dlg.probe, 'readAllStandardOutput', return_value=json.dumps(reply).encode()), \
             patch.object(dlg.probe, 'readAllStandardError', return_value=b''):
            dlg._finished(0, QProcess.NormalExit)
        inv_text = dlg.inventory.toPlainText()
        self.assertIn('DESKTOP-NJBULQ6', inv_text)
        self.assertIn('x64dbg', inv_text)
        self.assertIn('windbg', inv_text)
        self.assertTrue(dlg.use_button.isEnabled())
        self.assertEqual(dlg.lab_tools['available'], ['powershell', 'cmd', 'ida', 'x64dbg'])


if __name__ == '__main__':
    unittest.main()
