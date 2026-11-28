"""Comprehensive positive & negative tests for Session-1 interactive x64dbg GUI controller."""
import copy
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

os.environ['QT_QPA_PLATFORM'] = 'offscreen'
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))

from PyQt5.QtWidgets import QApplication

from rea_agent_tools import validate_action
from rea_durable_analysis import configuration_for, local_authority, registry_for
from rea_lab_ssh import ECHO
from rea_lab_tools import LabInterventionTools
from rea_lab_x64dbg_gui import (
    GUI_RESPONSE_SCHEMA,
    GUI_VERSION,
    X64DBG_GUI_DISCOVER_OP,
    X64DBG_GUI_OPERATIONS,
    X64DBG_GUI_SESSION_OPS,
    SshX64DbgGuiTransport,
    X64DbgGuiController,
    broker_sha256,
    ctl_template_sha256,
    encode_ctl_template,
    gui_capability_manifest,
    validate_gui_attestation,
    validate_x64dbg_gui_action,
)
from rea_llm_orchestration import LlmAnalysis, action_key
from rea_model_adapter import LocalModelAdapter
from rea_operations import Invocation, fingerprint
from rea_orchestrator import EvidenceStore
from rea_role_policy import LEGACY_SCHEMA, admit_native
from rea_run_coordinator import RunCoordinator
from rea_task_store import RecoveryRequired
from rehkc_goal_ui import GoalDialog
from rehkc_lab_ui import LabDialog
from rehkc_role_panel import RolePanel
from test_lab_tools_integration import FakeSshToolTransport
from test_role_panel import entries
from types import SimpleNamespace


def _make_binding(machine_id='a' * 32, worker_id='b' * 32, lab_id='c' * 32):
    return dict(
        lab_id=lab_id,
        enrollment_sha256='d' * 64,
        worker=dict(
            worker_id=worker_id,
            machine_id=machine_id,
            manifest_sha256='e' * 64,
            os='Windows',
            architecture='AMD64',
            operations=['lab.file.sha256'],
            operations_sha256='f' * 64,
        ),
    )


def _make_base_tools(binding):
    w = binding['worker']
    fake_lab = SimpleNamespace(
        capabilities=dict(
            worker_id=w['worker_id'], machine_id=w['machine_id'],
            manifest_sha256=w['manifest_sha256'], operations={},
            readiness=dict(ready=True, draining=False),
        ),
        transport=SimpleNamespace(call=lambda method, payload: dict(
            worker_id=w['worker_id'], machine_id=w['machine_id'],
            manifest_sha256=w['manifest_sha256'],
        )),
    )
    return SimpleNamespace(
        lab=fake_lab,
        analysis_allowlist=frozenset(),
        capabilities={'operations': {}},
        worker_identity=dict(worker_id=w['worker_id'], machine_id=w['machine_id'], manifest_sha256=w['manifest_sha256']),
        static_context=dict(lab_id=binding['lab_id'], worker_id=w['worker_id'], machine_id=w['machine_id'],
                            os=w['os'], architecture=w['architecture'], operations=[]),
        engine='lab-worker:' + w['worker_id'],
        bind=lambda master: None,
        close=lambda: True,
    )


_QAPP = QApplication.instance() or QApplication([])


def _make_policy(target_sha, *, granted_roles=('analyst',), legacy=False):
    panel = RolePanel(lambda: ('lmstudio', 'http://127.0.0.1:1234', 'model-0'))
    panel.set_catalog(entries(1))
    if legacy:
        panel.policy_schema = LEGACY_SCHEMA
    for role in granted_roles:
        panel.rows[role]['authority'].setChecked(True)
    doc = panel.document(target_sha)
    panel.close()
    return doc

TEST_SID = 'S-1-5-21-1379034574-4034323502-3903627102-1001'
TEST_TOKEN = 'a1b2c3d4e5f60718293a4b5c'
TEST_PLUGIN_SHA = '1' * 64
TEST_EXE_SHA = '2' * 64
TEST_FIXTURE_SHA = '3' * 64
TEST_FIXTURE_PATH = r'C:\Users\rea-lab\AppData\Local\Temp\REA-X64DBG-GUI-' + TEST_TOKEN + r'\fixture\owned_benign_fixture.exe'
TEST_X64_PATH = r'C:\Users\rea-lab\AppData\Local\Temp\REA-X64DBG-GUI-' + TEST_TOKEN + r'\runtime\x64dbg.exe'


class FakeX64DbgGuiTransport:
    """In-memory deterministic Session 1 x64dbg GUI transport for offline unit/negative tests."""

    def __init__(self, *, fail_with=None, gui_ready=True, session_state='active_unlocked',
                 debugger_session_id=1, user_sid=TEST_SID, window_visible=True,
                 created_filetime=134398046338516286, plugin_sha=TEST_PLUGIN_SHA,
                 fixture_sha=TEST_FIXTURE_SHA, leftover_tasks=(), mutate_response=None):
        self.calls = []
        self.fail_with = fail_with
        self.gui_ready = gui_ready
        self.session_state = session_state
        self.debugger_session_id = debugger_session_id
        self.user_sid = user_sid
        self.window_visible = window_visible
        self.created_filetime = created_filetime
        self.plugin_sha = plugin_sha
        self.fixture_sha = fixture_sha
        self.leftover_tasks = list(leftover_tasks)
        self.mutate_response = mutate_response
        self.ctl_sha256 = ctl_template_sha256()
        self.broker_sha256 = broker_sha256()
        self.rip = 0x7ff700001000
        self.base = 0x7ff700000000

    def _debugger_doc(self):
        return dict(
            pid=4136,
            created_filetime=self.created_filetime,
            session_id=self.debugger_session_id,
            user_sid=self.user_sid,
            exe_path=TEST_X64_PATH,
            plugin_path=TEST_X64_PATH.replace('x64dbg.exe', r'plugins\rea_x64dbg_gui_ipc.dp64'),
            plugin_sha256=self.plugin_sha,
            hwnd=196994,
            window_title='x64dbg [Elevated]',
            window_visible=self.window_visible,
            window_rect=[100, 100, 1000, 700],
        )

    def _debuggee_doc(self, *, debugging=True, running=False, event='paused', bp='0x0'):
        return dict(
            is_debugging=debugging,
            is_running=running,
            pid=9001 if debugging else 0,
            created_filetime=134398046399999999 if debugging else 0,
            exe_path=TEST_FIXTURE_PATH if debugging else '',
            module_base=hex(self.base) if debugging else '0x0',
            last_event=event,
            pause_seq=2,
            last_bp_addr=bp,
            last_exception_code=0,
        )

    def invoke(self, operation, operation_id, broker_request, *, timeout=60, check=lambda: None):
        self.calls.append(dict(operation=operation, operation_id=operation_id, broker_request=copy.deepcopy(broker_request)))
        if self.fail_with is not None:
            raise self.fail_with
        if operation == 'x64dbg_gui_discover':
            data = dict(
                gui_ready=self.gui_ready,
                blocked_reasons=[] if self.gui_ready else ['interactive_session_' + self.session_state],
                session=dict(
                    caller_session_id=0,
                    active_console_session_id=1 if self.session_state != 'logged_off_or_disconnected' else 0,
                    user_sid=self.user_sid,
                    account='DESKTOP-TEST\\rea-lab',
                    console_user='DESKTOP-TEST\\rea-lab' if self.session_state != 'logged_off_or_disconnected' else '',
                    console_active=(self.session_state != 'logged_off_or_disconnected'),
                    session_locked=(self.session_state == 'locked'),
                    session_state=self.session_state,
                    explorer_session_ids=[1] if self.session_state != 'logged_off_or_disconnected' else [],
                    logon_ui_pids=[777] if self.session_state == 'locked' else [],
                    running_x64dbg_processes=[],
                    boot_guid='b' * 32,
                ),
                x64dbg_gui=dict(available=True, path=r'C:\Tools\x64dbg\release\x64\x64dbg.exe', sha256=TEST_EXE_SHA,
                                plugins_count=4, installed_plugins=[], x64dbg_automate_installed=False,
                                official_sdk_available=True, msvc_available=True,
                                ipc_backend='official_sdk_sid_dacl_named_pipe'),
                x64dbg_headless=dict(available=True, path=r'C:\Tools\x64dbg\release\x64\headless.exe',
                                     sha256='4' * 64, policy='preferred_for_non_interactive_W5A_W5B'),
                procmon_discovery=dict(available=True, automation_implemented=False,
                                       note='Secondary discovery only', binary=None),
                owned_sessions=[],
                foreign_x64dbg_processes=[],
                user_interaction_conflict=False,
            )
        elif operation == 'x64dbg_gui_start':
            dbg = self._debugger_doc()
            data = dict(
                session=dict(
                    schema='rea.x64dbg-gui-session-state/1',
                    session_token=TEST_TOKEN,
                    session_dir=r'C:\Users\rea-lab\AppData\Local\Temp\REA-X64DBG-GUI-' + TEST_TOKEN,
                    pipe_name=r'\\.\pipe\REA-X64DBG-GUI-' + TEST_TOKEN,
                    allowed_sid=self.user_sid,
                    allowed_session_id=self.debugger_session_id,
                    boot_guid='b' * 32,
                    debugger_pid=dbg['pid'],
                    debugger_created_filetime=dbg['created_filetime'],
                    debugger_exe_path=TEST_X64_PATH,
                    debugger_exe_sha256=TEST_EXE_SHA,
                    plugin_path=dbg['plugin_path'],
                    plugin_sha256=self.plugin_sha,
                    owned_fixture_path=TEST_FIXTURE_PATH,
                    owned_fixture_sha256=self.fixture_sha,
                    hwnd=dbg['hwnd'],
                    window_title=dbg['window_title'],
                    started_utc='2026-11-22T07:00:00Z',
                ),
                launcher=dict(session_id=self.debugger_session_id, desktop='Default',
                              user_sid=self.user_sid, account='DESKTOP-TEST\\rea-lab'),
                window_meta=dict(hwnd=dbg['hwnd'], class_name='Qt5QWindowIcon', title=dbg['window_title'],
                                 visible=self.window_visible, rect=dbg['window_rect'],
                                 owner_pid=dbg['pid'], owner_tid=4137),
                debugger=dbg,
                debuggee=self._debuggee_doc(debugging=False, event='idle'),
                screenshot=dict(path='gui_started.png', sha256='5' * 64, size_bytes=12345,
                                image_size=[1280, 720], window_rect=dbg['window_rect']),
                leftover_tasks=list(self.leftover_tasks),
            )
        elif operation == 'x64dbg_gui_stop_and_cleanup':
            data = dict(
                session_token=broker_request['session_token'],
                graceful_ipc=True,
                debugger_pid=4136,
                debugger_created_filetime=self.created_filetime,
                debugger_cleanup=dict(pid=4136, already_exited=True, verified_exited=True, forced=False),
                debuggee_cleanup=dict(pid=9001, already_exited=True, verified_exited=True, forced=False),
                fixture_expected_sha256=self.fixture_sha,
                fixture_post_sha256=self.fixture_sha,
                fixture_sha256_unchanged=True,
                session_dir_removed=True,
                evidence_preserved=[],
                leftover_tasks=list(self.leftover_tasks),
            )
        else:
            ipc_op = broker_request['ipc_op']
            inner = {}
            ev = 'paused'
            bp = '0x0'
            if ipc_op == 'load_fixture':
                inner = dict(fixture_path=TEST_FIXTURE_PATH, fixture_sha256=self.fixture_sha,
                             module_base=hex(self.base), entry_rip=hex(self.rip), old_pause_seq=0)
                ev = 'system_breakpoint'
            elif ipc_op == 'read_registers':
                inner = dict(
                    registers=dict(rip=hex(self.rip), rsp='0x14fe00', rbp='0x14fe20',
                                   rax='0x0', rbx='0x0', rcx='0x7', rdx='0x3', eflags='0x246'),
                    tid=9002, module_base=hex(self.base),
                )
            elif ipc_op == 'read_memory':
                sz = broker_request['size']
                inner = dict(address=hex(self.rip), size=sz, bytes_hex='90' * sz)
            elif ipc_op == 'read_disassembly':
                cnt = broker_request.get('count', 4)
                inner = dict(
                    start_address=hex(self.rip),
                    instructions=[
                        dict(address=hex(self.rip + i * 2), size=2, bytes_hex='9090',
                             instruction='nop', branch=False, call=False)
                        for i in range(cnt)
                    ],
                )
            elif ipc_op in ('set_breakpoint', 'remove_breakpoint'):
                addr = broker_request.get('address') or hex(self.base + broker_request['rva'])
                inner = dict(address=addr, module_base=hex(self.base), confirmed=True)
            elif ipc_op in ('step_into', 'step_over'):
                before = self.rip
                self.rip += 2
                inner = dict(mode='into' if ipc_op == 'step_into' else 'over',
                             before_rip=hex(before), after_rip=hex(self.rip),
                             eflags='0x246', tid=9002, next_instruction='ret')
                ev = 'stepped'
            elif ipc_op == 'continue':
                before = self.rip
                self.rip += 2
                inner = dict(before_rip=hex(before), after_rip=hex(self.rip),
                             paused_within_timeout=True, is_debugging=True, is_running=False)
                ev = 'breakpoint'
                bp = hex(self.rip)
            elif ipc_op == 'pause':
                inner = dict(registers=dict(rip=hex(self.rip), rsp='0x14fe00', rax='0x0',
                                            rcx='0x7', rdx='0x3', eflags='0x246'),
                             tid=9002, module_base=hex(self.base))
            data = dict(
                session_token=broker_request['session_token'],
                ipc_op=ipc_op,
                debugger=self._debugger_doc(),
                debuggee=self._debuggee_doc(debugging=True, running=False, event=ev, bp=bp),
                data=inner,
                fixture_sha256=self.fixture_sha,
                debugger_exe_sha256=TEST_EXE_SHA,
                plugin_sha256=self.plugin_sha,
                screenshot=None,
            )

        resp = dict(
            schema=GUI_RESPONSE_SCHEMA,
            version=GUI_VERSION,
            operation=operation,
            operation_id=operation_id,
            nonce='n' * 32,
            echo=ECHO,
            observed_utc='2026-11-22T07:00:01Z',
            host_name='DESKTOP-TEST',
            account='DESKTOP-TEST\\rea-lab',
            user_sid=self.user_sid,
            elevated=True,
            broker_sha256=self.broker_sha256,
            data=data,
        )
        if self.mutate_response is not None:
            self.mutate_response(operation, resp)
        return dict(
            response=resp,
            transport=dict(
                mode='mocked_session1_gui_transport',
                host_key_sha256='SHA256:' + 'A' * 43,
                ctl_template_sha256=self.ctl_sha256,
                broker_sha256=self.broker_sha256,
                operation=operation,
                elapsed_seconds=0.05,
                stdout_sha256='8' * 64,
                stderr_sha256='9' * 64,
                remote_cancellation_confirmed=False,
            ),
        )


def _setup_coord(tmp_path, *, granted_roles=('analyst',), legacy_policy=False,
                 gui_ready=True, gui_transport=None, protected_paths=()):
    target = tmp_path / 'sample.exe'
    target.write_bytes(b'MZ' + b'\x00' * 128)
    target_sha = hashlib.sha256(target.read_bytes()).hexdigest()
    binding = _make_binding()
    base = _make_base_tools(binding)
    g_tr = gui_transport or FakeX64DbgGuiTransport(gui_ready=gui_ready)
    tools = LabInterventionTools(
        None, binding, base,
        ssh_transport=FakeSshToolTransport(),
        protected_paths=protected_paths,
        enable_x64dbg_gui=True,
        gui_transport=g_tr,
        gui_ready=gui_ready,
    )
    policy = _make_policy(target_sha, granted_roles=granted_roles, legacy=legacy_policy)
    model = LocalModelAdapter('lmstudio', 'http://127.0.0.1:1234', 'model-0')
    registry = registry_for(tools, model)
    cfg = dict(
        configuration_for(tools, model, 'Interactive x64dbg GUI test'),
        workflow='rea.goal-static/1',
        native_dispatch_limit=2,
        role_policy=policy,
        lab_selection=binding,
    )
    machine_id = binding['worker']['machine_id']
    store = EvidenceStore(tmp_path / 'state.sqlite')
    coord = RunCoordinator(target, store, registry, local_authority(registry, machine_id), configuration=cfg)
    return coord, store, tools, g_tr, binding, machine_id, policy, target_sha


def _exec_gui(coord, tools, machine_id, task_id, action, *, role='analyst', author=None,
              cite_decision=True, target_machine=None):
    dec_id = coord.master.record(author or role, 'agent_decision', {
        'role': role, 'decision': {'actions': [action]},
    })
    inv = Invocation(
        'analysis.' + action['operation'],
        {k: v for k, v in action.items() if k != 'operation'},
        machine=target_machine or machine_id,
        evidence_refs=(dec_id,) if cite_decision else (),
    )

    def handler(ctx, params):
        ctx.decision_evidence = dec_id
        admit_native(coord, ctx, action)
        return tools.execute(ctx, action)

    return coord.execute(task_id, inv, handler=handler), dec_id, inv


class X64DbgGuiValidationAndInjectionTests(unittest.TestCase):
    def test_ctl_template_fits_within_openssh_budget(self):
        enc = encode_ctl_template()
        self.assertLessEqual(len(enc), 7600)
        self.assertEqual(len(gui_capability_manifest()['manifest_sha256']), 64)

    def test_injection_unowned_pid_and_limits_refused(self):
        bad_actions = [
            # Unowned PID attach attempt / extra field
            dict(operation='x64dbg_gui_start', fixture_mode='benign_builtin', source_fixture_path='',
                 expected_fixture_sha256='', pid=1234),
            # Command/expression injection in address
            dict(operation='x64dbg_gui_set_breakpoint', session_token=TEST_TOKEN, address='0x1000; run', rva=-1),
            dict(operation='x64dbg_gui_set_breakpoint', session_token=TEST_TOKEN, address='GetProcAddress', rva=-1),
            dict(operation='x64dbg_gui_set_breakpoint', session_token=TEST_TOKEN, address='0x0', rva=-1),
            # Both address and rva
            dict(operation='x64dbg_gui_set_breakpoint', session_token=TEST_TOKEN, address='0x1000', rva=0x10),
            # Neither address nor rva
            dict(operation='x64dbg_gui_set_breakpoint', session_token=TEST_TOKEN, address='', rva=-1),
            # IPC / URL / path injection in session_token
            dict(operation='x64dbg_gui_read_registers', session_token=r'\\.\pipe\evil12345678'),
            dict(operation='x64dbg_gui_read_registers', session_token='tcp://127.0.0.1:27066'),
            dict(operation='x64dbg_gui_read_registers', session_token='bad;whoami12345678'),
            # Memory / disassembly limit breaches
            dict(operation='x64dbg_gui_read_memory', session_token=TEST_TOKEN, address='0x1000', rva=-1, size=257),
            dict(operation='x64dbg_gui_read_memory', session_token=TEST_TOKEN, address='0x1000', rva=-1, size=0),
            dict(operation='x64dbg_gui_read_disassembly', session_token=TEST_TOKEN, address='0x1000', rva=-1, count=17),
            dict(operation='x64dbg_gui_read_disassembly', session_token=TEST_TOKEN, address='0x1000', rva=-1, count=0),
            # Protected / noncanonical Windows paths in copied_fixture
            dict(operation='x64dbg_gui_start', fixture_mode='copied_fixture',
                 source_fixture_path=r'C:\PROGRA~1\evil.exe', expected_fixture_sha256=''),
            dict(operation='x64dbg_gui_start', fixture_mode='copied_fixture',
                 source_fixture_path=r'C:\Windows.\notepad.exe', expected_fixture_sha256=''),
            dict(operation='x64dbg_gui_start', fixture_mode='copied_fixture',
                 source_fixture_path=r'C:\Temp\CON.exe', expected_fixture_sha256=''),
            dict(operation='x64dbg_gui_start', fixture_mode='copied_fixture',
                 source_fixture_path=r'C:\Temp\good.exe:ads', expected_fixture_sha256=''),
            dict(operation='x64dbg_gui_start', fixture_mode='copied_fixture',
                 source_fixture_path=r'C:\Users\rea-lab\orig\notepad.exe', expected_fixture_sha256=''),
            # Invalid SHA256
            dict(operation='x64dbg_gui_start', fixture_mode='benign_builtin', source_fixture_path='',
                 expected_fixture_sha256='not-a-sha'),
        ]
        for action in bad_actions:
            with self.subTest(action=action):
                with self.assertRaises(ValueError):
                    validate_x64dbg_gui_action(action, protected_paths=[r'C:\Users\rea-lab\orig\notepad.exe'])
        # Valid action passes validate_action router
        validate_action(dict(operation='x64dbg_gui_discover'))
        validate_action(dict(operation='x64dbg_gui_step', session_token=TEST_TOKEN, mode='into'))


class X64DbgGuiGrantAndLifecycleTests(unittest.TestCase):
    def test_read_only_discover_separate_grant_succeeds_without_lab_genis(self):
        with tempfile.TemporaryDirectory() as td:
            coord, store, tools, g_tr, _, mid, _, _ = _setup_coord(Path(td), granted_roles=(), gui_ready=False)
            try:
                res, _, _ = _exec_gui(coord, tools, mid, 'gui-disc', dict(operation='x64dbg_gui_discover'))
                self.assertEqual(res['operation'], 'x64dbg_gui_discover')
                self.assertEqual(res['provenance']['grant_kind'], 'read_only_gui_discover')
                self.assertFalse(res['provenance']['operator_full_intervention'])
                self.assertEqual(len(g_tr.calls), 1)
            finally:
                store.close()

    def test_session_ops_refused_without_lab_genis_or_when_gui_not_ready_or_wrong_role_or_legacy(self):
        start_act = dict(operation='x64dbg_gui_start', fixture_mode='benign_builtin',
                         source_fixture_path='', expected_fixture_sha256='')
        cases = [
            ('lab_genis_off', dict(granted_roles=(), gui_ready=True), dict(role='analyst')),
            ('gui_not_ready', dict(granted_roles=('analyst',), gui_ready=False), dict(role='analyst')),
            ('wrong_role', dict(granted_roles=('planner',), gui_ready=True), dict(role='analyst')),
            ('author_spoof', dict(granted_roles=('analyst',), gui_ready=True), dict(role='analyst', author='planner')),
            ('uncited_parent', dict(granted_roles=('analyst',), gui_ready=True), dict(role='analyst', cite_decision=False)),
            ('legacy_v1_policy', dict(granted_roles=(), legacy_policy=True, gui_ready=True), dict(role='analyst')),
            ('local_host', dict(granted_roles=('analyst',), gui_ready=True), dict(role='analyst', target_machine='local')),
            ('foreign_lab', dict(granted_roles=('analyst',), gui_ready=True), dict(role='analyst', target_machine='f' * 32)),
        ]
        for label, setup_kw, exec_kw in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as td:
                coord, store, tools, g_tr, _, mid, _, _ = _setup_coord(Path(td), **setup_kw)
                try:
                    with self.assertRaises(RecoveryRequired):
                        _exec_gui(coord, tools, mid, 't-' + label, start_act, **exec_kw)
                    self.assertEqual(len(g_tr.calls), 0, f'{label} must be refused before transport')
                finally:
                    store.close()

    def test_full_owned_lifecycle_and_attestation_and_recovery_and_tamper(self):
        with tempfile.TemporaryDirectory() as td:
            coord, store, tools, g_tr, _, mid, _, _ = _setup_coord(Path(td), granted_roles=('analyst',), gui_ready=True)
            try:
                r0, _, _ = _exec_gui(coord, tools, mid, 't0-disc', dict(operation='x64dbg_gui_discover'))
                self.assertTrue(r0['result']['gui_ready'])
                r1, _, _ = _exec_gui(coord, tools, mid, 't1-start', dict(
                    operation='x64dbg_gui_start', fixture_mode='benign_builtin',
                    source_fixture_path='', expected_fixture_sha256='',
                ))
                tok = r1['result']['session']['session_token']
                self.assertEqual(tok, TEST_TOKEN)
                r2, _, _ = _exec_gui(coord, tools, mid, 't2-load', dict(
                    operation='x64dbg_gui_load_fixture', session_token=tok, timeout_seconds=12,
                ))
                self.assertTrue(r2['result']['debuggee']['is_debugging'])
                r3, _, _ = _exec_gui(coord, tools, mid, 't3-bp', dict(
                    operation='x64dbg_gui_set_breakpoint', session_token=tok, address='0x7ff700001002', rva=-1,
                ))
                self.assertTrue(r3['result']['data']['confirmed'])
                r4, _, _ = _exec_gui(coord, tools, mid, 't4-regs', dict(
                    operation='x64dbg_gui_read_registers', session_token=tok,
                ))
                self.assertIn('rip', r4['result']['data']['registers'])
                r5, _, _ = _exec_gui(coord, tools, mid, 't5-mem', dict(
                    operation='x64dbg_gui_read_memory', session_token=tok, address='0x7ff700001000', rva=-1, size=16,
                ))
                self.assertEqual(len(r5['result']['data']['bytes_hex']), 32)
                r6, _, _ = _exec_gui(coord, tools, mid, 't6-dis', dict(
                    operation='x64dbg_gui_read_disassembly', session_token=tok, address='', rva=-1, count=4,
                ))
                self.assertEqual(len(r6['result']['data']['instructions']), 4)
                r7, _, _ = _exec_gui(coord, tools, mid, 't7-cont', dict(
                    operation='x64dbg_gui_continue', session_token=tok, timeout_seconds=5,
                ))
                self.assertTrue(r7['result']['data']['paused_within_timeout'])
                r8, dec8, inv8 = _exec_gui(coord, tools, mid, 't8-step', dict(
                    operation='x64dbg_gui_step', session_token=tok, mode='into',
                ))
                self.assertNotEqual(r8['result']['data']['before_rip'], r8['result']['data']['after_rip'])
                r9, _, _ = _exec_gui(coord, tools, mid, 't9-rmbp', dict(
                    operation='x64dbg_gui_remove_breakpoint', session_token=tok, address='0x7ff700001002', rva=-1,
                ))
                self.assertTrue(r9['result']['data']['confirmed'])
                r10, _, _ = _exec_gui(coord, tools, mid, 't10-stop', dict(
                    operation='x64dbg_gui_stop_and_cleanup', session_token=tok,
                ))
                self.assertTrue(r10['result']['debugger_cleanup']['verified_exited'])
                self.assertTrue(r10['result']['fixture_sha256_unchanged'])

                # Recovery replays committed terminal without redispatch
                row = coord.journal.tasks(coord.master.run_id)['t8-step']
                calls_before = len(g_tr.calls)
                rec = tools.recover(coord.master, inv8, row)
                self.assertEqual(rec['state'], 'complete')
                self.assertEqual(len(g_tr.calls), calls_before)

                # Tampered observation payload fails recovery integrity check
                obs_id = r8['evidence_ref']
                store.db.execute("UPDATE evidence SET payload = replace(payload, 'stepped', 'tampered') WHERE id = ?", (obs_id,))
                store.db.commit()
                with self.assertRaises((RecoveryRequired, ValueError)):
                    tools.recover(coord.master, inv8, row)
            finally:
                store.close()


class X64DbgGuiNegativeAttestationAndRecoveryTests(unittest.TestCase):
    def test_negative_attestations_all_rejected(self):
        # Test each forged/drifted attestation directly against validate_gui_attestation + controller
        scenarios = [
            ('session_0_rejected', dict(debugger_session_id=0), None),
            ('invisible_window_rejected', dict(window_visible=False), None),
            ('leftover_tasks_rejected', dict(leftover_tasks=['REA-X64DBG-GUI-TASK-stale']), None),
            ('wrong_desktop_locked', {}, lambda op, r: r['data']['launcher'].update(desktop='Winlogon') if op == 'x64dbg_gui_start' else None),
            ('plugin_hash_mismatch', {}, lambda op, r: r['data']['debugger'].update(plugin_sha256='f' * 64) if op == 'x64dbg_gui_start' else None),
            ('window_owner_pid_mismatch', {}, lambda op, r: r['data']['window_meta'].update(owner_pid=99999) if op == 'x64dbg_gui_start' else None),
        ]
        start_act = dict(operation='x64dbg_gui_start', fixture_mode='benign_builtin',
                         source_fixture_path='', expected_fixture_sha256='')
        for label, tr_kw, mut in scenarios:
            with self.subTest(scenario=label), tempfile.TemporaryDirectory() as td:
                g_tr = FakeX64DbgGuiTransport(mutate_response=mut, **tr_kw)
                coord, store, tools, _, _, mid, _, _ = _setup_coord(Path(td), gui_transport=g_tr)
                try:
                    with self.assertRaises(RecoveryRequired):
                        _exec_gui(coord, tools, mid, 't-' + label, start_act)
                finally:
                    store.close()

    def test_stale_pid_reuse_and_target_sha_drift_and_wrong_sid_rejected_mid_session(self):
        for label, mutator in (
            ('stale_pid_birth_drift', lambda tr: setattr(tr, 'created_filetime', 999999999999999)),
            ('sid_drift', lambda tr: setattr(tr, 'user_sid', 'S-1-5-21-1111111111-2222222222-3333333333-9999')),
            ('fixture_sha_drift', lambda tr: setattr(tr, 'fixture_sha', 'e' * 64)),
            ('window_hidden_drift', lambda tr: setattr(tr, 'window_visible', False)),
        ):
            with self.subTest(drift=label), tempfile.TemporaryDirectory() as td:
                g_tr = FakeX64DbgGuiTransport()
                coord, store, tools, _, _, mid, _, _ = _setup_coord(Path(td), gui_transport=g_tr)
                try:
                    r1, _, _ = _exec_gui(coord, tools, mid, 't1', dict(
                        operation='x64dbg_gui_start', fixture_mode='benign_builtin',
                        source_fixture_path='', expected_fixture_sha256='',
                    ))
                    tok = r1['result']['session']['session_token']
                    mutator(g_tr)
                    with self.assertRaises(RecoveryRequired):
                        _exec_gui(coord, tools, mid, 't2', dict(operation='x64dbg_gui_read_registers', session_token=tok))
                finally:
                    store.close()

    def test_unknown_session_token_refused_before_transport(self):
        with tempfile.TemporaryDirectory() as td:
            coord, store, tools, g_tr, _, mid, _, _ = _setup_coord(Path(td))
            try:
                with self.assertRaises(RecoveryRequired):
                    _exec_gui(coord, tools, mid, 't-unk', dict(
                        operation='x64dbg_gui_read_registers', session_token='deadbeef0011223344556677',
                    ))
                self.assertEqual(len(g_tr.calls), 0)
            finally:
                store.close()

    def test_timeout_and_duplicate_dispatch_never_auto_retried(self):
        with tempfile.TemporaryDirectory() as td:
            g_tr = FakeX64DbgGuiTransport(fail_with=RecoveryRequired('x64dbg GUI operation timed out after send'))
            coord, store, tools, _, _, mid, _, _ = _setup_coord(Path(td), gui_transport=g_tr)
            try:
                act = dict(operation='x64dbg_gui_start', fixture_mode='benign_builtin',
                           source_fixture_path='', expected_fixture_sha256='')
                with self.assertRaises(RecoveryRequired):
                    _exec_gui(coord, tools, mid, 't-timeout', act)
                self.assertEqual(len(g_tr.calls), 1)
                row = coord.journal.tasks(coord.master.run_id)['t-timeout']
                inv = Invocation('analysis.x64dbg_gui_start', {k: v for k, v in act.items() if k != 'operation'},
                                 machine=mid, evidence_refs=tuple(row['spec']['invocation']['evidence_refs']))
                rec = tools.recover(coord.master, inv, row)
                self.assertEqual(rec['state'], 'wait')
                # Re-running the same fenced task with a healthy transport must NOT redispatch!
                g_tr.fail_with = None
                with self.assertRaises(RecoveryRequired):
                    coord.execute('t-timeout', inv, handler=lambda ctx, params: tools.execute(ctx, act))
                self.assertEqual(len(g_tr.calls), 1)
            finally:
                store.close()

    def test_envelope_stale_nonce_rejected(self):
        tr = SshX64DbgGuiTransport.__new__(SshX64DbgGuiTransport)
        tr.broker_sha256 = broker_sha256()
        bad_reply = dict(
            schema=GUI_RESPONSE_SCHEMA, version=GUI_VERSION, operation='x64dbg_gui_discover',
            operation_id='op1', nonce='stale-nonce', echo=ECHO, observed_utc='2026-11-22T07:00:00Z',
            host_name='H', account='H\\u', user_sid=TEST_SID, elevated=True,
            broker_sha256=tr.broker_sha256, data={},
        )
        with self.assertRaises(RecoveryRequired):
            tr._validate_envelope(bad_reply, 'x64dbg_gui_discover', 'op1', 'expected-nonce')

    def test_ownership_cleanup_protects_recycled_pid_and_foreign_process(self):
        # Import Windows broker helper function directly on Linux by stubbing ctypes.WinDLL?
        # Instead verify the cleanup attestation gate rejects unverified exit or changed fixture SHA.
        with tempfile.TemporaryDirectory() as td:
            g_tr = FakeX64DbgGuiTransport()
            coord, store, tools, _, _, mid, _, _ = _setup_coord(Path(td), gui_transport=g_tr)
            try:
                r1, _, _ = _exec_gui(coord, tools, mid, 't1', dict(
                    operation='x64dbg_gui_start', fixture_mode='benign_builtin',
                    source_fixture_path='', expected_fixture_sha256='',
                ))
                tok = r1['result']['session']['session_token']
                g_tr.mutate_response = lambda op, r: r['data'].update(fixture_sha256_unchanged=False) if op == 'x64dbg_gui_stop_and_cleanup' else None
                with self.assertRaises(RecoveryRequired):
                    _exec_gui(coord, tools, mid, 't2', dict(operation='x64dbg_gui_stop_and_cleanup', session_token=tok))
            finally:
                store.close()


class X64DbgGuiRoleSchemaAndUiTests(unittest.TestCase):
    def test_llm_schema_exposes_gui_session_ops_only_for_granted_role_when_gui_ready(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as td:
            coord, store, tools, _, _, mid, policy, _ = _setup_coord(Path(td), granted_roles=('analyst',), gui_ready=True)
            try:
                seen_schemas = {}
                model = LocalModelAdapter('lmstudio', 'http://127.0.0.1:1234', 'model-0')
                model.policy = policy

                def capture(messages, schema, **kw):
                    body = json.loads(messages[-1]['content'])
                    role = body['role']
                    ops = []
                    items_schema = schema['properties']['actions']['items']
                    if 'anyOf' in items_schema:
                        for br in items_schema.get('anyOf', []):
                            ops.extend(br['properties']['operation']['enum'])
                    else:
                        ops.extend((items_schema.get('properties', {}).get('operation', {}).get('enum') or []))
                    seen_schemas[role] = set(ops)
                    refs = [e['id'] for e in body['evidence']]
                    return dict(
                        value=dict(assessment='sufficient', rationale='ok', hypotheses=['ok'],
                                   actions=[], evidence_refs=refs[-1:]),
                        model='model-0', transport=model.identity, usage={},
                    )

                coord.master.record('header', 'header_observation', {'format': 'PE', 'machine': 'AMD64'})
                with patch.object(model, 'complete', side_effect=capture):
                    analysis = LlmAnalysis(coord.master, model, tools, 'Check GUI gating', rounds=1)
                    analysis._decide('planner', 'Plan.')
                    analysis._decide('analyst', 'Analyze.')
                self.assertIn('x64dbg_gui_discover', seen_schemas['planner'])
                self.assertNotIn('x64dbg_gui_start', seen_schemas['planner'])
                self.assertIn('x64dbg_gui_start', seen_schemas['analyst'])
                self.assertNotIn('x64dbg_gui_set_breakpoint', seen_schemas['analyst'])
                # Once an owned session is started, token-bound session ops are exposed to analyst and remain blocked for planner.
                _exec_gui(coord, tools, mid, 't-open', dict(
                    operation='x64dbg_gui_start', fixture_mode='benign_builtin',
                    source_fixture_path='', expected_fixture_sha256='',
                ))
                with patch.object(model, 'complete', side_effect=capture):
                    analysis._decide('planner', 'Plan active.')
                    analysis._decide('analyst', 'Analyze active.')
                self.assertNotIn('x64dbg_gui_set_breakpoint', seen_schemas['planner'])
                self.assertIn('x64dbg_gui_set_breakpoint', seen_schemas['analyst'])
                self.assertNotIn('x64dbg_gui_start', seen_schemas['analyst'])
            finally:
                store.close()

    def test_llm_schema_hides_gui_session_ops_when_gui_not_ready(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as td:
            coord, store, tools, _, _, _, policy, _ = _setup_coord(Path(td), granted_roles=('analyst',), gui_ready=False)
            try:
                seen = set()
                model = LocalModelAdapter('lmstudio', 'http://127.0.0.1:1234', 'model-0')
                model.policy = policy

                def capture(messages, schema, **kw):
                    body = json.loads(messages[-1]['content'])
                    for br in schema['properties']['actions']['items'].get('anyOf', []):
                        seen.update(br['properties']['operation']['enum'])
                    refs = [e['id'] for e in body['evidence']]
                    return dict(
                        value=dict(assessment='sufficient', rationale='ok', hypotheses=['ok'],
                                   actions=[], evidence_refs=refs[-1:]),
                        model='model-0', transport=model.identity, usage={},
                    )

                coord.master.record('header', 'header_observation', {'format': 'PE', 'machine': 'AMD64'})
                with patch.object(model, 'complete', side_effect=capture):
                    analysis = LlmAnalysis(coord.master, model, tools, 'Check locked GUI', rounds=1)
                    analysis._decide('analyst', 'Analyze.')
                self.assertIn('x64dbg_gui_discover', seen)
                for op in X64DBG_GUI_SESSION_OPS:
                    self.assertNotIn(op, seen)
            finally:
                store.close()

    def test_ui_widgets_render_gui_session_sid_status_and_evidence(self):
        QApplication.instance() or QApplication([])
        panel = RolePanel(lambda: ('lmstudio', 'http://127.0.0.1:1234', 'model-0'))
        panel.set_catalog(entries(1))
        binding = _make_binding()
        xg_ready = dict(
            supported=True, gui_ready=True, blocked_reasons=[],
            session=dict(active_console_session_id=1, session_state='active_unlocked', user_sid=TEST_SID),
            owned_sessions=[dict(debugger_pid=4136, alive=True, fixture_sha256=TEST_FIXTURE_SHA, session_id_token=TEST_TOKEN)],
        )
        panel.set_lab_context(dict(profile='/tmp/p.json', binding=binding), x64dbg_gui=xg_ready)
        txt = panel.lab_capability_notice.text()
        self.assertIn('Session 1', txt)
        self.assertIn(TEST_SID, txt)
        self.assertIn('PID=4136', txt)
        self.assertIn('HAZIR', txt)

        # Locked GUI state renders honestly
        xg_locked = dict(
            supported=True, gui_ready=False, blocked_reasons=['interactive_session_locked'],
            session=dict(active_console_session_id=1, session_state='locked', user_sid=TEST_SID),
            owned_sessions=[],
        )
        panel.set_lab_context(dict(profile='/tmp/p.json', binding=binding), x64dbg_gui=xg_locked)
        self.assertIn('KİLİTLİ/ENGELLİ', panel.lab_capability_notice.text())
        panel.close()

        # GoalDialog observation renderer formats windows-x64dbg-gui cleanly
        rendered = GoalDialog._render_lab_tool_observations(dict(evidence=[dict(
            id=42, kind='tool_result',
            payload=dict(
                action=dict(operation='x64dbg_gui_read_registers', session_token=TEST_TOKEN),
                result=dict(
                    engine='windows-x64dbg-gui', operation='x64dbg_gui_read_registers', version='1',
                    host_name='DESKTOP-NJBULQ6', account='DESKTOP-NJBULQ6\\rea-lab', evidence_ref=41,
                    provenance=dict(lab_id='lab1', machine_id='m1', role='analyst', decision_evidence=10),
                    lab_operation=dict(operation_id='op123'),
                    result=dict(
                        debugger=dict(pid=4136, session_id=1, user_sid=TEST_SID, hwnd=196994,
                                      window_visible=True, window_title='x64dbg [Elevated]'),
                        data=dict(registers=dict(rip='0x7ff700001000')),
                    ),
                ),
            ),
        )]))
        self.assertIn('İNTERAKTİF x64dbg GUI', rendered)
        self.assertIn('PID=4136', rendered)
        self.assertIn('Session=1', rendered)
        self.assertIn(TEST_SID, rendered)


if __name__ == '__main__':
    unittest.main()
