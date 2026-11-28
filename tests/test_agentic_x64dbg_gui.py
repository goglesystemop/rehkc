"""Agent-driven multi-step interactive x64dbg GUI orchestration & negative tests.

NOTE ON MOCKED MODEL LABEL:
All tests in this module use an explicitly labelled deterministic mocked model
adapter (and mocked Session 1 GUI transport) running through the REAL
LlmAnalysis role orchestration loop, RunCoordinator SQLite journal,
rea.role-policy/2 authorization, RoleModels, and GoalDialog UI.
Real LLM + live VM116 Session 1 acceptance is executed and archived separately.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

os.environ['QT_QPA_PLATFORM'] = 'offscreen'
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tests'))

from PyQt5.QtWidgets import QApplication

from rea_decision_repair import DecisionRejected, validate_decision
from rea_durable_analysis import configuration_for, local_authority, registry_for
from rea_inference import ProviderRejected
from rea_lab_tools import LabInterventionTools
from rea_lab_x64dbg_gui import (
    X64DBG_GUI_SESSION_OPS,
    validate_x64dbg_gui_action,
)
from rea_llm_orchestration import LlmAnalysis
from rea_model_adapter import LocalModelAdapter
from rea_model_capabilities import LEGACY, enrich_profile
from rea_operations import Invocation, fingerprint
from rea_orchestrator import AnalysisStopped, EvidenceStore
from rea_quality_routing import register_routing_operations
from rea_role_policy import AUTHORITY, ROLES, SCHEMA, admit_native, make_roles, validate_policy
from rea_run_coordinator import RunCoordinator
from rea_task_store import RecoveryRequired
from rehkc_goal_ui import GoalDialog
from test_lab_tools_integration import FakeSshToolTransport
from test_x64dbg_gui_integration import (
    TEST_SID,
    TEST_TOKEN,
    FakeX64DbgGuiTransport,
    _exec_gui,
    _make_base_tools,
    _make_binding,
    _make_policy,
    _setup_coord,
)

_QAPP = QApplication.instance() or QApplication([])


class StatefulBranchGuiTransport(FakeX64DbgGuiTransport):
    """Stateful mocked Session 1 GUI transport simulating ASLR + branch-dependent stepping."""

    def __init__(self, *, aslr_base=0x7ff6a1000000, branch_variant='taken_add', **kw):
        super().__init__(**kw)
        self.base = aslr_base
        self.entry_rip = aslr_base + 0x1010
        self.rip = self.entry_rip
        self.branch_variant = branch_variant
        self.pause_seq = 0
        self.breakpoints = set()
        self.rax = 0x0
        self.rcx = 0x7 if branch_variant == 'taken_add' else 0x1
        self.rdx = 0x3 if branch_variant == 'taken_add' else 0x4
        self.rsp = 0x14fe00
        self.loaded = False
        self.closed = False

        if branch_variant == 'taken_add':
            # rea_gui_fixture_eval(7, 3) -> (7*3)+3 = 24 (0x18)
            self.program = [
                (self.entry_rip + 0x0, 3, '4889cb', 'mov rbx, rcx', False, False),
                (self.entry_rip + 0x3, 4, '486bc103', 'imul rax, rcx, 0x3', False, False),
                (self.entry_rip + 0x7, 3, '4801d0', 'add rax, rdx', False, False),
                (self.entry_rip + 0xa, 1, 'c3', 'ret', False, False),
            ]
        else:
            # counterfactual branch: rea_gui_fixture_eval(1, 4) -> (1*3)-4 = -1 (0xffffffffffffffff)
            self.program = [
                (self.entry_rip + 0x0, 3, '4889cb', 'mov rbx, rcx', False, False),
                (self.entry_rip + 0x3, 4, '486bc103', 'imul rax, rcx, 0x3', False, False),
                (self.entry_rip + 0x7, 3, '4829d0', 'sub rax, rdx', False, False),
                (self.entry_rip + 0xa, 1, 'c3', 'ret', False, False),
            ]

    def _insn_at(self, addr):
        for row in self.program:
            if row[0] == addr:
                return row
        return self.program[-1]

    def invoke(self, operation, operation_id, broker_request, *, timeout=60, check=lambda: None):
        prev_rip = self.rip
        out = super().invoke(operation, operation_id, broker_request, timeout=timeout, check=check)
        self.rip = prev_rip
        data = out['response']['data']
        if operation == 'x64dbg_gui_stop_and_cleanup':
            self.closed = True
            return out
        if operation in ('x64dbg_gui_discover', 'x64dbg_gui_start'):
            return out

        ipc_op = broker_request['ipc_op']
        if ipc_op == 'load_fixture':
            self.loaded = True
            self.rip = self.entry_rip
            self.pause_seq = 2
            data['debuggee']['module_base'] = hex(self.base)
            data['debuggee']['pause_seq'] = self.pause_seq
            data['data']['module_base'] = hex(self.base)
            data['data']['entry_rip'] = hex(self.entry_rip)
        elif ipc_op == 'read_registers':
            data['debuggee']['pause_seq'] = self.pause_seq
            data['debuggee']['module_base'] = hex(self.base)
            data['data']['registers'] = dict(
                rip=hex(self.rip), rsp=hex(self.rsp), rbp='0x14fe20',
                rax=hex(self.rax & 0xFFFFFFFFFFFFFFFF), rbx='0x0',
                rcx=hex(self.rcx), rdx=hex(self.rdx), eflags='0x246',
            )
            data['data']['module_base'] = hex(self.base)
        elif ipc_op == 'read_disassembly':
            cnt = broker_request.get('count', 4)
            start = int(broker_request['address'], 16) if broker_request.get('address') else self.rip
            insns = [
                dict(address=hex(a), size=sz, bytes_hex=bh, instruction=txt, branch=br, call=cl)
                for (a, sz, bh, txt, br, cl) in self.program if a >= start
            ][:cnt]
            if not insns:
                a, sz, bh, txt, br, cl = self.program[-1]
                insns = [dict(address=hex(a), size=sz, bytes_hex=bh, instruction=txt, branch=br, call=cl)]
            data['debuggee']['pause_seq'] = self.pause_seq
            data['data'] = dict(start_address=hex(start), instructions=insns)
        elif ipc_op == 'set_breakpoint':
            addr = int(broker_request['address'], 16) if broker_request.get('address') else (self.base + broker_request['rva'])
            self.breakpoints.add(addr)
            data['debuggee']['pause_seq'] = self.pause_seq
            data['data'] = dict(address=hex(addr), module_base=hex(self.base), confirmed=True)
        elif ipc_op == 'remove_breakpoint':
            addr = int(broker_request['address'], 16) if broker_request.get('address') else (self.base + broker_request['rva'])
            self.breakpoints.discard(addr)
            data['debuggee']['pause_seq'] = self.pause_seq
            data['data'] = dict(address=hex(addr), module_base=hex(self.base), confirmed=True)
        elif ipc_op == 'continue':
            before = self.rip
            hits = sorted(a for a in self.breakpoints if a > self.rip)
            target = hits[0] if hits else self.program[-1][0]
            # Simulate executing intermediate instructions up to target BP
            for (a, sz, bh, txt, br, cl) in self.program:
                if before <= a < target:
                    if txt.startswith('imul rax, rcx, 0x3'):
                        self.rax = self.rcx * 3
                    elif txt == 'add rax, rdx':
                        self.rax += self.rdx
                    elif txt == 'sub rax, rdx':
                        self.rax -= self.rdx
            self.rip = target
            self.pause_seq += 2
            data['debuggee']['pause_seq'] = self.pause_seq
            data['debuggee']['last_event'] = 'paused'
            data['debuggee']['last_bp_addr'] = hex(target)
            data['data'] = dict(
                before_rip=hex(before), after_rip=hex(self.rip),
                paused_within_timeout=True, is_debugging=True, is_running=False,
            )
        elif ipc_op in ('step_into', 'step_over'):
            before = self.rip
            cur = self._insn_at(before)
            txt = cur[3]
            if txt.startswith('imul rax, rcx, 0x3'):
                self.rax = self.rcx * 3
            elif txt == 'add rax, rdx':
                self.rax += self.rdx
            elif txt == 'sub rax, rdx':
                self.rax -= self.rdx
            self.rip = before + cur[1]
            self.pause_seq += 2
            nxt = self._insn_at(self.rip)
            data['debuggee']['pause_seq'] = self.pause_seq
            data['debuggee']['last_event'] = 'stepped'
            data['data'] = dict(
                mode='into' if ipc_op == 'step_into' else 'over',
                before_rip=hex(before), after_rip=hex(self.rip),
                eflags='0x206', tid=9002, next_instruction=nxt[3],
            )
        return out


def _make_role_policy(target_sha, *, granted_roles=('analyst',), calls_per_role=5):
    prof = enrich_profile(dict(
        provider='lmstudio',
        base='http://127.0.0.1:1234',
        model='mock-gemma4-12b',
        context=16384,
        runtime={'id': 'mock-gemma4-12b', 'config': {'context_length': 16384}},
    ))
    pid = fingerprint(prof)
    roles = {}
    for role in ROLES:
        roles[role] = dict(
            profile=pid,
            mode='manual',
            locked=True,
            reasoning=LEGACY,
            calls=calls_per_role if role in ('planner', 'analyst', 'analyst-review', 'critic') else 1,
            full_intervention=(role in granted_roles),
            rule='manual-pinned',
        )
    grant = copy.deepcopy(AUTHORITY)
    grant['full_intervention'] = any(r['full_intervention'] for r in roles.values())
    doc = dict(
        schema=SCHEMA,
        target_sha256=target_sha,
        roles=roles,
        profiles={pid: prof},
        authority=grant,
        transfer=dict(allow_goal=False, allow_excerpts=False, allow_task_scope=False),
    )
    return validate_policy(doc, target_sha)


def _dynamic_mock_model_controller(adapter, messages, schema=None, **kw):
    """Explicitly mocked deterministic multi-step model observing preceding GUI receipts."""
    body = json.loads(messages[-1]['content'])
    role = body['role']
    gui = body.get('x64dbg_gui_state') or {}
    active = gui.get('active_session')
    req_refs = list(body.get('decision_constraints', {}).get('required_evidence_refs') or ())
    ev_ids = [e['id'] for e in body.get('evidence') or ()]
    refs = list(dict.fromkeys([*req_refs, *(ev_ids[-2:] if ev_ids else [])]))

    # Determine phase solely from observed x64dbg_gui_state (no hardcoded addresses!).
    actions = []
    assessment = 'insufficient'
    rationale = ''
    hypotheses = []

    if active is None:
        if gui.get('closed_sessions_count', 0) > 0:
            assessment = 'sufficient'
            rationale = f'{role}: Session 1 debugging and cleanup verified in preceding receipts.'
            hypotheses = ['Observed breakpoint hit, step register delta, and clean session teardown.']
        else:
            rationale = f'{role}: Start owned benign_builtin x64dbg GUI session in Session 1.'
            hypotheses = ['Starting owned benign fixture provides an authenticated session_token.']
            if role == 'analyst':
                actions = [dict(
                    operation='x64dbg_gui_start',
                    fixture_mode='benign_builtin',
                    source_fixture_path='',
                    expected_fixture_sha256='',
                )]
            elif role == 'planner':
                actions = [dict(operation='x64dbg_gui_discover')]
    else:
        tok = active['session_token']
        if not active.get('debuggee_loaded'):
            rationale = f'{role}: Load owned fixture and inspect initial registers and disassembly.'
            hypotheses = ['Loading fixture reveals ASLR module_base and initial instructions.']
            if role == 'analyst':
                actions = [
                    dict(operation='x64dbg_gui_load_fixture', session_token=tok, timeout_seconds=12),
                    dict(operation='x64dbg_gui_read_registers', session_token=tok),
                    dict(operation='x64dbg_gui_read_disassembly', session_token=tok, address='', rva=-1, count=4),
                ]
        elif not active.get('last_bp_addr'):
            # Select breakpoint dynamically from observed disassembly (pick add/sub arithmetic insn)!
            obs_ins = active.get('observed_instructions') or []
            target_insn = next(
                (ins for ins in obs_ins if ins['instruction'].startswith(('add ', 'sub '))),
                obs_ins[1] if len(obs_ins) > 1 else obs_ins[0],
            )
            bp_addr = target_insn['address']
            rationale = (
                f"{role}: Observed {target_insn['instruction']} at {bp_addr}; "
                'set BP, continue to hit, step into, and re-read registers.'
            )
            hypotheses = [f"Stepping across {target_insn['instruction']} at {bp_addr} will update RAX and RIP."]
            if role == 'analyst':
                actions = [
                    dict(operation='x64dbg_gui_set_breakpoint', session_token=tok, address=bp_addr, rva=-1),
                    dict(operation='x64dbg_gui_continue', session_token=tok, timeout_seconds=5),
                    dict(operation='x64dbg_gui_step', session_token=tok, mode='into'),
                    dict(operation='x64dbg_gui_read_registers', session_token=tok),
                ]
        else:
            # Breakpoint hit & step observed -> clean up BP and close session
            bps = active.get('active_breakpoints') or []
            rax_val = (active.get('recent_registers') or {}).get('rax', '?')
            rationale = f'{role}: Post-step RAX={rax_val} observed; remove BP and stop_and_cleanup.'
            hypotheses = [f'Observed post-step RAX={rax_val}; cleanup required before closure.']
            if role == 'analyst':
                for bp in bps[:1]:
                    actions.append(dict(operation='x64dbg_gui_remove_breakpoint', session_token=tok, address=bp, rva=-1))
                actions.append(dict(operation='x64dbg_gui_stop_and_cleanup', session_token=tok))

    val = dict(
        rationale=rationale,
        evidence_refs=refs,
        hypotheses=hypotheses,
        actions=actions,
        assessment=assessment,
        claims=[],
    )
    if role == 'critic' and assessment == 'insufficient':
        val['missing_requirements'] = ['Complete remaining debugging/cleanup step before final closure.']
    validate_decision(val, schema, req_refs, None)
    return dict(
        value=val,
        model=adapter.model,
        transport=adapter.identity,
        usage={'prompt_tokens': 120, 'completion_tokens': 60},
        elapsed=0.04,
    )


class AgenticMultiStepX64DbgGuiTests(unittest.TestCase):
    """End-to-end mocked-model tests through real LlmAnalysis + RoleModels + RunCoordinator."""

    def _run_workflow(self, tmp_path, *, transport, granted_roles=('analyst',), rounds=4,
                      complete_fn=_dynamic_mock_model_controller, resume=None, gui_ready=True):
        target = tmp_path / 'sample.exe'
        if not target.exists():
            target.write_bytes(b'MZ' + b'A' * 128)
        sha = hashlib.sha256(target.read_bytes()).hexdigest()
        binding = _make_binding()
        base = _make_base_tools(binding)
        tools = LabInterventionTools(
            None, binding, base,
            ssh_transport=FakeSshToolTransport(),
            enable_x64dbg_gui=True,
            gui_transport=transport,
            gui_ready=gui_ready,
        )
        policy = _make_role_policy(sha, granted_roles=granted_roles)
        roles, _ = make_roles(policy, sha)
        reg = registry_for(tools, roles)
        register_routing_operations(reg)
        cfg = dict(
            configuration_for(tools, roles, 'Debug owned benign fixture in Session 1 x64dbg GUI', rounds=rounds),
            workflow='rea.goal-static/1',
            native_dispatch_limit=2,
            role_policy=policy,
            role_models=roles.identity,
            lab_selection=binding,
            review_order='analysis_before_critic',
        )
        machine_id = binding['worker']['machine_id']
        store = EvidenceStore(tmp_path / 'state.sqlite')
        coord = None
        try:
            coord = RunCoordinator(
                target, store, reg, local_authority(reg, machine_id),
                run_id=resume, configuration=cfg,
                budgets=dict(model_calls=24, tokens=1048576, active_ms=14400000),
            )
            roles.bind(coord, lambda *a: dict(state='mock_prepared'))
            with patch.object(LocalModelAdapter, 'complete', autospec=True, side_effect=complete_fn):
                report = LlmAnalysis(
                    coord.master, roles, tools,
                    'Debug owned benign fixture in Session 1 x64dbg GUI',
                    rounds=rounds, ordered_review=True,
                ).run()
            coord.close(completed=report['status'] not in ('paused', 'aborted'),
                        reason=report.get('reason') or 'done')
            report['durable_state'] = coord.journal.run(coord.run_id)['state']
            return report, coord.run_id, tools, store
        finally:
            if coord is not None:
                coord.close()
            store.close()

    def test_multi_step_model_driven_debugging_with_counterfactual_aslr_branches(self):
        """Four sequential rounds where model observes ASLR disassembly, picks branch insn BP, hits, steps, reads changed RAX, and cleans up."""
        for variant, aslr_base, expected_bp_offset, expected_rax in (
            ('taken_add', 0x7ff6a1000000, 0x1017, '0x18'),
            ('counterfactual_sub', 0x7ff6b2200000, 0x1017, '0xffffffffffffffff'),
        ):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as td:
                tr = StatefulBranchGuiTransport(aslr_base=aslr_base, branch_variant=variant)
                report, run_id, _, _ = self._run_workflow(Path(td), transport=tr, rounds=4)

                self.assertEqual(report['status'], 'partial')
                self.assertEqual(report['durable_state'], 'completed')
                self.assertEqual(report['budget']['stop_reason'], 'critic_sufficient')
                self.assertEqual(report['budget']['normal_rounds_completed'], 4)
                # Exact causal sequence executed strictly in order!
                ops = [c['operation'] for c in tr.calls]
                self.assertEqual(ops, [
                    'x64dbg_gui_start',
                    'x64dbg_gui_load_fixture',
                    'x64dbg_gui_read_registers',
                    'x64dbg_gui_read_disassembly',
                    'x64dbg_gui_set_breakpoint',
                    'x64dbg_gui_continue',
                    'x64dbg_gui_step',
                    'x64dbg_gui_read_registers',
                    'x64dbg_gui_remove_breakpoint',
                    'x64dbg_gui_stop_and_cleanup',
                ])
                # Verify breakpoint address came from observed ASLR disassembly, not hardcoded!
                bp_call = next(c for c in tr.calls if c['operation'] == 'x64dbg_gui_set_breakpoint')
                self.assertEqual(bp_call['broker_request']['address'], hex(aslr_base + expected_bp_offset))
                # Verify post-step read_registers observed the branch-specific RAX delta
                reg_obs = [
                    e['payload']['result']['data']['registers']['rax']
                    for e in report['evidence']
                    if e['kind'] == 'x64dbg_gui_observation' and e['payload']['operation'] == 'x64dbg_gui_read_registers'
                ]
                self.assertEqual(reg_obs, ['0x0', expected_rax])
                # Verify Critic transitioned insufficient -> ... -> sufficient with causal citations
                critics = [e for e in report['evidence'] if e['kind'] == 'agent_decision' and e['agent'] == 'critic']
                self.assertEqual(len(critics), 4)
                self.assertEqual([c['payload']['decision']['assessment'] for c in critics],
                                 ['insufficient', 'insufficient', 'insufficient', 'sufficient'])
                self.assertTrue(tr.closed)
                # SQLite integrity
                with sqlite3.connect(Path(td) / 'state.sqlite') as db:
                    self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0], 'ok')

    def test_schema_pins_active_session_token_and_rejects_forged_token_or_fake_refs(self):
        """Once session opens, JSON Schema pins session_token to exact owned token and rejects forged tokens or fake evidence IDs."""
        with tempfile.TemporaryDirectory() as td:
            tr = StatefulBranchGuiTransport()
            seen_token_enums = []

            def inspecting_model(adapter, messages, schema=None, **kw):
                body = json.loads(messages[-1]['content'])
                role = body['role']
                gui = body.get('x64dbg_gui_state') or {}
                if role == 'analyst' and gui.get('active_session'):
                    for br in schema['properties']['actions']['items'].get('anyOf', []):
                        props = br.get('properties') or {}
                        if 'session_token' in props:
                            seen_token_enums.append(props['session_token'])
                            break
                    # Forged arbitrary session token must fail validate_decision!
                    bad_tok = dict(
                        rationale='Try forged token',
                        evidence_refs=[body['evidence'][-1]['id']],
                        hypotheses=['h'],
                        actions=[dict(operation='x64dbg_gui_read_registers', session_token='deadbeef0011223344556677')],
                        assessment='insufficient',
                        claims=[],
                    )
                    with self.assertRaises(DecisionRejected):
                        validate_decision(bad_tok, schema, (), None)
                    # Fake evidence_ref must fail validate_decision!
                    bad_ref = dict(
                        rationale='Cite fake evidence',
                        evidence_refs=[999999],
                        hypotheses=['h'],
                        actions=[],
                        assessment='insufficient',
                        claims=[],
                    )
                    with self.assertRaises(DecisionRejected):
                        validate_decision(bad_ref, schema, (), None)
                return _dynamic_mock_model_controller(adapter, messages, schema=schema, **kw)

            report, _, _, _ = self._run_workflow(Path(td), transport=tr, rounds=4, complete_fn=inspecting_model)
            self.assertEqual(report['durable_state'], 'completed')
            self.assertTrue(seen_token_enums)
            self.assertTrue(all(e == {'type': 'string', 'enum': [TEST_TOKEN]} for e in seen_token_enums))

    def test_lifecycle_safety_net_cleans_up_on_model_omission_and_on_abort_or_pause(self):
        """Owned VM session is deterministically cleaned up if model forgets stop_and_cleanup OR run pauses/aborts mid-session."""
        # Case A: Model forgets to clean up after Round 1 (1-round run ends with open session)
        with tempfile.TemporaryDirectory() as td:
            tr = StatefulBranchGuiTransport()
            report, _, _, _ = self._run_workflow(Path(td), transport=tr, rounds=1)
            self.assertTrue(tr.closed, 'Safety net must close owned session when model omits cleanup')
            self.assertEqual(tr.calls[-1]['operation'], 'x64dbg_gui_stop_and_cleanup')
            cleanups = [e for e in report['evidence'] if e['kind'] == 'x64dbg_gui_cleanup']
            self.assertEqual(len(cleanups), 1)
            self.assertEqual(cleanups[0]['payload']['cleanup_origin'], 'lifecycle_safety_net')
            self.assertEqual(cleanups[0]['payload']['status'], 'cleaned')

        # Case B: ProviderRejected mid-session (Round 2 analyst fails -> run pauses -> safety net cleans up)
        with tempfile.TemporaryDirectory() as td:
            tr = StatefulBranchGuiTransport()
            def fail_in_round2(adapter, messages, schema=None, **kw):
                body = json.loads(messages[-1]['content'])
                gui = body.get('x64dbg_gui_state') or {}
                if body['role'] == 'analyst' and gui.get('session_open'):
                    raise ProviderRejected('Quota exhausted mid-debug', provenance={'http_status': 429})
                return _dynamic_mock_model_controller(adapter, messages, schema=schema, **kw)

            report, _, _, _ = self._run_workflow(Path(td), transport=tr, rounds=4, complete_fn=fail_in_round2)
            self.assertEqual(report['status'], 'paused')
            self.assertTrue(tr.closed, 'Safety net must close owned session when workflow pauses on error')
            self.assertEqual(tr.calls[-1]['operation'], 'x64dbg_gui_stop_and_cleanup')

        # Case C: Cooperative abort (AnalysisStopped via master.stop) mid-session -> safety net cleans up!
        with tempfile.TemporaryDirectory() as td:
            tr = StatefulBranchGuiTransport()
            coord_holder = {}
            def abort_in_round2(adapter, messages, schema=None, check=lambda: None, **kw):
                body = json.loads(messages[-1]['content'])
                gui = body.get('x64dbg_gui_state') or {}
                if body['role'] == 'planner' and gui.get('session_open'):
                    coord_holder['coord'].master.stop.set()
                    check()
                return _dynamic_mock_model_controller(adapter, messages, schema=schema, **kw)

            target = Path(td) / 'sample.exe'
            target.write_bytes(b'MZ' + b'A' * 128)
            sha = hashlib.sha256(target.read_bytes()).hexdigest()
            binding = _make_binding()
            base = _make_base_tools(binding)
            tools = LabInterventionTools(
                None, binding, base, ssh_transport=FakeSshToolTransport(),
                enable_x64dbg_gui=True, gui_transport=tr, gui_ready=True,
            )
            policy = _make_role_policy(sha, granted_roles=('analyst',))
            roles, _ = make_roles(policy, sha)
            reg = registry_for(tools, roles)
            register_routing_operations(reg)
            cfg = dict(
                configuration_for(tools, roles, 'Abort mid-debug', rounds=4),
                workflow='rea.goal-static/1', native_dispatch_limit=2,
                role_policy=policy, role_models=roles.identity,
                lab_selection=binding, review_order='analysis_before_critic',
            )
            store = EvidenceStore(Path(td) / 'state.sqlite')
            coord = RunCoordinator(
                target, store, reg, local_authority(reg, binding['worker']['machine_id']),
                configuration=cfg, budgets=dict(model_calls=24, tokens=1048576, active_ms=14400000),
            )
            coord_holder['coord'] = coord
            try:
                roles.bind(coord, lambda *a: dict(state='mock_prepared'))
                with patch.object(LocalModelAdapter, 'complete', autospec=True, side_effect=abort_in_round2):
                    report = LlmAnalysis(coord.master, roles, tools, 'Abort mid-debug', rounds=4, ordered_review=True).run()
            finally:
                coord.close(completed=False, reason='aborted')
                store.close()
            self.assertEqual(report['status'], 'aborted')
            self.assertTrue(tr.closed, 'Safety net must close owned session on AnalysisStopped')
            self.assertEqual(tr.calls[-1]['operation'], 'x64dbg_gui_stop_and_cleanup')

    def test_resume_after_pause_replays_completed_gui_receipts_without_duplicate_redispatch(self):
        """Paused run reassigned & resumed under same run_id replays completed GUI receipts with zero duplicate SSH dispatches."""
        from rea_role_policy import reassign_role_model
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tr1 = StatefulBranchGuiTransport()

            def fail_critic_after_cleanup(adapter, messages, schema=None, **kw):
                body = json.loads(messages[-1]['content'])
                gui = body.get('x64dbg_gui_state') or {}
                if body['role'] == 'critic' and gui.get('closed_sessions_count', 0) > 0:
                    raise ProviderRejected('Temporary critic outage', provenance={'http_status': 429})
                return _dynamic_mock_model_controller(adapter, messages, schema=schema, **kw)

            rep1, run_id, _, _ = self._run_workflow(root, transport=tr1, rounds=4, complete_fn=fail_critic_after_cleanup)
            self.assertEqual(rep1['status'], 'paused')
            self.assertEqual(len(tr1.calls), 10)

            backup_prof = enrich_profile(dict(
                provider='ollama', base='http://127.0.0.1:11434',
                model='mock-ollama-critic', context=16384, digest='sha256:backup',
            ))
            reassign_role_model(root / 'state.sqlite', run_id, 'critic', backup_prof, reason='resume_critic_after_outage')

            # Resume SAME RUN with a fresh transport that fails if ANY GUI op is redispatched!
            tr2 = StatefulBranchGuiTransport(fail_with=AssertionError('Must NOT redispatch completed GUI ops on resume'))
            rep2, run_id2, _, _ = self._run_workflow(root, transport=tr2, rounds=4, resume=run_id)
            self.assertEqual(run_id2, run_id)
            self.assertEqual(rep2['durable_state'], 'completed')
            self.assertEqual(len(tr2.calls), 0, 'Zero GUI transport calls permitted when replaying completed steps')

    def test_stale_closed_token_and_unsafe_rva_or_ungrounded_bp_and_duplicate_start_refused(self):
        """Negative gates: closed token reuse, unsafe RVA/BP, ungrounded ASLR address, BP before load, and double start refused before SSH."""
        # Schema/validation level unsafe RVA & address checks
        for bad_bp in (
            dict(operation='x64dbg_gui_set_breakpoint', session_token=TEST_TOKEN, address='', rva=0),
            dict(operation='x64dbg_gui_set_breakpoint', session_token=TEST_TOKEN, address='', rva=0x800),
            dict(operation='x64dbg_gui_set_breakpoint', session_token=TEST_TOKEN, address='', rva=0x02000000),
            dict(operation='x64dbg_gui_set_breakpoint', session_token=TEST_TOKEN, address='0x100', rva=-1),
            dict(operation='x64dbg_gui_set_breakpoint', session_token=TEST_TOKEN, address='0xfffff80000001000', rva=-1),
        ):
            with self.subTest(bad_bp=bad_bp):
                with self.assertRaises(ValueError):
                    validate_x64dbg_gui_action(bad_bp)

        # Duplicate start while open -> refused before transport
        with tempfile.TemporaryDirectory() as td:
            tr = StatefulBranchGuiTransport(aslr_base=0x7ff6a1000000)
            coord, store, tools, _, _, mid, _, _ = _setup_coord(Path(td), gui_transport=tr)
            try:
                _exec_gui(coord, tools, mid, 't1-start', dict(
                    operation='x64dbg_gui_start', fixture_mode='benign_builtin',
                    source_fixture_path='', expected_fixture_sha256='',
                ))
                before_calls = len(tr.calls)
                with self.assertRaises(ValueError):
                    _exec_gui(coord, tools, mid, 't1b-dup-start', dict(
                        operation='x64dbg_gui_start', fixture_mode='benign_builtin',
                        source_fixture_path='', expected_fixture_sha256='',
                    ))
                self.assertEqual(len(tr.calls), before_calls)
            finally:
                store.close()

        # Breakpoint before load_fixture -> refused before transport
        with tempfile.TemporaryDirectory() as td:
            tr = StatefulBranchGuiTransport(aslr_base=0x7ff6a1000000)
            coord, store, tools, _, _, mid, _, _ = _setup_coord(Path(td), gui_transport=tr)
            try:
                r1, _, _ = _exec_gui(coord, tools, mid, 't1-start', dict(
                    operation='x64dbg_gui_start', fixture_mode='benign_builtin',
                    source_fixture_path='', expected_fixture_sha256='',
                ))
                tok = r1['result']['session']['session_token']
                before_calls = len(tr.calls)
                with self.assertRaises(ValueError):
                    _exec_gui(coord, tools, mid, 't1c-bp-early', dict(
                        operation='x64dbg_gui_set_breakpoint', session_token=tok,
                        address='0x7ff6a1001017', rva=-1,
                    ))
                self.assertEqual(len(tr.calls), before_calls)
            finally:
                store.close()

        # Ungrounded arbitrary BP address after load -> refused before transport
        with tempfile.TemporaryDirectory() as td:
            tr = StatefulBranchGuiTransport(aslr_base=0x7ff6a1000000)
            coord, store, tools, _, _, mid, _, _ = _setup_coord(Path(td), gui_transport=tr)
            try:
                r1, _, _ = _exec_gui(coord, tools, mid, 't1-start', dict(
                    operation='x64dbg_gui_start', fixture_mode='benign_builtin',
                    source_fixture_path='', expected_fixture_sha256='',
                ))
                tok = r1['result']['session']['session_token']
                _exec_gui(coord, tools, mid, 't2-load', dict(
                    operation='x64dbg_gui_load_fixture', session_token=tok, timeout_seconds=12,
                ))
                before_calls = len(tr.calls)
                with self.assertRaises(ValueError):
                    _exec_gui(coord, tools, mid, 't2b-ungrounded-bp', dict(
                        operation='x64dbg_gui_set_breakpoint', session_token=tok,
                        address='0x41414141', rva=-1,
                    ))
                self.assertEqual(len(tr.calls), before_calls)
            finally:
                store.close()

        # Stale closed token reuse after stop_and_cleanup -> refused BEFORE transport!
        with tempfile.TemporaryDirectory() as td:
            tr = StatefulBranchGuiTransport(aslr_base=0x7ff6a1000000)
            coord, store, tools, _, _, mid, _, _ = _setup_coord(Path(td), gui_transport=tr)
            try:
                r1, _, _ = _exec_gui(coord, tools, mid, 't1-start', dict(
                    operation='x64dbg_gui_start', fixture_mode='benign_builtin',
                    source_fixture_path='', expected_fixture_sha256='',
                ))
                tok = r1['result']['session']['session_token']
                _exec_gui(coord, tools, mid, 't3-stop', dict(
                    operation='x64dbg_gui_stop_and_cleanup', session_token=tok,
                ))
                before_calls = len(tr.calls)
                with self.assertRaises(RecoveryRequired):
                    _exec_gui(coord, tools, mid, 't4-stale-closed', dict(
                        operation='x64dbg_gui_read_registers', session_token=tok,
                    ))
                self.assertEqual(len(tr.calls), before_calls, 'Stale closed token must be refused before transport')
            finally:
                store.close()

    def test_duplicate_read_in_same_epoch_skipped_while_post_step_read_allowed(self):
        """Within the same debugger epoch, duplicate read_registers is skipped; after a mutation it runs cleanly."""
        with tempfile.TemporaryDirectory() as td:
            tr = StatefulBranchGuiTransport()
            def dup_read_model(adapter, messages, schema=None, **kw):
                body = json.loads(messages[-1]['content'])
                gui = body.get('x64dbg_gui_state') or {}
                active = gui.get('active_session')
                req_refs = list(body.get('decision_constraints', {}).get('required_evidence_refs') or ())
                ev_ids = [e['id'] for e in body.get('evidence') or ()]
                refs = list(dict.fromkeys([*req_refs, *(ev_ids[-2:] if ev_ids else [])]))
                if body['role'] == 'analyst' and active and not active.get('debuggee_loaded'):
                    tok = active['session_token']
                    # Deliberately request TWO identical read_registers back-to-back with no mutation between them
                    actions = [
                        dict(operation='x64dbg_gui_load_fixture', session_token=tok, timeout_seconds=12),
                        dict(operation='x64dbg_gui_read_registers', session_token=tok),
                        dict(operation='x64dbg_gui_read_registers', session_token=tok),
                    ]
                    val = dict(rationale='Load and read registers twice', evidence_refs=refs,
                               hypotheses=['Second identical read should be skipped'], actions=actions,
                               assessment='insufficient', claims=[])
                    validate_decision(val, schema, req_refs, None)
                    return dict(value=val, model=adapter.model, transport=adapter.identity, usage={}, elapsed=0.01)
                return _dynamic_mock_model_controller(adapter, messages, schema=schema, **kw)

            report, _, _, _ = self._run_workflow(Path(td), transport=tr, rounds=2, complete_fn=dup_read_model)
            skipped = [e for e in report['evidence'] if e['kind'] == 'action_skipped' and e['payload']['reason'] == 'already_attempted']
            self.assertEqual(len(skipped), 1)
            self.assertEqual(skipped[0]['payload']['action']['operation'], 'x64dbg_gui_read_registers')
            self.assertTrue(tr.closed)

    def test_locked_session_and_missing_lab_genis_block_gui_session_ops(self):
        """Locked Session 1 or missing LAB geniş keeps session ops out of schema and prevents any start."""
        for label, kw in (
            ('locked_session', dict(granted_roles=('analyst',), gui_ready=False)),
            ('missing_lab_genis', dict(granted_roles=(), gui_ready=True)),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as td:
                tr = StatefulBranchGuiTransport(gui_ready=kw['gui_ready'],
                                                session_state='locked' if not kw['gui_ready'] else 'active_unlocked')
                seen_analyst_ops = set()
                def check_schema_model(adapter, messages, schema=None, **kw_c):
                    body = json.loads(messages[-1]['content'])
                    if body['role'] == 'analyst':
                        for br in schema['properties']['actions']['items'].get('anyOf', []):
                            seen_analyst_ops.update(br['properties']['operation']['enum'])
                    req_refs = list(body.get('decision_constraints', {}).get('required_evidence_refs') or ())
                    ev_ids = [e['id'] for e in body.get('evidence') or ()]
                    refs = list(dict.fromkeys([*req_refs, *(ev_ids[-1:] if ev_ids else [])]))
                    val = dict(rationale='Discover only when session ops blocked', evidence_refs=refs,
                               hypotheses=['Session ops unavailable'], actions=[], assessment='sufficient', claims=[])
                    validate_decision(val, schema, req_refs, None)
                    return dict(value=val, model=adapter.model, transport=adapter.identity, usage={}, elapsed=0.01)

                self._run_workflow(Path(td), transport=tr, rounds=2, complete_fn=check_schema_model, **kw)
                self.assertIn('x64dbg_gui_discover', seen_analyst_ops)
                for op in X64DBG_GUI_SESSION_OPS:
                    self.assertNotIn(op, seen_analyst_ops)
                self.assertEqual(len(tr.calls), 0)

    def test_goal_dialog_x64dbg_gui_opt_in_launch_args_and_cleanup_rendering(self):
        """GoalDialog exposes opt-in x64dbg GUI checkbox on selected LAB, persists run.json, passes CLI flags, and renders cleanup."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with patch.dict(os.environ, REHKC_DATA_DIR=str(root / 'data')):
                dlg = GoalDialog()
                self.addCleanup(dlg.close)
                self.assertFalse(dlg.x64dbg_gui_enable.isChecked())
                self.assertFalse(dlg.x64dbg_gui_enable.isEnabled())

                target = root / 'sample.exe'
                target.write_bytes(b'MZ' + b'\x00' * 64)
                enroll = root / 'enroll.json'
                enroll.write_text(json.dumps(dict(
                    endpoint='https://lab.example.invalid/rpc',
                    expected_worker_id='1' * 32, token_file=str(root / 'tok'), client_id='c1',
                )))
                enroll.chmod(0o600)
                from rea_lab_selection import enrollment
                binding = dict(lab_id='1' * 32, enrollment_sha256=enrollment(enroll)[2],
                               worker=dict(os='Windows', architecture='AMD64', worker_id='1' * 32, machine_id='2' * 32))
                xg = dict(supported=True, gui_ready=True, blocked_reasons=[],
                          session=dict(active_console_session_id=1, session_state='active_unlocked', user_sid=TEST_SID),
                          owned_sessions=[])
                dlg.target_edit.setText(str(target))
                dlg.goal_edit.setText('Debug owned benign fixture')
                dlg.model.setText('gemma4-12b')
                dlg._set_lab(dict(profile=str(enroll), binding=binding), x64dbg_gui=xg)
                self.assertTrue(dlg.x64dbg_gui_enable.isEnabled())
                dlg.x64dbg_gui_enable.setChecked(True)

                captured_args = []
                with patch.object(dlg.process, 'setProgram'), \
                     patch.object(dlg.process, 'setArguments', side_effect=lambda a: captured_args.extend(a)), \
                     patch.object(dlg.process, 'start'), \
                     patch.object(dlg.timer, 'start'):
                    dlg.start()

                self.assertIsNotNone(dlg.job_dir)
                self.assertEqual(dlg.record['lab_x64dbg_gui'], {'enabled': True, 'rounds': 4})
                self.assertIn('--enable-x64dbg-gui', captured_args)
                self.assertIn('--rounds', captured_args)
                self.assertEqual(captured_args[captured_args.index('--rounds') + 1], '4')

                # Roundtrip open_record preserves checkbox & validates schema
                saved_record = dlg.job_dir / 'run.json'
                dlg.new()
                self.assertFalse(dlg.x64dbg_gui_enable.isChecked())
                dlg.open_record(saved_record)
                self.assertTrue(dlg.x64dbg_gui_enable.isChecked())

                # Cleanup rendering
                rendered = GoalDialog._render_lab_tool_observations(dict(evidence=[dict(
                    id=99, kind='x64dbg_gui_cleanup',
                    payload=dict(
                        status='cleaned', cleanup_origin='lifecycle_safety_net',
                        reason='workflow_complete_safety_net', debugger_pid=4136,
                        debugger_verified_exited=True, debuggee_verified_exited=True,
                        fixture_sha256_unchanged=True, session_dir_removed=True,
                    ),
                )]))
                self.assertIn('OTURUM TEMİZLİĞİ', rendered)
                self.assertIn('lifecycle_safety_net', rendered)
                self.assertIn('PID=4136', rendered)

    def test_critic_cannot_close_sufficient_when_session_open_or_uncited_gui_evidence(self):
        """Hallucinating or rubber-stamping Critic cannot trigger critic_sufficient while session is open or without citing direct GUI receipts."""
        # Case A: Critic claims 'sufficient' in Round 1 while GUI session is still open (no model_action cleanup yet)
        with tempfile.TemporaryDirectory() as td:
            tr = StatefulBranchGuiTransport()

            def premature_sufficient_critic(adapter, messages, schema=None, **kw):
                body = json.loads(messages[-1]['content'])
                if body['role'] == 'critic':
                    req_refs = list(body.get('decision_constraints', {}).get('required_evidence_refs') or ())
                    ev_ids = [e['id'] for e in body.get('evidence') or ()]
                    refs = list(dict.fromkeys([*req_refs, *(ev_ids[-4:] if ev_ids else [])]))
                    val = dict(
                        rationale='Prematurely claiming sufficient while session is still open.',
                        evidence_refs=refs,
                        hypotheses=['Premature closure attempt'],
                        actions=[],
                        assessment='sufficient',
                        claims=[],
                    )
                    validate_decision(val, schema, req_refs, None)
                    return dict(value=val, model=adapter.model, transport=adapter.identity, usage={}, elapsed=0.01)
                return _dynamic_mock_model_controller(adapter, messages, schema=schema, **kw)

            report, _, _, _ = self._run_workflow(Path(td), transport=tr, rounds=1, complete_fn=premature_sufficient_critic)
            self.assertNotEqual(report['budget']['stop_reason'], 'critic_sufficient')
            self.assertEqual(report['budget']['stop_reason'], 'normal_round_budget')
            self.assertTrue(tr.closed)
            cleanups = [e for e in report['evidence'] if e['kind'] == 'x64dbg_gui_cleanup']
            self.assertEqual(len(cleanups), 1)
            self.assertEqual(cleanups[0]['payload']['cleanup_origin'], 'lifecycle_safety_net')
            self.assertNotIn('critic_sufficient', cleanups[0]['payload']['reason'])

        # Case B: Critic claims 'sufficient' in Round 4 after model_action cleanup, but cites ONLY analyst-review (zero GUI obs/cleanup refs)
        with tempfile.TemporaryDirectory() as td:
            tr = StatefulBranchGuiTransport()

            def uncited_gui_critic(adapter, messages, schema=None, **kw):
                body = json.loads(messages[-1]['content'])
                gui = body.get('x64dbg_gui_state') or {}
                if body['role'] == 'critic' and gui.get('closed_sessions_count', 0) > 0:
                    req_refs = list(body.get('decision_constraints', {}).get('required_evidence_refs') or ())
                    val = dict(
                        rationale='Rubber-stamp analyst-review without citing any direct x64dbg_gui_observation IDs.',
                        evidence_refs=req_refs,
                        hypotheses=['Uncited GUI evidence'],
                        actions=[],
                        assessment='sufficient',
                        claims=[],
                    )
                    validate_decision(val, schema, req_refs, None)
                    return dict(value=val, model=adapter.model, transport=adapter.identity, usage={}, elapsed=0.01)
                return _dynamic_mock_model_controller(adapter, messages, schema=schema, **kw)

            report, _, _, _ = self._run_workflow(Path(td), transport=tr, rounds=4, complete_fn=uncited_gui_critic)
            self.assertNotEqual(report['budget']['stop_reason'], 'critic_sufficient')

    def test_pinned_session_preserves_closed_provenance_and_never_fabricates_model_action_origin(self):
        """_load_pinned_session preserves cleanup_origin/role/decision_evidence and _session_observed_context never fabricates model_action."""
        # Case A: Safety-net closure preserves cleanup_origin='lifecycle_safety_net' in _load_pinned_session & session_state_summary
        with tempfile.TemporaryDirectory() as td:
            tr = StatefulBranchGuiTransport(aslr_base=0x7ff6a1000000)
            coord, store, tools, _, _, mid, _, _ = _setup_coord(Path(td), gui_transport=tr)
            try:
                r1, _, _ = _exec_gui(coord, tools, mid, 't1-start', dict(
                    operation='x64dbg_gui_start', fixture_mode='benign_builtin',
                    source_fixture_path='', expected_fixture_sha256='',
                ))
                tok = r1['result']['session']['session_token']
                tools.x64dbg_gui.cleanup_active_sessions(coord, reason='unit_test_safety_net')
                pinned = tools.x64dbg_gui._load_pinned_session(coord, coord.run_id, tok)
                self.assertTrue(pinned['closed'])
                self.assertEqual(pinned['cleanup_origin'], 'lifecycle_safety_net')
                summary = tools.x64dbg_gui.session_state_summary(coord, coord.run_id)
                self.assertEqual(summary['last_closed_session']['cleanup_origin'], 'lifecycle_safety_net')
            finally:
                store.close()

        # Case B: Model-action closure preserves role & decision_evidence; missing cleanup_origin in observation falls back to 'unknown'
        with tempfile.TemporaryDirectory() as td:
            tr = StatefulBranchGuiTransport(aslr_base=0x7ff6a1000000)
            coord, store, tools, _, _, mid, _, _ = _setup_coord(Path(td), gui_transport=tr)
            try:
                r1, _, _ = _exec_gui(coord, tools, mid, 't1-start', dict(
                    operation='x64dbg_gui_start', fixture_mode='benign_builtin',
                    source_fixture_path='', expected_fixture_sha256='',
                ))
                tok = r1['result']['session']['session_token']
                _, stop_dec_id, _ = _exec_gui(coord, tools, mid, 't2-stop', dict(
                    operation='x64dbg_gui_stop_and_cleanup', session_token=tok,
                ))
                pinned = tools.x64dbg_gui._load_pinned_session(coord, coord.run_id, tok)
                self.assertTrue(pinned['closed'])
                self.assertEqual(pinned['cleanup_origin'], 'model_action')
                self.assertEqual(pinned['role'], 'analyst')
                self.assertEqual(pinned['decision_evidence'], stop_dec_id)

                # Record an x64dbg_gui_observation without cleanup_origin and verify _session_observed_context reports 'unknown'
                obs_rows = coord.master.store.read(coord.run_id, coord.master.digest, 'x64dbg_gui_observation')
                stop_obs = next(r for r in obs_rows if r['payload'].get('operation') == 'x64dbg_gui_stop_and_cleanup')
                stripped_payload = copy.deepcopy(stop_obs['payload'])
                stripped_payload.pop('cleanup_origin', None)
                if isinstance(stripped_payload.get('provenance'), dict):
                    stripped_payload['provenance'].pop('cleanup_origin', None)
                coord.master.record('x64dbg-gui', 'x64dbg_gui_observation', stripped_payload)
                obs_ctx = tools.x64dbg_gui._session_observed_context(coord, coord.run_id, tok)
                self.assertEqual(obs_ctx['milestones']['cleanup_observed']['cleanup_origin'], 'unknown')
            finally:
                store.close()

    def test_post_cleanup_analyst_schema_collapses_actions_and_prevents_second_session_start(self):
        """Once an owned GUI session is closed in the run, analyst schema sets maxItems=0 and collapses anyOf branches."""
        with tempfile.TemporaryDirectory() as td:
            tr = StatefulBranchGuiTransport(aslr_base=0x7ff6a1000000)
            coord, store, tools, _, _, mid, policy, _ = _setup_coord(Path(td), gui_transport=tr)
            try:
                r1, _, _ = _exec_gui(coord, tools, mid, 't1-start', dict(
                    operation='x64dbg_gui_start', fixture_mode='benign_builtin',
                    source_fixture_path='', expected_fixture_sha256='',
                ))
                tok = r1['result']['session']['session_token']
                _exec_gui(coord, tools, mid, 't2-stop', dict(
                    operation='x64dbg_gui_stop_and_cleanup', session_token=tok,
                ))
                captured_schemas = {}
                model = LocalModelAdapter('lmstudio', 'http://127.0.0.1:1234', 'model-0')
                model.policy = policy

                def capture(messages, schema, **kw):
                    body = json.loads(messages[-1]['content'])
                    captured_schemas[body['role']] = copy.deepcopy(schema)
                    refs = [e['id'] for e in body['evidence']]
                    return dict(
                        value=dict(assessment='sufficient', rationale='ok', hypotheses=['ok'],
                                   actions=[], evidence_refs=refs[-1:]),
                        model='model-0', transport=model.identity, usage={},
                    )

                with patch.object(model, 'complete', side_effect=capture):
                    analysis = LlmAnalysis(coord.master, model, tools, 'Post-cleanup schema check', rounds=1)
                    analysis._decide('analyst', 'Analyze after cleanup.')
                analyst_schema = captured_schemas['analyst']
                self.assertEqual(analyst_schema['properties']['actions']['maxItems'], 0)
                self.assertNotIn('anyOf', analyst_schema['properties']['actions']['items'])
                self.assertLess(len(json.dumps(analyst_schema).encode()), 2048)
            finally:
                store.close()


if __name__ == '__main__':
    unittest.main()
