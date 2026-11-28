"""Stage 4 regression tests for live LM Studio four-role orchestration defects.

Covers concrete defects discovered during live LM Studio RX 6800 Vulkan GPU acceptance:
1. Pinned native_dispatch_limit=2 exhaustion across multi-round local role runs
   (clean Round-2 closure via allowed_actions=[] / no_new_actions / close_no_actions
   instead of unrecoverable BudgetExhausted unknown-task deadlock).
2. Partial native_dispatch_limit remaining (maxItems cap, action_skipped guard,
   followup_candidates budget check) and durable pause/resume Invocation determinism.
3. Preservation of LAB geniş (full_intervention) bypass and fail-closed hard guard
   in direct tool_task() / admit_native().
4. Honest RoleMonitor reporting: distinguishing executed tools from (plan)/(öneri)/
   (atlandı)/(engelli) proposals, and surfacing blocked analysis-tool-* failures on analyst.
5. Controlled per-run transport failure, audited reassignment, idempotent resume,
   and non-resumable durable cancel (strictly local loopback/mocked; zero Ollama, zero cloud).
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'app'), str(ROOT / 'tests')]

from rea_durable_analysis import configuration_for, local_authority, registry_for
from rea_inference import InferenceNotSent, ProviderRejected
from rea_llm_orchestration import LlmAnalysis
from rea_model_adapter import LocalModelAdapter
from rea_model_capabilities import LEGACY, local_snapshot
from rea_operations import fingerprint
from rea_orchestrator import EvidenceStore
from rea_quality_routing import register_routing_operations
from rea_role_policy import AUTHORITY, ROLES, SCHEMA as ROLE_SCHEMA, make_roles, reassign_role_model, validate_policy
from rea_run_coordinator import RunCoordinator
from rea_task_store import BudgetExhausted, RecoveryRequired, cancel_run
from rehkc_goal_state import read_state, summarize_role_monitor


def _lm_profile(model='gemma4-12b', base='http://127.0.0.1:1234', context=47360):
    snap = local_snapshot(
        model,
        dict(id=model, config=dict(context_length=context)),
        quantization=dict(name='Q4_K_M', bits_per_weight=4),
        maximum=262144,
        reasoning=dict(allowed_options=['off', 'on'], default='on'),
    )
    return dict(
        provider='lmstudio',
        base=base,
        model=model,
        context=min(context, 16384),
        runtime=dict(id=model, config=dict(context_length=context)),
        transport=snap['transport'],
        capability_snapshot=snap,
        capability_sha256=fingerprint(snap),
    )


def _policy(sha, profile=None, *, full_intervention=False):
    prof = copy.deepcopy(profile or _lm_profile())
    pid = fingerprint(prof)
    roles = {
        role: dict(
            profile=pid,
            mode='manual',
            locked=True,
            reasoning=copy.deepcopy(LEGACY),
            calls=4 if role in ('planner', 'analyst', 'analyst-review') else 6 if role == 'critic' else 1,
            full_intervention=(full_intervention and role == 'analyst'),
            rule='manual-pinned',
        )
        for role in ROLES
    }
    return validate_policy(dict(
        schema=ROLE_SCHEMA,
        target_sha256=sha,
        roles=roles,
        profiles={pid: prof},
        authority=dict(mode=AUTHORITY['mode'], full_intervention=bool(full_intervention)),
        transfer=dict(allow_goal=False, allow_excerpts=False, allow_task_scope=False),
    ), sha)


class _DummyStaticTools:
    ida = None
    sandbox = None
    native_identity = {'fixture': 'stage4-static-tools'}

    def __init__(self):
        self.calls = []

    def execute(self, ctx, action):
        self.calls.append(copy.deepcopy(action))
        op = action['operation']
        if op == 'functions':
            return {'engine': 'radare2/rabin2', 'observed_result': [
                {'name': 'stage4_transform', 'address': '0x401136'},
                {'name': 'stage4_mix', 'address': '0x40113f'},
            ]}
        return {'engine': 'radare2', 'observed_result': f'disasm({action.get("procedure","")})'}

    def close(self):
        return True


class Stage4LiveIntegrationRegressionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.target = self.root / 'benign_stage4.elf'
        if shutil.which('cc'):
            src = self.root / 'benign_stage4.c'
            src.write_text('int stage4_transform(int x){return x*3+7;}\nint main(void){return stage4_transform(10);}\n')
            subprocess.run(['cc', '-O1', '-fno-pie', '-no-pie', '-o', str(self.target), str(src)],
                           check=True, capture_output=True)
        else:
            self.target.write_bytes(b'\x7fELF\x02\x01\x01' + b'\x00' * 121)
        self.sha = hashlib.sha256(self.target.read_bytes()).hexdigest()

    def test_01_native_dispatch_budget_exhaustion_closes_round2_cleanly_without_deadlock(self):
        """Regression for Stage 4 Defect #1: 2 native dispatches in Round 1 + insufficient Critic closes cleanly."""
        pol = _policy(self.sha)
        tools = _DummyStaticTools()
        store = EvidenceStore(self.root / 'r1.sqlite')
        self.addCleanup(store.close)

        seen_schemas = []

        def fake_complete(adapter, messages, schema=None, **kw):
            body = json.loads(messages[-1]['content'])
            role = body['role']
            seen_schemas.append((role, schema['properties']['actions'].get('maxItems')))
            ev_ids = [e['id'] for e in body['evidence']]
            req_refs = body.get('decision_constraints', {}).get('required_evidence_refs') or []
            refs = list(dict.fromkeys([*req_refs, *(ev_ids[-2:] if ev_ids else [])]))
            max_acts = schema['properties']['actions'].get('maxItems', 2)
            actions = []
            if role in ('planner', 'analyst') and max_acts >= 2:
                actions = [
                    {'operation': 'functions', 'procedure': ''},
                    {'operation': 'radare_disassemble', 'procedure': 'stage4_transform'},
                ]
            elif role in ('analyst-review', 'critic'):
                actions = [{'operation': 'radare_decompile', 'procedure': 'stage4_mix'}] if max_acts > 0 else []
            return dict(
                value=dict(
                    rationale=f'{role} decision (max_acts={max_acts})',
                    evidence_refs=refs,
                    hypotheses=[],
                    actions=actions,
                    assessment='insufficient',
                    claims=[],
                ),
                model=adapter.model,
                transport=adapter.identity,
                usage={'prompt_tokens': 100, 'completion_tokens': 30, 'total_tokens': 130},
                elapsed=0.05,
            )

        roles, _ = make_roles(pol, self.sha)
        reg = registry_for(tools, roles)
        register_routing_operations(reg)
        cfg = dict(
            configuration_for(tools, roles, 'Stage 4 native dispatch closure test', rounds=2),
            role_policy=pol,
            role_models=roles.identity,
            review_order='analysis_before_critic',
            native_dispatch_limit=2,
            workflow='rea.goal-static/1',
        )
        c = RunCoordinator(self.target, store, reg, local_authority(reg), configuration=cfg,
                           budgets=dict(model_calls=24, tokens=1048576, active_ms=14400000))
        try:
            roles.bind(c, lambda *a: dict(state='mock_loaded'))
            with patch.object(LocalModelAdapter, 'complete', autospec=True, side_effect=fake_complete):
                rep = LlmAnalysis(c.master, roles, tools, 'Stage 4 native dispatch closure test',
                                  rounds=2, ordered_review=True).run()
            c.close(completed=rep['status'] not in ('paused', 'aborted'), reason=rep.get('reason') or 'done')
        finally:
            c.close()

        self.assertEqual(rep['status'], 'partial')
        self.assertFalse(rep['goal_verified'])
        self.assertEqual(rep['budget']['stop_reason'], 'no_new_actions')
        self.assertEqual(len(tools.calls), 2)

        # Round 2 planner & analyst MUST have received maxItems=0 so no 3rd native dispatch deadlocks!
        round2_caps = [cap for role, cap in seen_schemas[4:] if role in ('planner', 'analyst')]
        self.assertEqual(round2_caps, [0, 0])

        state = read_state(self.root / 'r1.sqlite')
        self.assertEqual(state['state'], 'completed')
        self.assertIsNotNone(state['report'])
        # Regression for Stage 4 Defect #2: analyst-review & critic proposals labeled (öneri), never bare executed tool!
        mon = {r['role']: r for r in summarize_role_monitor(state)}
        self.assertEqual(set(mon['analyst']['tools']), {'functions', 'radare_disassemble'})
        self.assertEqual(mon['analyst-review']['tools'], ['radare_decompile(öneri)'])
        self.assertEqual(mon['critic']['tools'], ['radare_decompile(öneri)'])

    def test_02_partial_remaining_budget_followup_guard_and_resume_determinism(self):
        """1 dispatch in Round 1 -> Round 2 caps maxItems=1, followup blocked at 2/2, resume replays cleanly."""
        pol = _policy(self.sha)
        tools = _DummyStaticTools()
        store = EvidenceStore(self.root / 'r2.sqlite')
        self.addCleanup(store.close)
        pause_once = {'triggered': False}
        round2_max_items = []

        def scripted(adapter, messages, schema=None, **kw):
            body = json.loads(messages[-1]['content'])
            role = body['role']
            ev_ids = [e['id'] for e in body['evidence']]
            req_refs = body.get('decision_constraints', {}).get('required_evidence_refs') or []
            refs = list(dict.fromkeys([*req_refs, *(ev_ids[-2:] if ev_ids else [])]))
            max_acts = schema['properties']['actions'].get('maxItems', 2)
            # Trigger a controlled per-run pause right before Round 2 analyst to verify resume determinism!
            if role == 'analyst' and max_acts == 1 and not pause_once['triggered']:
                pause_once['triggered'] = True
                raise InferenceNotSent('[CONTROLLED_PER_RUN_SIMULATION] simulated pre-dispatch transport pause')
            actions = []
            if role in ('planner', 'analyst'):
                if ('functions', '') not in [tuple(x) for x in body.get('already_attempted') or ()]:
                    actions = [{'operation': 'functions', 'procedure': ''}]
                elif max_acts >= 1:
                    round2_max_items.append((role, max_acts))
                    actions = [{'operation': 'radare_disassemble', 'procedure': 'stage4_transform'}]
            elif role == 'critic':
                actions = [{'operation': 'radare_decompile', 'procedure': 'stage4_mix'}]
            return dict(
                value=dict(rationale=f'{role} ok', evidence_refs=refs, hypotheses=[],
                           actions=actions, assessment='insufficient', claims=[]),
                model=adapter.model, transport=adapter.identity,
                usage={'prompt_tokens': 90, 'completion_tokens': 25, 'total_tokens': 115}, elapsed=0.03,
            )

        def run_once(resume_id=None):
            roles, _ = make_roles(pol, self.sha)
            reg = registry_for(tools, roles)
            register_routing_operations(reg)
            cfg = dict(
                configuration_for(tools, roles, 'Partial native budget resume test', rounds=2),
                role_policy=pol, role_models=roles.identity, review_order='analysis_before_critic',
                native_dispatch_limit=2, workflow='rea.goal-static/1',
            )
            c = RunCoordinator(self.target, store, reg, local_authority(reg), run_id=resume_id,
                               configuration=cfg, budgets=dict(model_calls=24, tokens=1048576, active_ms=14400000))
            try:
                roles.bind(c, lambda *a: dict(state='mock_loaded'))
                with patch.object(LocalModelAdapter, 'complete', autospec=True, side_effect=scripted):
                    rep = LlmAnalysis(c.master, roles, tools, 'Partial native budget resume test',
                                      rounds=2, ordered_review=True).run()
                c.close(completed=rep['status'] not in ('paused', 'aborted'), reason=rep.get('reason') or 'done')
                return rep, c.run_id
            finally:
                c.close()

        rep1, run_id = run_once()
        self.assertEqual(rep1['status'], 'paused')
        self.assertEqual(len(tools.calls), 1)  # Only Round 1 'functions' ran

        # Reassign analyst to an operator-selected alternate profile (audited) so paused routing-call recovers cleanly on resume
        reassign_role_model(self.root / 'r2.sqlite', run_id, 'analyst', _lm_profile('gemma4-12b-alt'),
                            reason='stage4_controlled_resume_recovery')

        rep2, _ = run_once(resume_id=run_id)
        self.assertEqual(rep2['status'], 'partial')
        self.assertEqual(len(tools.calls), 2)  # Zero duplicate 'functions' call + 1 new 'radare_disassemble'
        # Followup MUST be blocked cleanly by native_dispatch_budget (NOT crash with BudgetExhausted!)
        self.assertEqual(rep2['budget']['followup_state'], 'native_dispatch_budget')
        self.assertIn(('planner', 1), round2_max_items)
        self.assertIn(('analyst', 1), round2_max_items)
        state = read_state(self.root / 'r2.sqlite')
        self.assertEqual(state['state'], 'completed')

    def test_03_lab_full_intervention_unconstrained_and_direct_tool_task_still_enforces_hard_cap(self):
        """LAB geniş is not capped by native_dispatch_limit; direct tool_task() still fails closed at 3rd native dispatch."""
        pol_lab = _policy(self.sha, full_intervention=True)
        tools = _DummyStaticTools()
        store1 = EvidenceStore(self.root / 'lab_full.sqlite')
        self.addCleanup(store1.close)
        roles, _ = make_roles(pol_lab, self.sha)
        reg = registry_for(tools, roles)
        register_routing_operations(reg)
        cfg = dict(
            configuration_for(tools, roles, 'LAB full check', rounds=2),
            role_policy=pol_lab, role_models=roles.identity, review_order='analysis_before_critic',
            native_dispatch_limit=2, lab_selection={'lab_id': 'a' * 32, 'worker': {'machine_id': 'm1'}},
        )
        c1 = RunCoordinator(self.target, store1, reg, local_authority(reg, 'm1'), configuration=cfg)
        self.addCleanup(c1.close)
        loop_lab = LlmAnalysis(c1.master, roles, tools, 'LAB full check', rounds=2, ordered_review=True)
        self.assertIsNone(loop_lab.native_dispatch_limit)

        # Direct tool_task() beyond native_dispatch_limit=2 MUST still raise RecoveryRequired/BudgetExhausted
        store2 = EvidenceStore(self.root / 'hard_cap.sqlite')
        self.addCleanup(store2.close)
        model = LocalModelAdapter('lmstudio', 'http://127.0.0.1:1234', 'gemma4-12b')
        reg2 = registry_for(tools, model)
        c2 = RunCoordinator(self.target, store2, reg2, local_authority(reg2), configuration={'native_dispatch_limit': 2})
        self.addCleanup(c2.close)
        loop_local = LlmAnalysis(c2.master, model, tools, 'hard cap check')
        parent = c2.master.record('fixture', 'agent_decision', {})
        tasks = [loop_local.tool_task({'operation': 'radare_disassemble', 'procedure': p}, parent, i)
                 for i, p in enumerate(('f1', 'f2', 'f3'))]
        with self.assertRaises((RecoveryRequired, BudgetExhausted)):
            c2.master.run(tasks)

    def test_04_role_monitor_surfaces_blocked_tool_task_and_skipped_actions(self):
        """Regression for Stage 4 Defect #2: blocked analysis-tool-* surfaces on analyst instead of all-green Tamamlandı."""
        fake_state = {
            'state': 'approval_required',
            'configuration': {
                'model': {'provider': 'lmstudio', 'model': 'gemma4-12b', 'input_context_budget': 16384},
            },
            'role_overrides': {},
            'tasks': {
                'decision/planner/0': {'state': 'completed', 'attempts': 1, 'receipt': 10, 'error': None},
                'decision/analyst/0': {'state': 'completed', 'attempts': 1, 'receipt': 12, 'error': None},
                'stage-003/analysis-tool-2': {
                    'state': 'unknown', 'attempts': 1, 'receipt': None,
                    'error': '{"reason":"Pinned native dispatch budget exhausted","type":"BudgetExhausted"}',
                },
            },
            'evidence': [
                {'id': 9, 'agent': 'planner', 'kind': 'agent_decision', 'parents': [],
                 'payload': {'role': 'planner', 'model': 'gemma4-12b', 'transport': {'provider': 'lmstudio'},
                             'decision': {'assessment': 'insufficient', 'actions': [{'operation': 'radare_decompile', 'procedure': '0x40113f'}]}}},
                {'id': 11, 'agent': 'analyst', 'kind': 'agent_decision', 'parents': [9],
                 'payload': {'role': 'analyst', 'model': 'gemma4-12b', 'transport': {'provider': 'lmstudio'},
                             'decision': {'assessment': 'insufficient', 'actions': [{'operation': 'radare_decompile', 'procedure': '0x40113f'}]}}},
            ],
            'report': None,
        }
        mon = {r['role']: r for r in summarize_role_monitor(fake_state)}
        self.assertEqual(mon['analyst']['state'], 'waiting-operator')
        self.assertIn('BudgetExhausted', mon['analyst']['blocked_reason'])
        self.assertEqual(mon['analyst']['tools'], ['radare_decompile(engelli)'])
        self.assertEqual(mon['planner']['tools'], ['radare_decompile(plan)'])

        # Also test action_skipped labeling
        fake_state['state'] = 'completed'
        fake_state['tasks'].pop('stage-003/analysis-tool-2')
        fake_state['evidence'].append({
            'id': 13, 'agent': 'master', 'kind': 'action_skipped', 'parents': [11],
            'payload': {'action': {'operation': 'radare_decompile', 'procedure': '0x40113f'}, 'reason': 'native_dispatch_budget'},
        })
        mon2 = {r['role']: r for r in summarize_role_monitor(fake_state)}
        self.assertEqual(mon2['analyst']['state'], 'completed')
        self.assertEqual(mon2['analyst']['tools'], ['radare_decompile(atlandı)'])

    def test_05_controlled_per_run_error_no_silent_fallback_and_durable_cancel(self):
        """Per-run HTTP 429 pauses without silent fallback; durable cancel persists and blocks replay."""
        pol = _policy(self.sha)
        tools = _DummyStaticTools()
        store = EvidenceStore(self.root / 'cancel.sqlite')
        self.addCleanup(store.close)
        roles, _ = make_roles(pol, self.sha)
        reg = registry_for(tools, roles)
        register_routing_operations(reg)
        cfg = dict(
            configuration_for(tools, roles, 'Controlled negative test', rounds=1),
            role_policy=pol, role_models=roles.identity, review_order='analysis_before_critic',
            native_dispatch_limit=2, workflow='rea.goal-static/1',
        )
        c = RunCoordinator(self.target, store, reg, local_authority(reg), configuration=cfg,
                           budgets=dict(model_calls=24, tokens=1048576, active_ms=14400000))
        try:
            roles.bind(c, lambda *a: dict(state='mock_loaded'))
            with patch.object(LocalModelAdapter, 'complete', autospec=True,
                              side_effect=ProviderRejected('[CONTROLLED_PER_RUN_SIMULATION] 429', {'http_status': 429})):
                rep = LlmAnalysis(c.master, roles, tools, 'Controlled negative test', rounds=1, ordered_review=True).run()
            c.close(completed=False, reason=rep.get('reason') or 'paused')
            run_id = c.run_id
        finally:
            c.close()

        self.assertEqual(rep['status'], 'paused')
        state_paused = read_state(self.root / 'cancel.sqlite')
        self.assertEqual(state_paused['role_overrides'], {})
        res = cancel_run(self.root / 'cancel.sqlite', run_id, reason='stage4_controlled_cancel')
        self.assertTrue(res['evidence_ref'])
        state_cancelled = read_state(self.root / 'cancel.sqlite')
        self.assertEqual(state_cancelled['state'], 'cancelled')


if __name__ == '__main__':
    unittest.main()
