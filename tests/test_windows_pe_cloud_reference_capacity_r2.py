"""Targeted R2 offline regression tests for POST-MERGE-FINDING-01:
context-aware ELF/SysV vs PE/Win64 claim schema/ABI separation, exact cloud
reference capacity preservation (14848 ceiling, zero margin weakening),
contract/phase/resume consistency, and fail-closed rejection.

Zero live inference, zero network/VM/IDA calls, zero mutation of archives.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'app'), str(ROOT / 'tests')]

from rea_claim_machine import CALL_METHOD, PE_METHOD, SYSV_ABI, WIN64_ABI
from rea_claims import (
    ABI,
    ABIS,
    CLAIM,
    METHOD,
    OBS_PARAMETERS,
    SUBJECT,
    SYSV_CLAIM,
    WIN64_CLAIM,
    claim_schema,
    identity,
    pe_identity,
    schema_claim_abis,
    verify,
)
from rea_cloud_reference import (
    ANALYTIC_LIMIT,
    CONTEXT,
    INPUT,
    RESERVATION,
    SAFETY,
    admitted_packet,
    certificate,
    configure,
    packet,
)
from rea_context import capacity_certificate, cost, exact_capacity_reason, messages as serialize_messages, verify as verify_context
from rea_decision_repair import DecisionRejected, validate_decision
from rea_durable_analysis import configuration_for, local_authority, registry_for
from rea_lab_ida import LabIda, OP as IDA_OP
from rea_llm_orchestration import DECISION_SCHEMA, LlmAnalysis, decision_schema
from rea_model_adapter import LocalModelAdapter, validate
from rea_multistage import CAPACITY_POLICY, PHASES
from rea_narrative import facts_from
from rea_operations import fingerprint
from rea_orchestrator import Context, EvidenceStore, MasterOrchestrator
from rea_run_coordinator import RunCoordinator
from rea_task_contract import MULTI_SCHEMA as CONTRACT_V2_SCHEMA, TaskContract
from rea_task_store import RecoveryRequired
from test_cloud_reference import CONSENT, case_for, run as run_cloud_reference
from test_windows_pe_claim_verifier_r1 import build_synthetic_pe32plus


def _claim(abi, procedure='calc_win_token', arg=6, expected=47, refs=(1,)):
    return dict(
        kind='function_return',
        abi=abi,
        procedure=procedure,
        arguments=[arg],
        expected_return=expected,
        evidence_refs=list(refs),
    )


def _decision(claims=(), refs=(1,), assessment='sufficient'):
    return dict(
        rationale='Bounded offline R2 schema/capacity test decision.',
        hypotheses=[],
        actions=[],
        assessment=assessment,
        evidence_refs=list(refs),
        claims=list(claims),
    )


class CloudReferenceCapacityAndSchemaSeparationR2Tests(unittest.TestCase):
    """Targeted R2 regression suite for POST-MERGE-FINDING-01."""

    def setUp(self):
        self._td = tempfile.TemporaryDirectory(prefix='r2-cap-', dir='/tmp' if Path('/tmp').is_dir() else None)
        os.chmod(self._td.name, 0o700)
        self.addCleanup(self._td.cleanup)
        self.root = Path(self._td.name)

    def _make_pe_target(self, name='calc_win_token.exe'):
        code = bytes.fromhex('6bc107 83c013 83f012 c3')
        pe_bytes, vas = build_synthetic_pe32plus([('calc_win_token', code)])
        pe_path = self.root / name
        pe_path.write_bytes(pe_bytes)
        return pe_path, hashlib.sha256(pe_bytes).hexdigest(), hex(vas['calc_win_token'])

    def _make_lab_ida_bundle(
        self,
        *,
        target_path=None,
        functions=({'procedure': 'calc_win_token', 'arguments': [6]},),
        obs_procedures=('calc_win_token',),
        required_engine='ida',
        alternative_engines=(),
        static_os='Windows',
        machine_id='a' * 32,
        include_ida_pin=True,
    ):
        if target_path is None:
            target_path, sha, va = self._make_pe_target()
        else:
            sha = hashlib.sha256(target_path.read_bytes()).hexdigest()
            va = '0x140001000'
        db_path = r'C:\isolated\calc_win_token.exe.i64'
        input_path = r'C:\input\calc_win_token.exe'
        instance_id = 'inst-r2-win64-01'
        other_sha = 'f' * 64
        provider = Mock(
            allow_open=False,
            targets={sha: db_path} if include_ida_pin else {other_sha: db_path},
            instances={sha: instance_id} if include_ida_pin else {other_sha: instance_id},
            input_paths={sha: input_path} if include_ida_pin else {other_sha: input_path},
        )
        provider.client.endpoint = 'http://127.0.0.1:18737/mcp'
        provider.dirty.exists.return_value = False
        provider.query.return_value = {
            'engine': 'ida',
            'operation': 'ida_pseudocode',
            'address': va,
            'database': {'path': db_path, 'instance_id': instance_id, 'opened_by_rea': True},
            'provenance': {'source': 'official Hex-Rays IDA MCP', 'target_sha256': sha},
            'validation': {
                'database_input_hash_matches': True,
                'database_path_matches': True,
                'instance_pin_matches': True,
                'untrusted_tool_output': True,
                'functional_equivalence_verified': False,
            },
            'limitations': ['Static IDA pseudocode only'],
            'result': {
                'name': 'calc_win_token',
                'address': va,
                'text': '__int64 __fastcall calc_win_token(int a1) { return (7 * a1 + 19) ^ 0x12u; }',
                'truncated': False,
            },
        }
        lab = SimpleNamespace(
            engine='lab-win',
            worker_identity={'worker_id': 'b' * 32, 'machine_id': machine_id or 'a' * 32},
            close=Mock(),
        )
        binding = {'lab_id': 'c' * 32, 'worker': {'os': 'Windows', 'architecture': 'AMD64'}}
        with patch('rea_lab_ida.check_binding'), patch.object(LabIda, '_forward', return_value={'unit': 'ida.service'}):
            tool = LabIda(self.root / 'profile.json', binding, lab, provider, 'ida.service', 8737)
        if static_os != 'Windows':
            tool.static_context['os'] = static_os
        if machine_id == '':
            tool.static_context['machine_id'] = ''
        model = LocalModelAdapter('lmstudio', 'http://127.0.0.1:1234', 'scripted', context=32768, output_tokens=768)
        contract = TaskContract.parse(
            {
                'schema': CONTRACT_V2_SCHEMA,
                'target_sha256': sha,
                'functions': [dict(f) for f in functions],
                'observation_procedures': list(obs_procedures),
                'required_engine': required_engine,
                'alternative_engines': list(alternative_engines),
            },
            target=sha,
        ).document
        registry = registry_for(tool, model)
        cfg = dict(
            configuration_for(tool, model, 'Analyze calc_win_token', rounds=1, task_contract=contract),
            review_order='analysis_before_critic',
        )
        store = EvidenceStore(self.root / f'labida-r2-{os.urandom(4).hex()}.sqlite')
        self.addCleanup(store.close)
        coord = RunCoordinator(
            target_path,
            store,
            registry,
            local_authority(registry, tool.worker_identity['machine_id']),
            configuration=cfg,
            budgets={'tokens': 1048576, 'model_calls': 16},
        )
        self.addCleanup(coord.close)
        return tool, model, contract, coord, store, sha, va, db_path, input_path, instance_id

    def test_01_claim_schema_and_decision_schema_abi_separation_and_fail_closed(self):
        # Canonical CLAIM retains both ABIs for verifier/journal/historical records.
        self.assertEqual(CLAIM['properties']['abi']['enum'], list(ABIS))
        validate(_claim(SYSV_ABI), CLAIM)
        validate(_claim(WIN64_ABI), CLAIM)

        # Context-specific claim schemas are strictly single-ABI.
        self.assertEqual(SYSV_CLAIM['properties']['abi']['enum'], [SYSV_ABI])
        self.assertEqual(WIN64_CLAIM['properties']['abi']['enum'], [WIN64_ABI])
        validate(_claim(SYSV_ABI), SYSV_CLAIM)
        with self.assertRaises(ValueError):
            validate(_claim(WIN64_ABI), SYSV_CLAIM)
        validate(_claim(WIN64_ABI), WIN64_CLAIM)
        with self.assertRaises(ValueError):
            validate(_claim(SYSV_ABI), WIN64_CLAIM)

        # Default DECISION_SCHEMA and decision_schema() are strictly SysV ELF.
        self.assertEqual(schema_claim_abis(DECISION_SCHEMA), (SYSV_ABI,))
        self.assertEqual(schema_claim_abis(decision_schema()), (SYSV_ABI,))
        self.assertEqual(decision_schema(), DECISION_SCHEMA)
        validate(_decision(claims=[_claim(SYSV_ABI)]), DECISION_SCHEMA)
        with self.assertRaises(ValueError):
            validate(_decision(claims=[_claim(WIN64_ABI)]), DECISION_SCHEMA)

        # Explicit Win64 decision_schema accepts only Win64 claims.
        win_schema = decision_schema(claim_abis=(WIN64_ABI,))
        self.assertEqual(schema_claim_abis(win_schema), (WIN64_ABI,))
        validate(_decision(claims=[_claim(WIN64_ABI)]), win_schema)
        with self.assertRaises(ValueError):
            validate(_decision(claims=[_claim(SYSV_ABI)]), win_schema)

        # Observation SUBJECT / OBS_PARAMETERS remain strictly ELF SysV.
        self.assertEqual(SUBJECT['properties']['abi']['enum'], [SYSV_ABI])
        validate({'subject': {'abi': SYSV_ABI, 'procedure': 'quote_total', 'arguments': [6]}}, OBS_PARAMETERS)
        with self.assertRaises(ValueError):
            validate({'subject': {'abi': WIN64_ABI, 'procedure': 'calc_win_token', 'arguments': [6]}}, OBS_PARAMETERS)

        # Invalid ABI specs fail closed.
        for bad in ((), [], '', SYSV_ABI, ('unknown_abi',), (SYSV_ABI, SYSV_ABI), [None], 123):
            with self.subTest(bad_abis=bad), self.assertRaises(ValueError):
                claim_schema(bad)
        for bad_schema in ({}, {'properties': {}}, {'properties': {'claims': {}}}, {'properties': {'claims': {'items': {'anyOf': []}}}}):
            with self.subTest(bad_schema=bad_schema), self.assertRaises(ValueError):
                schema_claim_abis(bad_schema)

    def test_02_elf_cloud_reference_all_phases_exact_cost_certificate_and_real_schema_consistency(self):
        if not shutil.which('gcc') or not shutil.which('objdump'):
            self.skipTest('gcc/objdump absent')
        work = self.root / 'cloud-ref'
        work.mkdir()
        target, case = case_for(work)

        # Unchanged capacity limits & safety margin.
        self.assertEqual((CONTEXT, RESERVATION, SAFETY, INPUT, ANALYTIC_LIMIT), (16384, 1024, 512, 14848, 2894))
        cert = certificate(case)
        self.assertTrue(cert['passed'], cert['phases'])
        expected_phases = [
            ('planner', 5901, 11387),
            ('analyst', 6067, 14447),
            ('analyst-review', 6021, 14401),
            ('critic', 6444, 14824),
        ]
        self.assertEqual(
            [(p['role'], p['fixed_bytes'], p['upper_input_bytes']) for p in cert['phases']],
            expected_phases,
        )
        for p in cert['phases']:
            self.assertEqual(p['input_limit'], 14848)
            self.assertTrue(p['passed'])

        # Run full offline cloud reference workflow and confirm actual frozen schemas & wire packets match certificate.
        out = run_cloud_reference(work)
        self.assertTrue(out['result'].get('workflow_completed'), out['result'].get('reason'))
        store = EvidenceStore(work / 'state.sqlite')
        self.addCleanup(store.close)
        from rea_task_store import TaskStore
        journal = TaskStore(store)
        run_id = (work / 'run-id').read_text()
        upper_by_role = {p['role']: p['upper_input_bytes'] for p in cert['phases']}
        for role in PHASES:
            cp = journal.load_checkpoint(run_id, f'decision-response/decision/{role}/0/input')
            self.assertIsNotNone(cp, f'Missing frozen checkpoint for {role}')
            frozen = cp['result']
            self.assertEqual(schema_claim_abis(frozen['schema']), (SYSV_ABI,))
            self.assertNotIn(WIN64_ABI, json.dumps(frozen['schema'], sort_keys=True))
            wire_bytes, _ = packet(CAPACITY_POLICY, frozen['inputs'], frozen['schema'])
            self.assertNotIn(WIN64_ABI.encode(), wire_bytes)
            self.assertEqual(len(wire_bytes), frozen['context_manifest']['cloud_wire']['wire_bytes'])
            self.assertEqual(hashlib.sha256(wire_bytes).hexdigest(), frozen['context_manifest']['cloud_wire']['wire_sha256'])
            self.assertLessEqual(len(wire_bytes), upper_by_role[role])
            self.assertLessEqual(len(wire_bytes), INPUT)

    def test_03_cloud_reference_exact_14848_boundary_and_14849_overflow_still_fail_closed(self):
        if not shutil.which('gcc') or not shutil.which('objdump'):
            self.skipTest('gcc/objdump absent')
        work = self.root / 'boundary'
        work.mkdir()
        _, case = case_for(work)

        # 1) Real +25B goal growth pushes critic to 14849/14848 -> certificate MUST FAIL (no hidden margin/limit bump).
        # Certificate validates exact GOAL, so check capacity_certificate directly with cloud_fixed_cost!
        overflow_case = copy.deepcopy(case)
        overflow_case['goal'] = case['goal'] + ('X' * 25)
        cert_overflow = capacity_certificate(
            overflow_case,
            cloud_fixed_cost=lambda s, b, sc: len(packet(s, b, sc)[0]),
        )
        critic_overflow = next(p for p in cert_overflow['phases'] if p['role'] == 'critic')
        self.assertEqual(critic_overflow['upper_input_bytes'], 14849)
        self.assertEqual(critic_overflow['input_limit'], 14848)
        self.assertFalse(critic_overflow['passed'])
        self.assertFalse(cert_overflow['passed'])

        # 2) Exact 14848 passes while 14849 fails in exact_capacity_reason and cloud_fixed_cost.
        fit_case = copy.deepcopy(case)
        fit_case['goal'] = case['goal'] + ('X' * 24)
        cert_fit = capacity_certificate(
            fit_case,
            cloud_fixed_cost=lambda s, b, sc: len(packet(s, b, sc)[0]),
        )
        critic_fit = next(p for p in cert_fit['phases'] if p['role'] == 'critic')
        self.assertEqual(critic_fit['upper_input_bytes'], 14848)
        self.assertTrue(critic_fit['passed'])
        self.assertTrue(cert_fit['passed'])

        # 3) Exact local byte boundary 14848 pass vs 14849 fail.
        body = dict(context_serialization='compact-json/1', goal='', evidence=[])
        body['goal'] = 'a' * (14848 - cost('', body, {}))
        self.assertEqual(exact_capacity_reason(body, {}, '', dict(input_limit=14848), case['context_policy'], [], 14848), (14848, None))
        body['goal'] += 'b'
        self.assertEqual(
            exact_capacity_reason(body, {}, '', dict(input_limit=14848), case['context_policy'], [], 14848),
            (14849, 'exact_context_capacity'),
        )

        # 4) admitted_packet rejects WIN64_ABI or dual-ABI schemas on EVERY role (even planner under 14848!),
        # and rejects real 14849-byte wire overflow on critic.
        out = run_cloud_reference(work)
        self.assertTrue(out['result'].get('workflow_completed'))
        store = EvidenceStore(work / 'state.sqlite')
        self.addCleanup(store.close)
        from rea_task_store import TaskStore
        journal = TaskStore(store)
        run_id = (work / 'run-id').read_text()
        planner_frozen = journal.load_checkpoint(run_id, 'decision-response/decision/planner/0/input')['result']
        planner_msgs = serialize_messages(CAPACITY_POLICY, planner_frozen['inputs'])
        # Valid SysV schema passes admitted_packet.
        _, _, wire_ok, _ = admitted_packet(CONSENT, 'planner', planner_msgs, planner_frozen['schema'], 14848)
        self.assertLessEqual(len(wire_ok), 14848)
        # Dual-ABI or Win64-only schema is rejected fail-closed even when wire bytes <= 14848!
        for bad_abis in ((WIN64_ABI,), ABIS):
            bad_schema = copy.deepcopy(planner_frozen['schema'])
            for branch in bad_schema['properties']['claims']['items']['anyOf']:
                branch['properties']['abi']['enum'] = list(bad_abis)
            with self.subTest(bad_abis=bad_abis), self.assertRaisesRegex(RecoveryRequired, 'SysV AMD64'):
                admitted_packet(CONSENT, 'planner', planner_msgs, bad_schema, 14848)

        # Wire packet over bound (even by 1 byte) fails closed.
        with self.assertRaisesRegex(RecoveryRequired, 'wire capacity exceeded'):
            admitted_packet(CONSENT, 'planner', planner_msgs, planner_frozen['schema'], len(wire_ok) - 1)

        # 5) capacity_certificate rejects contradictory PE claim_validator.
        pe_case = dict(case, claim_validator=pe_identity())
        with self.assertRaisesRegex(RecoveryRequired, 'SysV AMD64 ELF'):
            capacity_certificate(pe_case)

    def test_04_win64_pe_lab_ida_schema_selection_across_phases_and_wrong_abi_rejection(self):
        if not shutil.which('objdump'):
            self.skipTest('objdump absent')
        tool, model, contract, coord, store, sha, va, db_path, input_path, inst_id = self._make_lab_ida_bundle()
        loop = LlmAnalysis(
            coord.master, model, tool, 'Analyze calc_win_token',
            rounds=1, task_contract=contract, ordered_review=True,
        )
        self.assertTrue(loop.lab_ida_claims_eligible)
        self.assertEqual(loop.claim_abis, (WIN64_ABI,))
        self.assertEqual(schema_claim_abis(loop.schema), (WIN64_ABI,))

        schemas_seen = {}

        def scripted(messages, schema, **kw):
            body = json.loads(messages[-1]['content'])
            role = body['role']
            schemas_seen[role] = copy.deepcopy(schema)
            refs = [e['id'] for e in body['evidence']]
            ida_refs = [e['id'] for e in body['evidence'] if e['kind'] in ('static_provider_observation', 'tool_result')]
            claims = [_claim(WIN64_ABI, 'calc_win_token', 6, 47, refs=ida_refs)] if role in ('analyst-review', 'critic') else []
            return {
                'value': {
                    'rationale': 'calc_win_token(6) returns 47.',
                    'hypotheses': [],
                    'evidence_refs': refs,
                    'actions': [{'operation': 'ida_pseudocode', 'procedure': 'calc_win_token'}]
                    if role in ('planner', 'analyst') else [],
                    'claims': claims,
                    'assessment': 'sufficient',
                },
                'model': 'scripted',
                'usage': {},
                'transport': {'provider': 'scripted'},
            }

        with patch.object(tool, 'bind'), patch.object(LabIda, '_forward', return_value={'unit': 'ida.service'}), \
                patch.object(model, 'complete', side_effect=scripted):
            report = loop.run()

        self.assertEqual(report['effective_critic_assessment'], 'scoped_claims_verified')
        self.assertEqual(report['claim_validation']['verified'], 2)
        self.assertEqual(report['claim_validation']['method'], PE_METHOD)
        self.assertFalse(report['goal_verified'])
        for role in ('planner', 'analyst', 'analyst-review', 'critic'):
            self.assertEqual(schema_claim_abis(schemas_seen[role]), (WIN64_ABI,))
            self.assertNotIn(SYSV_ABI, json.dumps(schemas_seen[role], sort_keys=True))
        self.assertEqual(schemas_seen['planner']['properties']['claims']['maxItems'], 0)
        self.assertEqual(schemas_seen['analyst']['properties']['claims']['maxItems'], 0)
        self.assertEqual(schemas_seen['analyst-review']['properties']['claims']['maxItems'], 1)
        self.assertEqual(schemas_seen['critic']['properties']['claims']['maxItems'], 1)

        # Wrong ABI (SYSV_ABI) in Win64 PE critic schema is rejected by validate_decision AND direct verify().
        ida_obs = store.read(coord.run_id, sha, 'tool_result')[0]['id']
        wrong_abi_claim = _claim(SYSV_ABI, 'calc_win_token', 6, 47, refs=[ida_obs])
        with self.assertRaisesRegex(DecisionRejected, 'decision_schema'):
            validate_decision(
                _decision(claims=[wrong_abi_claim], refs=[ida_obs]),
                schemas_seen['critic'],
                [ida_obs],
                [],
                loop.contract,
                claim_evidence_refs=[ida_obs],
            )
        src = coord.master.record(
            'critic',
            'agent_decision',
            {
                'role': 'critic',
                'lab_context': tool.static_context,
                'decision': _decision(claims=[wrong_abi_claim], refs=[ida_obs]),
            },
            [ida_obs],
        )
        with self.assertRaisesRegex(RecoveryRequired, 'win64_amd64_int32_1arg'):
            verify(Context(coord.master, 'independent-validator'), dict(source_decision=src, index=0, claim=wrong_abi_claim))

    def test_05_ambiguous_missing_contradictory_and_observation_only_contexts_fail_closed(self):
        # (a) LabIda + PE32+ + observation-only (functions=[]): claims closed (maxItems=0), not eligible.
        tool, model, contract, coord, _, _, _, _, _, _ = self._make_lab_ida_bundle(functions=[])
        loop = LlmAnalysis(coord.master, model, tool, 'Observe only', rounds=1, task_contract=contract, ordered_review=True)
        self.assertFalse(loop.lab_ida_claims_eligible)
        self.assertEqual(loop.schema['properties']['claims']['maxItems'], 0)

        # (b) LabIda + non-PE (synthetic ELF header) target + non-empty functions: fails closed.
        elf_fake = self.root / 'not_pe.elf'
        elf_fake.write_bytes(b'\x7fELF' + b'\x00' * 128)
        tool_e, model_e, contract_e, coord_e, _, _, _, _, _, _ = self._make_lab_ida_bundle(target_path=elf_fake)
        loop_e = LlmAnalysis(coord_e.master, model_e, tool_e, 'ELF under LabIda', rounds=1, task_contract=contract_e, ordered_review=True)
        self.assertFalse(loop_e.lab_ida_claims_eligible)
        self.assertEqual(loop_e.schema['properties']['claims']['maxItems'], 0)

        # (c) LabIda + PE32+ + contradictory required_engine='ghidra': fails closed.
        tool_g, model_g, contract_g, coord_g, _, _, _, _, _, _ = self._make_lab_ida_bundle(
            required_engine='ghidra', alternative_engines=(),
        )
        loop_g = LlmAnalysis(coord_g.master, model_g, tool_g, 'Contradictory engine', rounds=1, task_contract=contract_g, ordered_review=True)
        self.assertFalse(loop_g.lab_ida_claims_eligible)
        self.assertEqual(loop_g.schema['properties']['claims']['maxItems'], 0)

        # (d) LabIda + PE32+ + contradictory static_context os='Linux' or empty machine_id: fails closed.
        for kw in (dict(static_os='Linux'), dict(machine_id='')):
            t_bad, m_bad, c_bad, co_bad, _, _, _, _, _, _ = self._make_lab_ida_bundle(**kw)
            l_bad = LlmAnalysis(co_bad.master, m_bad, t_bad, 'Bad static context', rounds=1, task_contract=c_bad, ordered_review=True)
            self.assertFalse(l_bad.lab_ida_claims_eligible, kw)
            self.assertEqual(l_bad.schema['properties']['claims']['maxItems'], 0, kw)

        # (e) LabIda + PE32+ + missing IDA target/instance pin: fails closed.
        t_np, m_np, c_np, co_np, _, _, _, _, _, _ = self._make_lab_ida_bundle(include_ida_pin=False)
        l_np = LlmAnalysis(co_np.master, m_np, t_np, 'Missing pin', rounds=1, task_contract=c_np, ordered_review=True)
        self.assertFalse(l_np.lab_ida_claims_eligible)
        self.assertEqual(l_np.schema['properties']['claims']['maxItems'], 0)

        # (f) Non-LabIda (tools=None) on a PE32+ file MUST NOT auto-select WIN64_ABI!
        pe_path, _, _ = self._make_pe_target('plain_pe.exe')
        plain_store = EvidenceStore(self.root / 'plain.sqlite')
        self.addCleanup(plain_store.close)
        plain_master = MasterOrchestrator(pe_path, plain_store, timeout=30)
        plain_model = LocalModelAdapter('lmstudio', 'http://127.0.0.1:1234', 'scripted')
        plain_loop = LlmAnalysis(plain_master, plain_model, None, 'Inspect PE without LabIda')
        self.assertFalse(plain_loop.lab_ida_claims_eligible)
        self.assertEqual(plain_loop.claim_abis, (SYSV_ABI,))
        self.assertEqual(schema_claim_abis(plain_loop.schema), (SYSV_ABI,))
        with self.assertRaisesRegex(DecisionRejected, 'decision_schema'):
            validate_decision(_decision(claims=[_claim(WIN64_ABI)], refs=[1]), plain_loop.schema, [1], [])
        # Direct SysV claim on PE32+ fails closed as unsupported (no cross-format fallback).
        ref = plain_master.record('fixture', 'header_observation', {'ok': True})
        sysv_cl = _claim(SYSV_ABI, 'calc_win_token', 6, 47, refs=[ref])
        src = plain_master.record('critic', 'agent_decision', {'decision': _decision(claims=[sysv_cl], refs=[ref])})
        verdict = verify(Context(plain_master, 'independent-validator'), dict(source_decision=src, index=0, claim=sysv_cl))
        self.assertEqual(verdict['status'], 'unsupported')
        self.assertIsNone(verdict['observed_return'])

        # (g) Direct verify() under adjudication_enabled with WIN64_ABI fails closed with RecoveryRequired.
        if shutil.which('gcc'):
            from test_multistage import setup as setup_ms
            adj_dir = self.root / 'adj-win64'
            adj_dir.mkdir()
            s_a, m_a, c_a, l_a, _ = setup_ms(adj_dir, adjudication=True)
            self.addCleanup(s_a.close)
            self.addCleanup(c_a.close)
            obs_ref = c_a.master.record('fixture', 'header_observation', {'ok': True})
            win_cl = _claim(WIN64_ABI, 'quote_total', 6, 93, refs=[obs_ref])
            src_a = c_a.master.record('critic', 'agent_decision', {'decision': _decision(claims=[win_cl], refs=[obs_ref])})
            with self.assertRaisesRegex(RecoveryRequired, 'SysV AMD64'):
                verify(Context(c_a.master, 'independent-validator'), dict(source_decision=src_a, index=0, claim=win_cl))

    def test_06_durable_resume_and_tampered_frozen_schema_abi_fail_closed(self):
        if not shutil.which('objdump'):
            self.skipTest('objdump absent')
        # (a) Win64 PE LabIda durable checkpoint resume preserves WIN64_ABI and rejects tampered SYSV_ABI/dual-ABI.
        tool, model, contract, coord, store, sha, va, db_path, input_path, inst_id = self._make_lab_ida_bundle()
        loop = LlmAnalysis(coord.master, model, tool, 'Resume test', rounds=1, task_contract=contract, ordered_review=True)

        # Seed a verified LabIda observation chain so critic opens Win64 claims.
        comp_id = {
            'run_id': coord.run_id, 'task_id': 't1', 'target_sha256': sha,
            'operation': IDA_OP, 'procedure': 'calc_win_token', 'lab': tool.static_context,
            'database': {'path': db_path, 'instance': inst_id, 'input_path': input_path},
            'route': tool.route,
        }
        obs = {
            'engine': 'ida', 'operation': 'ida_pseudocode', 'address': va,
            'database': {'path': db_path, 'instance_id': inst_id, 'opened_by_rea': True},
            'provenance': {'source': 'official Hex-Rays IDA MCP', 'target_sha256': sha},
            'validation': {'database_input_hash_matches': True, 'database_path_matches': True, 'instance_pin_matches': True},
            'result': {'name': 'calc_win_token', 'address': va, 'text': 'return (7*x+19)^0x12;', 'truncated': False},
        }
        c1 = coord.master.record('lab', 'lab_ida_completion', {'identity': comp_id, 'operation_id': fingerprint(comp_id), 'result_sha256': fingerprint(obs)})
        o1 = coord.master.record('lab', 'static_provider_observation', obs, [c1])
        t1 = coord.master.record('lab', 'tool_result', {
            'action': {'operation': 'ida_pseudocode', 'procedure': 'calc_win_token'},
            'status': 'observed', 'limitations': [],
            'result': dict(obs, evidence_ref=o1, lab_operation={'identity': comp_id, 'operation_id': fingerprint(comp_id), 'result_sha256': fingerprint(obs)}),
            'task_binding': {'contract_sha256': TaskContract.parse(contract).digest, 'target_sha256': sha},
        }, [c1, o1])

        def ok_critic(messages, schema, **kw):
            refs = [e['id'] for e in json.loads(messages[-1]['content'])['evidence']]
            return {
                'value': _decision(claims=[_claim(WIN64_ABI, 'calc_win_token', 6, 47, refs=[o1, t1])], refs=refs),
                'model': 'scripted', 'usage': {}, 'transport': {'provider': 'scripted'},
            }

        with patch.object(model, 'complete', side_effect=ok_critic):
            val, dec_id = loop.decide('critic', 'Check frozen Win64 schema')
        self.assertIsNotNone(val)
        cp = coord.journal.load_checkpoint(coord.run_id, 'decision-response/decision/critic/0/input')
        self.assertIsNotNone(cp)
        self.assertEqual(schema_claim_abis(cp['result']['schema']), (WIN64_ABI,))

        # Positive durable resume with a fresh LlmAnalysis instance preserves WIN64_ABI schema cleanly.
        resumed_loop = LlmAnalysis(coord.master, model, tool, 'Resume test', rounds=1, task_contract=contract, ordered_review=True)
        resumed_loop.decision_positions['critic'] = 1
        good_key = 'decision/critic/1'
        coord.journal.checkpoint(coord.run_id, f'decision-response/{good_key}/input', {'result': copy.deepcopy(cp['result'])}, coord.owner, coord.fence)
        seen_resume_schemas = []

        def ok_resume(messages, schema, **kw):
            seen_resume_schemas.append(copy.deepcopy(schema))
            return ok_critic(messages, schema, **kw)

        with patch.object(model, 'complete', side_effect=ok_resume):
            resumed_val, _ = resumed_loop.decide('critic', 'Resume clean Win64')
        self.assertIsNotNone(resumed_val)
        self.assertEqual(len(seen_resume_schemas), 1)
        self.assertEqual(schema_claim_abis(seen_resume_schemas[0]), (WIN64_ABI,))

        # Tamper a fresh decision's frozen input checkpoint to have SYSV_ABI or dual-ABI -> resume MUST fail closed before model call!
        for bad_abis in ((SYSV_ABI,), ABIS):
            tampered_cp = copy.deepcopy(cp['result'])
            for branch in tampered_cp['schema']['properties']['claims']['items']['anyOf']:
                branch['properties']['abi']['enum'] = list(bad_abis)
            key = f'decision/critic/tamper-{len(bad_abis)}'
            coord.journal.checkpoint(coord.run_id, f'decision-response/{key}/input', {'result': tampered_cp}, coord.owner, coord.fence)
            with self.subTest(bad_abis=bad_abis), patch.object(model, 'complete', side_effect=AssertionError('Must not call model')):
                with self.assertRaisesRegex(RecoveryRequired, 'claim ABI differs'):
                    loop._decide('critic', 'Resume tampered', decision_key=key)

        # (b) ELF capacity checkpoint tampered with WIN64_ABI fails closed in verify_capacity()!
        if shutil.which('gcc'):
            from test_multistage import setup as setup_ms, provider as ms_provider
            ms_dir = self.root / 'ms-resume'
            ms_dir.mkdir()
            s, m, c, l, _ = setup_ms(ms_dir, capacity=True)
            self.addCleanup(s.close)
            self.addCleanup(c.close)
            with patch.object(m, 'complete', side_effect=ms_provider(m, wrong=True)):
                res = l.run()
            self.assertTrue(res.get('workflow_completed'), res.get('reason'))
            frozen_critic = c.journal.load_checkpoint(c.run_id, 'decision-response/decision/critic/0/input')['result']
            verify_context(l, 'critic', 'decision/critic/0', frozen_critic)
            tampered = copy.deepcopy(frozen_critic)
            for branch in tampered['schema']['properties']['claims']['items']['anyOf']:
                branch['properties']['abi']['enum'] = [SYSV_ABI, WIN64_ABI]
            tampered['context_manifest']['used_input_bytes'] = cost(l.policy, tampered['inputs'], tampered['schema'])
            tampered['context_manifest']['serialized_input_sha256'] = fingerprint(
                dict(messages=serialize_messages(l.policy, tampered['inputs']), schema=tampered['schema'])
            )
            tampered['context_manifest_sha256'] = fingerprint(tampered['context_manifest'])
            with self.assertRaisesRegex(RecoveryRequired, 'claim ABI mismatch'):
                verify_context(l, 'critic', 'decision/critic/0', tampered)

    def test_07_canonical_claim_and_historical_verdict_reading_preserved(self):
        target = 'a' * 64
        code_sha = 'b' * 64
        dec_sha = 'c' * 64
        elf_row = dict(
            id=10,
            payload=dict(
                schema='rea.claim-verdict/1',
                target_sha256=target,
                status='verified',
                method=METHOD,
                decoder=dict(method=METHOD, decoder_sha256=dec_sha),
                claim=_claim(SYSV_ABI, 'checksum', 3, 18),
                observed_return=18,
                function=dict(entry_address='0x401000', code_sha256=code_sha),
            ),
        )
        pe_row = dict(
            id=11,
            payload=dict(
                schema='rea.claim-verdict/1',
                target_sha256=target,
                status='verified',
                method=PE_METHOD,
                decoder=dict(method=PE_METHOD, decoder_sha256=dec_sha),
                claim=_claim(WIN64_ABI, 'calc_win_token', 6, 47),
                observed_return=47,
                function=dict(entry_address='0x140001000', code_sha256=code_sha),
            ),
        )
        facts, conflicts = facts_from([elf_row, pe_row], target)
        self.assertEqual(conflicts, [])
        self.assertEqual(len(facts), 2)
        self.assertEqual({f['abi'] for f in facts}, {SYSV_ABI, WIN64_ABI})

        # Cross-ABI / cross-method verdict forgery is still rejected fail-closed!
        bad_pe_as_elf = copy.deepcopy(pe_row)
        bad_pe_as_elf['payload']['method'] = METHOD
        bad_pe_as_elf['payload']['decoder']['method'] = METHOD
        with self.assertRaises(RecoveryRequired):
            facts_from([bad_pe_as_elf], target)

        bad_elf_as_pe = copy.deepcopy(elf_row)
        bad_elf_as_pe['payload']['method'] = PE_METHOD
        bad_elf_as_pe['payload']['decoder']['method'] = PE_METHOD
        with self.assertRaises(RecoveryRequired):
            facts_from([bad_elf_as_pe], target)

        bad_v2_win64 = copy.deepcopy(pe_row)
        bad_v2_win64['payload']['schema'] = 'rea.claim-verdict/2'
        bad_v2_win64['payload']['method'] = CALL_METHOD
        with self.assertRaises(RecoveryRequired):
            facts_from([bad_v2_win64], target)


if __name__ == '__main__':
    unittest.main(verbosity=2)
