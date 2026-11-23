"""Multi-provider role policy, Gemini API adapter, LAB IDA separation, and recovery tests.

NOTE: These are scripted/unit/integration tests verifying contracts, isolation, and
recovery logic without external network calls. Live multi-agent model inference is
verified separately in the live acceptance runs.
"""
import copy
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.error import HTTPError

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / 'app'),
                str(Path(__file__).resolve().parents[1] / 'tests')]

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from rea_cloud_adapter import CloudConsent
from rea_durable_analysis import configuration_for, local_authority, registry_for
from rea_gemini_adapter import GeminiApiAdapter, GEMINI_HOST
from rea_inference import InferenceNotSent, InferenceUnresolved, ProviderRejected
from rea_lab_ida import LabIda, OP
from rea_llm_orchestration import LlmAnalysis
from rea_model_adapter import LocalModelAdapter, ModelOutputError, object_schema
from rea_model_capabilities import LEGACY, enrich_profile
from rea_operations import Invocation, fingerprint
from rea_orchestrator import EvidenceStore
from rea_quality_routing import register_routing_operations
from rea_role_policy import (
    AUTHORITY, ROLES, SCHEMA, make_roles, reassign_role_model,
    test_model_connection, validate_policy,
)
from rea_run_coordinator import RunCoordinator
from rea_task_contract import TaskContract
from rea_task_store import RecoveryRequired


def _lm_profile(model='gemma4-12b', base='http://127.0.0.1:1234'):
    return enrich_profile(dict(
        provider='lmstudio',
        base=base,
        model=model,
        context=16384,
        runtime={'id': model, 'config': {'context_length': 16384}},
    ))


def _ollama_profile(model='gemma4:12b', base='http://127.0.0.1:11434'):
    return enrich_profile(dict(provider='ollama', base=base, model=model, context=16384, digest='sha256:abc'))


def _gemini_profile(model='gemini-2.5-pro'):
    return enrich_profile(dict(provider='gemini', base=None, model=model, context=65536, api_key_env='GEMINI_API_KEY'))


def _chatgpt_profile(auth_dir, model='gpt-6-sol'):
    account = dict(account_id='acct-test-1', plan_type='plus', plan_enabled=True)
    return enrich_profile(dict(
        provider='chatgpt', base=None, model=model, context=32768,
        account=account, auth_directory=str(Path(auth_dir).resolve()), proof=None,
    ))


def _policy(target_sha, role_to_profile, *, allow_cloud=False, fallback=None):
    profiles = {}
    roles = {}
    for role in ROLES:
        prof = role_to_profile.get(role, role_to_profile['planner'])
        pid = fingerprint(prof)
        profiles[pid] = copy.deepcopy(prof)
        roles[role] = dict(
            profile=pid, mode='manual', locked=True,
            reasoning=LEGACY, calls=2, full_intervention=False, rule='manual-pinned',
        )
    doc = dict(
        schema=SCHEMA,
        target_sha256=target_sha,
        roles=roles,
        profiles=profiles,
        authority=AUTHORITY,
        transfer=dict(allow_goal=allow_cloud, allow_excerpts=False, allow_task_scope=allow_cloud),
    )
    if fallback is not None:
        fb_prof = fallback['profile']
        fb_id = fingerprint(fb_prof)
        profiles[fb_id] = copy.deepcopy(fb_prof)
        doc['fallback'] = dict(auto_fallback=bool(fallback['auto_fallback']), profile=fb_id)
    return validate_policy(doc, target_sha)


class GeminiAdapterTests(unittest.TestCase):
    def test_missing_api_key_refuses_without_secret_leak(self):
        sha = 'a' * 64
        adapter = GeminiApiAdapter('gemini-2.5-pro', CloudConsent(sha, allow_goal=True, allow_task_scope=True),
                                   api_key_env='ANKARE_TEST_MISSING_GEMINI_KEY')
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop('ANKARE_TEST_MISSING_GEMINI_KEY', None)
            with self.assertRaises(InferenceNotSent) as ctx:
                adapter.prepare()
            self.assertIn('ANKARE_TEST_MISSING_GEMINI_KEY', str(ctx.exception))

    def test_valid_structured_response_and_quota_429_and_network_drop(self):
        sha = 'b' * 64
        consent = CloudConsent(sha, allow_goal=True, allow_task_scope=True)
        adapter = GeminiApiAdapter('gemini-2.5-pro', consent, api_key_env='ANKARE_TEST_GEMINI_KEY')
        schema = object_schema({'ready': {'type': 'boolean'}})
        msgs = [
            {'role': 'system', 'content': 'Return JSON.'},
            {'role': 'user', 'content': json.dumps(dict(target_sha256=sha, goal='test', role='planner', instruction='go', evidence=[]))},
        ]
        body = json.dumps({
            'modelVersion': 'gemini-2.5-pro-001',
            'candidates': [{'content': {'parts': [{'text': '{"ready": true}'}]}, 'finishReason': 'STOP'}],
            'usageMetadata': {'promptTokenCount': 12, 'candidatesTokenCount': 4, 'totalTokenCount': 16},
        }).encode()

        class FakeConn:
            def __init__(self, status, data, *, fail_after_send=False):
                self._status = status
                self._data = data
                self._fail = fail_after_send
                self.sock = SimpleNamespace(settimeout=lambda t: None, shutdown=lambda h: None)
                self.sent_args = None
            def connect(self): pass
            def request(self, method, path, body=None, headers=None):
                self.sent_args = (method, path, body, headers)
            def getresponse(self):
                if self._fail:
                    raise OSError('connection reset')
                return SimpleNamespace(status=self._status, read=lambda n=-1: self._data)
            def close(self): pass

        with patch.dict(os.environ, {'ANKARE_TEST_GEMINI_KEY': 'secret-token-xyz'}):
            conn_ok = FakeConn(200, body)
            with patch('rea_gemini_adapter.http.client.HTTPSConnection', return_value=conn_ok) as ctor:
                res = adapter.complete(msgs, schema, timeout=15)
                self.assertEqual(ctor.call_args.args[0], GEMINI_HOST)
                method, path, _, headers = conn_ok.sent_args
                self.assertEqual(method, 'POST')
                self.assertIn('/v1beta/models/gemini-2.5-pro:generateContent', path)
                self.assertEqual(headers.get('x-goog-api-key'), 'secret-token-xyz')
                self.assertEqual(res['value'], {'ready': True})
                self.assertEqual(res['model'], 'gemini-2.5-pro')
                self.assertEqual(res['provenance']['actual_model'], 'gemini-2.5-pro-001')
                self.assertNotIn('secret-token-xyz', json.dumps(res))

            # HTTP 429 quota -> ProviderRejected
            conn_429 = FakeConn(429, b'{"error":{"message":"quota exceeded"}}')
            with patch('rea_gemini_adapter.http.client.HTTPSConnection', return_value=conn_429):
                with self.assertRaises(ProviderRejected) as ctx:
                    adapter.complete(msgs, schema, timeout=15)
                self.assertEqual(ctx.exception.provenance['http_status'], 429)

            # Network drop after send -> InferenceUnresolved
            conn_drop = FakeConn(200, b'', fail_after_send=True)
            with patch('rea_gemini_adapter.http.client.HTTPSConnection', return_value=conn_drop):
                with self.assertRaises(InferenceUnresolved):
                    adapter.complete(msgs, schema, timeout=15)


class MultiProviderPolicyAndBoundaryTests(unittest.TestCase):
    def test_mixed_providers_per_role_and_antigravity_honestly_blocked(self):
        sha = 'c' * 64
        with tempfile.TemporaryDirectory() as tmp:
            lm = _lm_profile('gemma4-12b')
            ol = _ollama_profile('gemma4:12b')
            gm = _gemini_profile('gemini-2.5-pro')
            cg = _chatgpt_profile(tmp, 'gpt-6-sol')
            policy = _policy(sha, {
                'planner': lm, 'analyst': ol, 'analyst-review': gm, 'critic': cg,
                'semantic': lm, 'critic-final': ol,
            }, allow_cloud=True)
            self.assertEqual(len(policy['profiles']), 4)
            self.assertNotIn('fallback', policy)

            # An invalid or unpinned bridge must be rejected before any model call.
            ag = enrich_profile(dict(
                provider='antigravity', base=None, model='gemini-3.5-pro', context=16384,
                bridge_path='/home/poyrazhkc/.gemini/bin/agy', bridge_sha256='0' * 64,
            ))
            with self.assertRaises((ValueError, RecoveryRequired)):
                test_model_connection(ag, target_sha256=sha)

    def test_lab_authority_denies_local_analysis_no_silent_kubuntu_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / 'notepad.exe'
            target.write_bytes(b'MZ' + b'\x00' * 64)
            sha = hashlib.sha256(target.read_bytes()).hexdigest()
            machine = '1' * 32
            provider = Mock(allow_open=False, targets={sha: r'C:\isolated\notepad.i64'},
                            instances={sha: 'inst-1'}, input_paths={sha: r'C:\orig\notepad.exe'})
            provider.client.endpoint = 'http://127.0.0.1:18737/mcp'
            lab = SimpleNamespace(engine='test', worker_identity={'worker_id': '2' * 32, 'machine_id': machine}, close=Mock())
            with patch('rea_lab_ida.check_binding'), patch.object(LabIda, '_forward', return_value={}):
                tool = LabIda(root / 'profile.json', {'lab_id': '3' * 32, 'worker': {'os': 'Windows'}}, lab, provider, 'ida.service', 8737)
                model = LocalModelAdapter('lmstudio', 'http://127.0.0.1:1234', 'gemma4-12b')
                reg = registry_for(tool, model)
                auth = local_authority(reg, machine)
                # Remote LAB machine gets analysis.ida_pseudocode; local machine gets NONE of analysis.*
                self.assertIn(OP, auth.grants[machine]['operations'])
                self.assertFalse(any(op.startswith('analysis.') for op in auth.grants['local']['operations']))
                self.assertFalse(auth.permits(Invocation(OP, {'procedure': 'WinMain'}, machine='local'), reg.operations[OP]))
                self.assertTrue(auth.permits(Invocation(OP, {'procedure': 'WinMain'}, machine=machine), reg.operations[OP]))


class MultiAgentLabRecoveryTests(unittest.TestCase):
    """Covers all 7 Section-7 recovery & operator control scenarios."""

    def _make_fixture(self, root):
        target = root / 'notepad.exe'
        target.write_bytes(b'MZ' + b'N' * 126)
        sha = hashlib.sha256(target.read_bytes()).hexdigest()
        machine = 'a' * 32
        binding = {
            'lab_id': 'c' * 32,
            'enrollment_sha256': 'd' * 64,
            'worker': {'worker_id': 'b' * 32, 'machine_id': machine, 'os': 'Windows'},
        }
        ida_profile = {
            'schema': 'rea.lab-ida-profile/1',
            'lab_id': binding['lab_id'],
            'enrollment_sha256': binding['enrollment_sha256'],
            'endpoint': 'http://127.0.0.1:18737/mcp',
            'unit': 'rea-ida-mcp-tunnel.service',
            'remote_port': 8737,
            'operations': [OP],
            'targets': {sha: dict(database=r'C:\iso\notepad.i64', input_path=r'C:\orig\notepad.exe', isolated_copy=True)},
        }
        provider = Mock(
            allow_open=False,
            targets={sha: r'C:\iso\notepad.i64'},
            instances={sha: 'inst-win116'},
            input_paths={sha: r'C:\orig\notepad.exe'},
        )
        provider.client.endpoint = 'http://127.0.0.1:18737/mcp'
        provider.dirty.exists.return_value = False
        provider.query.return_value = {
            'engine': 'ida',
            'operation': 'ida_pseudocode',
            'address': '0x14000ad5c',
            'database': {'path': r'C:\iso\notepad.i64', 'instance_id': 'inst-win116'},
            'provenance': {'target_sha256': sha, 'source': 'official Hex-Rays IDA MCP',
                           'server': {'name': 'ida', 'version': '20261028.0.3'}},
            'validation': {'instance_pin_matches': True},
            'limitations': ['Static IDA pseudocode; no functional equivalence proven.'],
            'result': {'name': 'WinMain', 'address': '0x14000ad5c', 'text': 'int __stdcall WinMain() { return 0; }'},
        }
        lab = SimpleNamespace(
            engine='lab-ida',
            worker_identity={'worker_id': 'b' * 32, 'machine_id': machine},
            capabilities={'worker_id': 'b' * 32, 'machine_id': machine, 'manifest_sha256': 'f' * 64},
            transport=SimpleNamespace(call=Mock(return_value={'worker_id': 'b' * 32, 'machine_id': machine, 'manifest_sha256': 'f' * 64})),
            close=Mock(return_value=True),
        )
        return target, sha, machine, binding, ida_profile, provider, lab

    def _valid_decision(self, body, adapter):
        role = body['role']
        refs = body.get('decision_constraints', {}).get('required_evidence_refs') or [e['id'] for e in body['evidence'][-2:]]
        actions = [dict(operation='ida_pseudocode', procedure='WinMain')] if role in ('planner', 'analyst') else []
        return dict(
            value=dict(
                rationale=f'{role} evaluated WinMain via {adapter.model}',
                hypotheses=['WinMain initializes Notepad window'],
                evidence_refs=refs,
                actions=actions,
                assessment='sufficient',
                claims=[],
            ),
            model=adapter.model,
            transport=adapter.identity,
            usage={'prompt_tokens': 50, 'completion_tokens': 25},
            elapsed=0.12,
        )

    def _run_multiagent(self, root, target, sha, machine, binding, ida_profile, provider, lab, policy,
                        complete_fn, *, resume=None, state_name='state.sqlite', lab_fail=False):
        store = EvidenceStore(root / state_name)
        c = None
        try:
            with patch('rea_lab_ida.check_binding'), patch.object(LabIda, '_forward', return_value={'unit': 'rea-ida-mcp-tunnel.service', 'forward': '127.0.0.1:18737:127.0.0.1:8737'}):
                tool = LabIda(root / 'vm116.json', binding, lab, provider, 'rea-ida-mcp-tunnel.service', 8737)
                if lab_fail:
                    tool.bind = Mock(side_effect=RecoveryRequired('LAB SSH tunnel unreachable'))
                roles, _ = make_roles(policy, sha)
                reg = registry_for(tool, roles)
                register_routing_operations(reg)
                contract = TaskContract.create(sha, required_engine='ida').document
                cfg = dict(
                    configuration_for(tool, roles, 'Analyze WinMain on VM 116', task_contract=contract),
                    lab_selection=binding,
                    lab_ida=dict(profile=ida_profile, allow_isolated_open=True),
                    role_policy=policy,
                    role_models=roles.identity,
                    review_order='analysis_before_critic',
                    native_dispatch_limit=2,
                    workflow='rea.goal-static/1',
                )
                c = RunCoordinator(
                    target, store, reg, local_authority(reg, machine),
                    run_id=resume, configuration=cfg, budgets=dict(model_calls=24, tokens=1048576, active_ms=14400000),
                )
                roles.bind(c, lambda *a: dict(state='mock_prepared'))
                with patch.object(LocalModelAdapter, 'complete', autospec=True, side_effect=complete_fn):
                    report = LlmAnalysis(c.master, roles, tool, 'Analyze WinMain on VM 116',
                                         rounds=1, task_contract=contract, ordered_review=True).run()
                c.close(completed=report['status'] not in ('paused', 'aborted'), reason=report.get('reason') or 'done')
                report['durable_state'] = c.journal.run(c.run_id)['state']
                return report, c.run_id
        finally:
            if c is not None:
                c.close()
            store.close()

    def test_7_1_and_7_7_quota_or_disconnect_no_silent_switch_then_reassign_and_resume_zero_ida_redispatch(self):
        """Scenario 7.1, 7.3 (auto_fallback=False), and 7.7:
        Critic fails with quota ProviderRejected -> run pauses with NO silent switch ->
        operator reassigns Critic to Ollama gemma4:12b -> resumes SAME RUN ->
        VM 116 IDA is NOT called again (0 redispatch) and Critic completes on Ollama!
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target, sha, machine, binding, ida_profile, provider, lab = self._make_fixture(root)
            lm = _lm_profile('gemma4-12b')
            ol = _ollama_profile('gemma4:12b')
            policy = _policy(sha, {'planner': lm, 'analyst': lm, 'analyst-review': lm, 'critic': lm})

            calls = []
            def phase1(adapter, messages, schema=None, **kw):
                body = json.loads(messages[-1]['content'])
                role = body['role']
                calls.append((role, adapter.provider, adapter.model))
                if role == 'critic':
                    raise ProviderRejected('Quota exhausted', provenance={'error_code': 'subscription_sharing_usage_limit_exceeded'})
                return self._valid_decision(body, adapter)

            rep1, run_id = self._run_multiagent(root, target, sha, machine, binding, ida_profile, provider, lab, policy, phase1)
            self.assertEqual(rep1['status'], 'paused')
            self.assertEqual(provider.query.call_count, 1)
            self.assertEqual([r for r, _, _ in calls], ['planner', 'analyst', 'analyst-review', 'critic'])

            # Operator reassigns Critic to Ollama gemma4:12b in the SAME RUN
            reassigned = reassign_role_model(root / 'state.sqlite', run_id, 'critic', ol, reason='quota_switch_to_ollama')
            self.assertEqual(reassigned['event']['role'], 'critic')
            self.assertEqual(reassigned['event']['previous_model']['provider'], 'lmstudio')
            self.assertEqual(reassigned['event']['new_model']['provider'], 'ollama')
            self.assertTrue(reassigned['event']['timestamp_utc'])

            # Resume SAME RUN: planner, analyst, IDA tool, analyst-review replayed from receipts; ONLY critic runs on Ollama!
            calls2 = []
            def phase2(adapter, messages, schema=None, **kw):
                body = json.loads(messages[-1]['content'])
                calls2.append((body['role'], adapter.provider, adapter.model))
                return self._valid_decision(body, adapter)

            rep2, run_id2 = self._run_multiagent(root, target, sha, machine, binding, ida_profile, provider, lab, policy, phase2, resume=run_id)
            self.assertEqual(run_id2, run_id)
            self.assertEqual(rep2['status'], 'partial', rep2.get('reason'))
            self.assertEqual(rep2['durable_state'], 'completed')
            # ZERO repeated IDA calls!
            self.assertEqual(provider.query.call_count, 1)
            # ONLY critic was dispatched on resume, using Ollama!
            self.assertEqual(calls2, [('critic', 'ollama', 'gemma4:12b')])
            decisions = {e['agent']: e['payload']['transport']['provider'] for e in rep2['evidence'] if e['kind'] == 'agent_decision'}
            self.assertEqual(decisions['planner'], 'lmstudio')
            self.assertEqual(decisions['analyst'], 'lmstudio')
            self.assertEqual(decisions['analyst-review'], 'lmstudio')
            self.assertEqual(decisions['critic'], 'ollama')
            self.assertTrue(any(e['kind'] == 'role_model_reassignment' for e in rep2['evidence']))

    def test_7_3_explicit_opt_in_auto_fallback_on_quota_exhaustion(self):
        """When operator explicitly enables auto_fallback=True + fallback profile, ProviderRejected switches transparently with audit evidence."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target, sha, machine, binding, ida_profile, provider, lab = self._make_fixture(root)
            lm = _lm_profile('gemma4-12b')
            ol = _ollama_profile('gemma4:12b')
            policy = _policy(sha, {'planner': lm, 'analyst': lm, 'analyst-review': lm, 'critic': lm},
                             fallback=dict(auto_fallback=True, profile=ol))

            def complete(adapter, messages, schema=None, **kw):
                body = json.loads(messages[-1]['content'])
                if body['role'] == 'critic' and adapter.provider == 'lmstudio':
                    raise ProviderRejected('Quota 429', provenance={'status': 429})
                return self._valid_decision(body, adapter)

            rep, _ = self._run_multiagent(root, target, sha, machine, binding, ida_profile, provider, lab, policy, complete)
            self.assertEqual(rep['status'], 'partial', rep.get('reason'))
            self.assertEqual(provider.query.call_count, 1)
            self.assertTrue(any(e['kind'] == 'role_explicit_fallback' for e in rep['evidence']))
            critic_ev = next(e for e in rep['evidence'] if e['kind'] == 'agent_decision' and e['agent'] == 'critic')
            self.assertEqual(critic_ev['payload']['transport']['provider'], 'ollama')

    def test_7_2_malformed_model_output_triggers_bounded_repair(self):
        """Scenario 7.2: Model emits invalid output once, triggers bounded 1 repair, then succeeds."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target, sha, machine, binding, ida_profile, provider, lab = self._make_fixture(root)
            lm = _lm_profile('gemma4-12b')
            policy = _policy(sha, {'planner': lm, 'analyst': lm, 'analyst-review': lm, 'critic': lm})
            bad_once = {'fired': False}

            def complete(adapter, messages, schema=None, **kw):
                body = json.loads(messages[-1]['content'])
                if body['role'] == 'analyst-review' and not bad_once['fired']:
                    bad_once['fired'] = True
                    raise ModelOutputError('Invalid JSON from model', {
                        'model': adapter.model, 'content': '{broken', 'usage': {},
                        'finish_reason': 'stop', 'transport': adapter.identity,
                    })
                return self._valid_decision(body, adapter)

            rep, _ = self._run_multiagent(root, target, sha, machine, binding, ida_profile, provider, lab, policy, complete)
            self.assertEqual(rep['status'], 'partial', rep.get('reason'))
            self.assertTrue(any(e['kind'] == 'model_repair_attempt' for e in rep['evidence']))
            self.assertTrue(any(e['kind'] == 'model_repair_outcome' and e['payload']['state'] == 'accepted' for e in rep['evidence']))

    def test_7_4_lab_disconnect_pauses_explicitly_without_local_fallback(self):
        """Scenario 7.4: LAB unreachable pauses run before any model inference; zero local tool execution."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target, sha, machine, binding, ida_profile, provider, lab = self._make_fixture(root)
            lm = _lm_profile('gemma4-12b')
            policy = _policy(sha, {'planner': lm, 'analyst': lm, 'analyst-review': lm, 'critic': lm})
            called = {'models': 0}

            def complete(adapter, messages, schema=None, **kw):
                called['models'] += 1
                return self._valid_decision(json.loads(messages[-1]['content']), adapter)

            rep, _ = self._run_multiagent(root, target, sha, machine, binding, ida_profile, provider, lab, policy, complete, lab_fail=True)
            self.assertEqual(rep['status'], 'paused')
            self.assertIn('LAB SSH tunnel unreachable', rep['reason'])
            self.assertEqual(called['models'], 0)
            self.assertEqual(provider.query.call_count, 0)

    def test_7_5_lost_tool_reply_recovers_committed_ida_terminal_without_redispatch(self):
        """Scenario 7.5: If lab_ida_completion committed before crash, LabIda.recover returns result with 0 IDA calls."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target, sha, machine, binding, ida_profile, provider, lab = self._make_fixture(root)
            store = EvidenceStore(root / 'lost.sqlite')
            try:
                with patch('rea_lab_ida.check_binding'), patch.object(LabIda, '_forward', return_value={'unit': 'rea-ida-mcp-tunnel.service', 'forward': '127.0.0.1:18737:127.0.0.1:8737'}):
                    tool = LabIda(root / 'vm116.json', binding, lab, provider, 'rea-ida-mcp-tunnel.service', 8737)
                    reg = registry_for(tool)
                    c = RunCoordinator(target, store, reg, local_authority(reg, machine), configuration=configuration_for(tool, goal='recover'))
                    inv = Invocation(OP, {'procedure': 'WinMain'}, machine=machine)
                    res = c.execute('stage-000/analysis-tool-0', inv)
                    self.assertEqual(provider.query.call_count, 1)
                    # Simulate lost operation_receipt by calling LabIda.recover directly
                    row = c.journal.tasks(c.run_id)['stage-000/analysis-tool-0']
                    recovered = tool.recover(c.master, inv, row)
                    self.assertEqual(recovered['state'], 'complete')
                    self.assertEqual(recovered['result']['result']['name'], 'WinMain')
                    self.assertEqual(provider.query.call_count, 1)
                    c.close(completed=True)
            finally:
                store.close()

    def test_7_6_gui_goal_dialog_combines_lab_ida_role_policy_and_offline_reopen(self):
        """Scenario 7.6 + GUI integration: GoalDialog accepts LAB IDA + role_policy, renders role + IDA summary, and reopens offline with 0 network/subprocess."""
        from PyQt5.QtWidgets import QApplication
        from rehkc_goal_ui import GoalDialog
        from rehkc_goal_state import SCHEMA as UI_SCHEMA

        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target, sha, machine, binding, ida_profile, provider, lab = self._make_fixture(root)
            lm = _lm_profile('gemma4-12b')
            ol = _ollama_profile('gemma4:12b')
            policy = _policy(sha, {'planner': lm, 'analyst': lm, 'analyst-review': ol, 'critic': ol})

            def complete(adapter, messages, schema=None, **kw):
                return self._valid_decision(json.loads(messages[-1]['content']), adapter)

            rep, run_id = self._run_multiagent(root, target, sha, machine, binding, ida_profile, provider, lab, policy, complete)
            self.assertEqual(rep['status'], 'partial', rep.get('reason'))

            # Create job directory matching GoalDialog.open_record contract
            job = root / 'job'
            job.mkdir(mode=0o700)
            state_dst = job / 'state.sqlite'
            state_dst.write_bytes((root / 'state.sqlite').read_bytes())
            os.chmod(state_dst, 0o600)
            lab_selection = dict(profile=str((root / 'vm116.json').resolve()), binding=binding)
            ida_spec = dict(profile=ida_profile, allow_isolated_open=True)
            contract = TaskContract.create(sha, required_engine='ida').document
            record = dict(
                schema=UI_SCHEMA,
                target=str(target.resolve()),
                engine='',
                goal='Analyze WinMain on VM 116',
                provider='lmstudio',
                base='http://127.0.0.1:1234',
                model='gemma4-12b',
                cloud_model='',
                run_id=run_id,
                lab_selection=lab_selection,
                lab_ida=ida_spec,
                lab_ida_sha256=fingerprint(ida_spec),
                ida_procedure='',
                task_contract=contract,
                task_contract_sha256=fingerprint(contract),
                role_policy=policy,
                role_policy_sha256=fingerprint(policy),
            )
            for fname, data in (
                ('run.json', record),
                ('lab-selection.json', lab_selection),
                ('lab-ida-config.json', ida_spec),
                ('task-contract.json', contract),
                ('role-policy.json', policy),
            ):
                p = job / fname
                p.write_text(json.dumps(data, ensure_ascii=False, indent=2))
                os.chmod(p, 0o600)

            sqlite_before = hashlib.sha256(state_dst.read_bytes()).hexdigest()
            blocked_events = []
            guard_active = {'on': False}

            def audit_hook(event, args):
                if guard_active['on'] and event in ('socket.connect', 'subprocess.Popen'):
                    blocked_events.append((event, args))
                    raise RuntimeError(f'Offline reopen audit blocked {event}')

            dlg = GoalDialog()
            sys.addaudithook(audit_hook)
            guard_active['on'] = True
            try:
                dlg.open_record(job / 'run.json')
                app.processEvents()
                self.assertEqual(dlg.run_id, run_id)
                self.assertEqual(dlg.snapshot['state'], 'completed')
                self.assertIn('ÇOK AJANLI MODEL KAYITLARI', dlg.report_text.toPlainText())
                self.assertIn('ARAÇ GÖZLEMİ (IDA MCP', dlg.report_text.toPlainText())
                self.assertIn('WinMain', dlg.report_text.toPlainText())
                self.assertIn('lmstudio/gemma4-12b', dlg.report_text.toPlainText())
                self.assertIn('ollama/gemma4:12b', dlg.report_text.toPlainText())
                # Completed lab_ida resume is a read-only no-op (zero QProcess!)
                dlg.resume()
                app.processEvents()
            finally:
                guard_active['on'] = False
                dlg.close()
                app.processEvents()
            self.assertEqual(blocked_events, [])
            self.assertEqual(hashlib.sha256(state_dst.read_bytes()).hexdigest(), sqlite_before)

    def test_role_panel_auto_fallback_default_off_and_explicit_opt_in(self):
        from PyQt5.QtWidgets import QApplication
        from rehkc_role_panel import RolePanel
        app = QApplication.instance() or QApplication([])
        sha = 'e' * 64
        panel = RolePanel(lambda: ('lmstudio', 'http://127.0.0.1:1234', 'gemma4-12b'))
        lm = _lm_profile('gemma4-12b')
        ol = _ollama_profile('gemma4:12b')
        panel.set_catalog([
            dict(id=fingerprint(lm), label='gemma4-12b — LM Studio', profile=lm),
            dict(id=fingerprint(ol), label='gemma4:12b — Ollama', profile=ol),
        ])
        panel.enabled_box.setChecked(True)
        # Default: auto_fallback OFF -> no fallback key in document
        self.assertFalse(panel.auto_fallback.isChecked())
        doc_off = panel.document(sha)
        self.assertNotIn('fallback', doc_off)
        # Opt-in: auto_fallback ON -> explicit fallback profile included
        panel.auto_fallback.setChecked(True)
        idx = panel.fallback_model.findData(fingerprint(ol))
        self.assertGreaterEqual(idx, 0)
        panel.fallback_model.setCurrentIndex(idx)
        doc_on = panel.document(sha)
        self.assertTrue(doc_on['fallback']['auto_fallback'])
        self.assertEqual(doc_on['fallback']['profiles'], [fingerprint(ol)])
        panel.close()
        app.processEvents()


if __name__ == '__main__':
    unittest.main()
