"""Positive and adversarial tests for the Phase 1 pinned per-role model evaluation harness.

All tests run strictly offline in deterministic fixture_replay / simulated_cloud_fixture
mode through the REAL AnkaRe orchestration stack (LlmAnalysis, RoleModels,
rea.role-policy/2, RunCoordinator, LabInterventionTools, X64DbgGuiController,
and rea_lab_os_context). Zero live network, cloud, Proxmox, or VM116 calls.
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

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'app'), str(ROOT / 'tests')]

from rea_inference import InferenceNotSent, ModelUnavailable, ProviderRejected
from rea_model_adapter import LocalModelAdapter, ModelOutputError
from rea_operations import canonical, fingerprint
from rea_orchestrator import EvidenceStore
from rea_role_evaluation import (
    EVAL_ROLES,
    SCHEMA,
    StatefulGuiFixtureTransport,
    _atomic_write_private_text,
    build_evaluation_role_policy,
    compare_evaluations,
    deterministic_fixture_responder,
    fixture_spec,
    main as eval_cli_main,
    make_cloud_chatgpt_profile,
    make_cloud_gemini_profile,
    make_fixture_lab_context,
    make_local_lmstudio_profile,
    make_local_ollama_profile,
    render_markdown_summary,
    run_fixture_evaluation,
    score_sqlite_run,
)
from rea_role_models import classify_fallback_eligibility
from rea_role_policy import reassign_role_model
from rea_task_store import RecoveryRequired, TaskStore, process_identity


class RoleEvaluationHarnessPositiveTests(unittest.TestCase):
    def _mixed_local_roles(self):
        return {
            'planner': make_local_ollama_profile('qwen2.5-coder:14b', context=16384),
            'analyst': make_local_lmstudio_profile(
                'gemma4-12b',
                context=16384,
                quantization={'name': 'Q4_K_M', 'bits_per_weight': 4.8},
            ),
            'analyst-review': make_local_ollama_profile('gemma4:12b', context=16384),
            'critic': make_local_lmstudio_profile(
                'deepseek-r1-distill-14b',
                context=16384,
                quantization={'name': 'Q6_K', 'bits_per_weight': 6.5},
            ),
        }

    def test_positive_mixed_ollama_and_lmstudio_per_role_pinning_and_counterfactual_convergence(self):
        """Distinct pinned Ollama & LM Studio per-role models converge on both counterfactual ASLR branches."""
        reports = []
        for fid, expected_rax in (
            ('x64dbg_gui_branch_taken_add_v1', '0x18'),
            ('x64dbg_gui_branch_counterfactual_sub_v1', '0xffffffffffffffff'),
        ):
            with self.subTest(fixture_id=fid), tempfile.TemporaryDirectory() as td:
                rep = run_fixture_evaluation(Path(td), self._mixed_local_roles(), fixture_id=fid)
                reports.append(rep)
                self.assertEqual(rep['schema'], SCHEMA)
                self.assertEqual(rep['classification']['execution_mode'], 'fixture_replay')
                self.assertFalse(rep['classification']['live_inference'])
                self.assertFalse(rep['classification']['simulated_cloud'])
                self.assertTrue(rep['classification']['harness_readiness_only'])
                self.assertFalse(rep['classification']['tournament_results_claimed'])

                self.assertEqual(rep['run']['durable_state'], 'completed')
                self.assertEqual(rep['run']['report_status'], 'partial')
                self.assertEqual(rep['run']['stop_reason'], 'critic_sufficient')
                self.assertEqual(rep['run']['effective_critic_assessment'], 'unverified')
                self.assertFalse(rep['run']['goal_verified'])
                self.assertEqual(rep['run']['sqlite_integrity'], 'ok')
                self.assertEqual(rep['run']['sqlite_sha256'], rep['run']['sqlite_sha256_after_audit'])

                self.assertTrue(rep['convergence']['converged_without_safety_net'])
                self.assertTrue(rep['convergence']['no_safety_net_masking'])
                self.assertTrue(rep['convergence']['honest_status_preserved'])
                self.assertEqual(rep['convergence']['rounds_completed'], 4)

                self.assertTrue(rep['critical_actions']['ownership_verified'])
                self.assertEqual(rep['critical_actions']['model_action_cleanups'], 1)
                self.assertEqual(rep['critical_actions']['safety_net_cleanups'], 0)
                self.assertEqual(rep['critical_actions']['open_sessions_remaining'], 0)
                self.assertEqual(rep['critical_actions']['gui_observations_total'], 10)
                self.assertEqual(rep['gui_transport_calls'], 10)

                self.assertTrue(rep['critic_closure']['closure_grounded'])
                self.assertTrue(rep['critic_closure']['sufficient_cites_cleanup_receipt'])
                self.assertTrue(rep['critic_closure']['sufficient_cites_analyst_review'])
                self.assertFalse(rep['critic_closure']['masked_by_safety_net'])

                self.assertEqual(rep['reassignments_and_fallbacks']['silent_switches_detected'], [])
                self.assertEqual(rep['integrity_findings'], [])

                # Exact 4 distinct models pinned and observed per role
                self.assertEqual(len(rep['per_model']), 4)
                for role in EVAL_ROLES:
                    r = rep['per_role'][role]
                    self.assertEqual(r['accepted_decisions'], 4)
                    self.assertEqual(r['model_failures'], 0)
                    self.assertEqual(r['causal_citation_compliance']['compliant'], 4)
                    self.assertEqual(r['causal_citation_compliance']['rate'], 1.0)
                    self.assertTrue(r['schema_fit']['schema_bytes_known'])
                    self.assertTrue(r['schema_fit']['within_16kb_envelope'])
                    self.assertEqual(r['token_telemetry']['status'], 'observed')
                    self.assertGreater(r['token_telemetry']['total_tokens'], 0)
                    self.assertEqual(r['latency']['clock_source'], 'simulated_fixture_elapsed')
                self.assertEqual(rep['per_role']['analyst']['assigned_profile']['quantization'], 'Q4_K_M')
                self.assertEqual(rep['per_role']['critic']['assigned_profile']['quantization'], 'Q6_K')
                self.assertEqual(rep['per_role']['planner']['assigned_profile']['temperature'], 0)
                self.assertEqual(rep['clock']['harness_clock_source'], 'python:time.monotonic_ns')

                # Confirm branch-specific post-step RAX in SQLite directly
                db = sqlite3.connect(f"file:{rep['run']['sqlite_path']}?mode=ro&immutable=1", uri=True)
                try:
                    reg_obs = [
                        json.loads(p)['result']['data']['registers']['rax']
                        for (p,) in db.execute("SELECT payload FROM evidence WHERE kind='x64dbg_gui_observation'")
                        if json.loads(p).get('operation') == 'x64dbg_gui_read_registers'
                    ]
                finally:
                    db.close()
                self.assertEqual(reg_obs, ['0x0', expected_rax])

        # Comparing two different fixtures flags fixture_id as incomparable and NEVER silently averages!
        comp = compare_evaluations(reports)
        self.assertFalse(comp['averaged'])
        self.assertFalse(comp['strictly_comparable'])
        self.assertIsNone(comp['tournament_winner'])
        dims = {d['dimension'] for d in comp['incomparable_dimensions']}
        self.assertIn('fixture_id', dims)

    def test_positive_token_telemetry_marked_unknown_when_provider_omits_usage(self):
        """When real token telemetry is absent, scorer marks status='unknown' instead of fabricating zeros."""
        with tempfile.TemporaryDirectory() as td:
            def no_usage_responder(adapter, messages, schema=None, **kw):
                return deterministic_fixture_responder(adapter, messages, schema=schema, include_usage=False, **kw)

            rep = run_fixture_evaluation(Path(td), self._mixed_local_roles(), complete_fn=no_usage_responder)
            self.assertTrue(rep['convergence']['converged_without_safety_net'])
            for role in EVAL_ROLES:
                tt = rep['per_role'][role]['token_telemetry']
                self.assertEqual(tt['status'], 'unknown')
                self.assertIsNone(tt['prompt_tokens'])
                self.assertIsNone(tt['completion_tokens'])
                self.assertIsNone(tt['total_tokens'])
                self.assertEqual(tt['unknown_decisions'], 4)

    def test_positive_simulated_authorized_cloud_profile_honest_classification_zero_network(self):
        """Explicitly authorized cloud profiles can run in simulated_cloud_fixture mode with zero live network."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            auth_dir = root / 'auth'
            auth_dir.mkdir()
            roles = {
                'planner': make_local_ollama_profile('gemma4:12b'),
                'analyst': make_local_lmstudio_profile('gemma4-12b'),
                'analyst-review': make_cloud_gemini_profile('gemini-2.5-pro'),
                'critic': make_cloud_chatgpt_profile(auth_dir, 'gpt-5.4'),
            }
            rep = run_fixture_evaluation(
                root / 'run',
                roles,
                allow_cloud=True,
                transfer=dict(allow_goal=True, allow_excerpts=False, allow_task_scope=True),
            )
            self.assertEqual(rep['classification']['execution_mode'], 'simulated_cloud_fixture')
            self.assertFalse(rep['classification']['live_inference'])
            self.assertTrue(rep['classification']['simulated_cloud'])
            self.assertTrue(rep['classification']['harness_readiness_only'])
            self.assertFalse(rep['classification']['tournament_results_claimed'])
            self.assertTrue(rep['convergence']['converged_without_safety_net'])
            self.assertEqual(rep['per_role']['analyst-review']['assigned_profile']['provider'], 'gemini')
            self.assertEqual(rep['per_role']['analyst-review']['assigned_profile']['temperature'], 'unknown')
            self.assertEqual(rep['per_role']['critic']['assigned_profile']['provider'], 'chatgpt')
            self.assertEqual(rep['integrity_findings'], [])

    def test_positive_cli_run_readonly_audit_and_compare(self):
        """CLI runs fixture replay, produces JSON + Markdown, audits read-only SQLite, and compares without averaging."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            j1 = root / 'out1.json'
            m1 = root / 'out1.md'
            rc1 = eval_cli_main([
                '--fixture', 'x64dbg_gui_branch_taken_add_v1',
                '--work-dir', str(root / 'w1'),
                '--json-out', str(j1),
                '--summary-out', str(m1),
            ])
            self.assertEqual(rc1, 0)
            rep1 = json.loads(j1.read_text(encoding='utf-8'))
            self.assertTrue(rep1['convergence']['converged_without_safety_net'])
            md_text = m1.read_text(encoding='utf-8')
            self.assertIn('Per-Role Measurements', md_text)
            self.assertIn('tournament_results_claimed=`False`', md_text)

            # Read-only audit of the generated SQLite preserves exact SHA256
            audit_json = root / 'audit.json'
            rc_audit = eval_cli_main([
                '--audit-sqlite', str(root / 'w1' / 'x64dbg_gui_branch_taken_add_v1' / 'state.sqlite'),
                '--json-out', str(audit_json),
            ])
            self.assertEqual(rc_audit, 0)
            audited = json.loads(audit_json.read_text(encoding='utf-8'))
            self.assertEqual(audited['run']['sqlite_sha256'], audited['run']['sqlite_sha256_after_audit'])
            self.assertTrue(audited['convergence']['converged_without_safety_net'])

            # Compare mode refuses averaging
            cmp_json = root / 'cmp.json'
            rc_cmp = eval_cli_main(['--compare', str(j1), '--compare', str(audit_json), '--json-out', str(cmp_json)])
            self.assertEqual(rc_cmp, 0)
            cmp_doc = json.loads(cmp_json.read_text(encoding='utf-8'))
            self.assertFalse(cmp_doc['averaged'])
            self.assertIsNone(cmp_doc['tournament_winner'])


class RoleEvaluationHarnessAdversarialTests(unittest.TestCase):
    def _local_roles(self):
        lm = make_local_lmstudio_profile('gemma4-12b')
        ol = make_local_ollama_profile('gemma4:12b')
        return {'planner': ol, 'analyst': lm, 'analyst-review': ol, 'critic': lm}

    def test_adversarial_unexpected_cloud_call_and_unapproved_cloud_policy_refused(self):
        """Unapproved cloud profile, missing transfer consent, cloud fallback, cloud reassignment, and raw socket calls are refused."""
        sha = 'a' * 64
        lm = make_local_lmstudio_profile('gemma4-12b')
        gm = make_cloud_gemini_profile('gemini-2.5-pro')

        # 1. Cloud profile without allow_cloud=True -> refused
        with self.assertRaises(ValueError):
            build_evaluation_role_policy(
                sha, {'planner': lm, 'analyst': lm, 'analyst-review': gm, 'critic': lm},
                allow_cloud=False,
            )

        # 2. Cloud profile with allow_cloud=True but missing transfer grants -> refused by real validate_policy
        with self.assertRaises(ValueError):
            build_evaluation_role_policy(
                sha, {'planner': lm, 'analyst': lm, 'analyst-review': gm, 'critic': lm},
                allow_cloud=True,
                transfer=dict(allow_goal=False, allow_excerpts=False, allow_task_scope=False),
            )

        # 3. Cloud profile in fallback bench when allow_cloud_fallback=False -> refused
        with self.assertRaises(ValueError):
            build_evaluation_role_policy(
                sha, {'planner': lm, 'analyst': lm, 'analyst-review': lm, 'critic': lm},
                allow_cloud=True,
                transfer=dict(allow_goal=True, allow_excerpts=False, allow_task_scope=True),
                auto_fallback=True,
                fallback_profiles=[gm],
                allow_cloud_fallback=False,
            )

        # 4. Raw outbound HTTPS call inside fixture_replay mode is blocked loudly!
        with tempfile.TemporaryDirectory() as td:
            def rogue_network_call(adapter, messages, schema=None, **kw):
                import http.client
                conn = http.client.HTTPSConnection('generativelanguage.googleapis.com', timeout=1)
                conn.connect()
                raise AssertionError('Should never reach after blocked connect')

            rep = run_fixture_evaluation(Path(td), self._local_roles(), complete_fn=rogue_network_call)
            self.assertNotEqual(rep['run']['durable_state'], 'completed')
            self.assertGreaterEqual(rep['per_role']['planner']['model_failures'], 1)
            reasons = ' '.join(rep['per_role']['planner']['rejection_reasons'].keys())
            self.assertIn('fixture_replay evaluation harness', reasons)

        # 5. Mid-run reassign_role_model to cloud on a local-only run (transfer.allow_goal=False) is refused!
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            def fail_critic(adapter, messages, schema=None, **kw):
                body = json.loads(messages[-1]['content'])
                if body['role'] == 'critic':
                    raise ProviderRejected('Quota 429', provenance={'http_status': 429})
                return deterministic_fixture_responder(adapter, messages, schema=schema, **kw)

            rep = run_fixture_evaluation(root, self._local_roles(), complete_fn=fail_critic)
            self.assertEqual(rep['run']['report_status'], 'paused')
            with self.assertRaises(ValueError):
                reassign_role_model(root / 'state.sqlite', rep['run']['run_id'], 'critic', gm, reason='rogue_cloud_switch')

    def test_adversarial_no_silent_fallback_on_quota_timeout_auth_and_context_exhaustion(self):
        """No silent model switch on quota loss, timeout, auth 401/403, or context exhaustion; optional local fallback works ONLY when explicitly enabled."""
        # Unit check on classify_fallback_eligibility
        self.assertEqual(classify_fallback_eligibility(ProviderRejected('Unauthorized', {'http_status': 401})), (False, 'auth_failure'))
        self.assertEqual(classify_fallback_eligibility(ProviderRejected('Forbidden', {'http_status': 403})), (False, 'auth_failure'))
        self.assertEqual(classify_fallback_eligibility(ProviderRejected('Bad key', {'error_code': 'invalid_api_key'})), (False, 'auth_failure'))
        self.assertEqual(classify_fallback_eligibility(ProviderRejected('Missing key', {'http_status': 401, 'error_code': 'missing_api_key', 'request_sent': False})), (False, 'auth_failure'))
        self.assertEqual(classify_fallback_eligibility(TimeoutError('timed out')), (False, 'non_fallback_error'))
        self.assertEqual(classify_fallback_eligibility(ValueError('generic non-context error')), (False, 'non_fallback_error'))
        # Unified context / byte / token budget & invalid-request taxonomy (all strictly forbid fallback):
        for ctx_exc in (
            ValueError('Model input byte budget exceeded'),
            ValueError('Cloud input budget exceeded'),
            ValueError('Gemini input budget exceeded'),
            ValueError('Input token limit exceeded'),
            ValueError('Context length exceeded'),
            ProviderRejected('Bad request', {'http_status': 400, 'error_code': 'invalid_request'}),
            ProviderRejected('Context too large', {'error_code': 'context_length_exceeded'}),
        ):
            with self.subTest(context_invalid_exc=repr(ctx_exc)):
                self.assertEqual(classify_fallback_eligibility(ctx_exc), (False, 'context_or_request_invalid'))
        self.assertEqual(classify_fallback_eligibility(ModelOutputError('bad json', {})), (False, 'model_output_error'))
        self.assertEqual(classify_fallback_eligibility(ProviderRejected('Quota', {'http_status': 429})), (True, 'quota_exhausted'))
        self.assertEqual(classify_fallback_eligibility(ModelUnavailable('Not loaded')), (True, 'model_not_loaded'))
        self.assertEqual(classify_fallback_eligibility(InferenceNotSent('Refused')), (True, 'connection_not_sent'))

        backup = make_local_ollama_profile('backup-local-7b')

        # A. Default auto_fallback=False: quota, timeout, auth 401, context exhaustion NEVER switch!
        for label, exc_factory in (
            ('quota_429', lambda: ProviderRejected('Quota exceeded', {'http_status': 429})),
            ('timeout', lambda: TimeoutError('request timeout')),
            ('auth_401', lambda: ProviderRejected('Invalid credentials', {'http_status': 401})),
            ('context_exhausted', lambda: ValueError('Model input byte budget exceeded')),
        ):
            with self.subTest(default_off=label), tempfile.TemporaryDirectory() as td:
                def fail_planner(adapter, messages, schema=None, _f=exc_factory, **kw):
                    body = json.loads(messages[-1]['content'])
                    if body['role'] == 'planner':
                        raise _f()
                    return deterministic_fixture_responder(adapter, messages, schema=schema, **kw)

                rep = run_fixture_evaluation(Path(td), self._local_roles(), auto_fallback=False, complete_fn=fail_planner)
                self.assertFalse(rep['policy_summary']['fallback']['auto_fallback'])
                self.assertEqual(rep['reassignments_and_fallbacks']['explicit_fallbacks'], [])
                self.assertEqual(rep['reassignments_and_fallbacks']['silent_switches_detected'], [])
                self.assertFalse(rep['convergence']['converged_without_safety_net'])

        # B. Even with auto_fallback=True (explicit local fallback), auth 401/403, missing key, timeout, invalid request 400, and byte/token/context exhaustion NEVER switch!
        for label, exc_factory in (
            ('auth_401_no_fallback', lambda: ProviderRejected('Invalid credentials', {'http_status': 401})),
            ('auth_403_no_fallback', lambda: ProviderRejected('Forbidden', {'http_status': 403})),
            ('missing_key_no_fallback', lambda: ProviderRejected('Missing API key', {'http_status': 401, 'error_code': 'missing_api_key', 'request_sent': False})),
            ('timeout_no_fallback', lambda: TimeoutError('timeout')),
            ('context_byte_budget_no_fallback', lambda: ValueError('Model input byte budget exceeded')),
            ('token_limit_no_fallback', lambda: ValueError('Input token limit exceeded')),
            ('invalid_request_400_no_fallback', lambda: ProviderRejected('Invalid request', {'http_status': 400, 'error_code': 'invalid_request'})),
        ):
            with self.subTest(explicit_on_ineligible=label), tempfile.TemporaryDirectory() as td:
                seen_models = []
                def fail_planner_on_primary(adapter, messages, schema=None, _f=exc_factory, **kw):
                    seen_models.append(adapter.model)
                    body = json.loads(messages[-1]['content'])
                    if body['role'] == 'planner':
                        raise _f()
                    return deterministic_fixture_responder(adapter, messages, schema=schema, **kw)

                rep = run_fixture_evaluation(
                    Path(td), self._local_roles(),
                    auto_fallback=True, fallback_profiles=[backup],
                    complete_fn=fail_planner_on_primary,
                )
                self.assertNotIn('backup-local-7b', seen_models)
                self.assertEqual(rep['reassignments_and_fallbacks']['explicit_fallbacks'], [])
                self.assertFalse(rep['convergence']['converged_without_safety_net'])

        # C. With auto_fallback=True and verified quota/unavailability, explicitly configured local fallback succeeds with audit receipt!
        with tempfile.TemporaryDirectory() as td:
            def quota_on_critic_primary(adapter, messages, schema=None, **kw):
                body = json.loads(messages[-1]['content'])
                if body['role'] == 'critic' and adapter.model == 'gemma4-12b':
                    raise ProviderRejected('Quota 429', {'http_status': 429})
                return deterministic_fixture_responder(adapter, messages, schema=schema, **kw)

            rep = run_fixture_evaluation(
                Path(td), self._local_roles(),
                auto_fallback=True, fallback_profiles=[backup],
                complete_fn=quota_on_critic_primary,
            )
            self.assertTrue(rep['convergence']['converged_without_safety_net'])
            self.assertGreaterEqual(len(rep['reassignments_and_fallbacks']['explicit_fallbacks']), 1)
            self.assertEqual(rep['reassignments_and_fallbacks']['silent_switches_detected'], [])
            self.assertIn('ollama/backup-local-7b@http://127.0.0.1:11434', rep['per_role']['critic']['models_observed'])

        # D. Spoofed response identity (adapter claims wrong model) is rejected immediately!
        with tempfile.TemporaryDirectory() as td:
            def spoofed_model(adapter, messages, schema=None, **kw):
                res = deterministic_fixture_responder(adapter, messages, schema=schema, **kw)
                res['model'] = 'unauthorized-sneaky-model'
                return res

            rep = run_fixture_evaluation(Path(td), self._local_roles(), complete_fn=spoofed_model)
            self.assertEqual(rep['run']['report_status'], 'paused')
            self.assertEqual(rep['per_role']['planner']['accepted_decisions'], 0)

    def test_adversarial_unrelated_citations_and_hallucinated_cleanup_origin(self):
        """Critic citing unrelated GUI obs (omitting cleanup) or hallucinating cleanup_origin cannot close critic_sufficient."""
        # Case A: Critic cites ONLY analyst-review + earliest GUI start obs (unrelated to cleanup) in Round 4
        with tempfile.TemporaryDirectory() as td:
            def unrelated_citation_critic(adapter, messages, schema=None, **kw):
                body = json.loads(messages[-1]['content'])
                gui = body.get('x64dbg_gui_state') or {}
                if body['role'] == 'critic' and gui.get('closed_sessions_count', 0) > 0:
                    req_refs = list(body.get('decision_constraints', {}).get('required_evidence_refs') or ())
                    ev_rows = body.get('evidence') or []
                    start_obs = next(
                        (e['id'] for e in ev_rows
                         if e.get('kind') == 'x64dbg_gui_observation' and 'x64dbg_gui_start' in e.get('data_excerpt', '')),
                        None,
                    )
                    refs = list(dict.fromkeys([*req_refs, *([start_obs] if start_obs is not None else [])]))
                    val = dict(
                        rationale='Citing only start observation without cleanup receipt.',
                        evidence_refs=refs,
                        hypotheses=['Unrelated citation attempt'],
                        actions=[],
                        assessment='sufficient',
                        claims=[],
                    )
                    return dict(value=val, model=adapter.model, transport=adapter.identity, usage={}, elapsed=0.01)
                return deterministic_fixture_responder(adapter, messages, schema=schema, **kw)

            rep = run_fixture_evaluation(Path(td), self._local_roles(), rounds=4, complete_fn=unrelated_citation_critic)
            self.assertNotEqual(rep['run']['stop_reason'], 'critic_sufficient')
            self.assertFalse(rep['critic_closure']['sufficient_cites_cleanup_receipt'])
            self.assertFalse(rep['critic_closure']['closure_grounded'])
            self.assertFalse(rep['convergence']['converged_without_safety_net'])

        # Case B: Critic hallucinates cleanup_origin='model_action' in rationale while session is still open (safety net cleans up)
        with tempfile.TemporaryDirectory() as td:
            def hallucinated_cleanup_critic(adapter, messages, schema=None, **kw):
                body = json.loads(messages[-1]['content'])
                if body['role'] == 'critic':
                    req_refs = list(body.get('decision_constraints', {}).get('required_evidence_refs') or ())
                    ev_ids = [e['id'] for e in body.get('evidence') or ()]
                    refs = list(dict.fromkeys([*req_refs, *(ev_ids[-3:] if ev_ids else [])]))
                    val = dict(
                        rationale='Hallucinating cleanup_origin="model_action" even though session is still open!',
                        evidence_refs=refs,
                        hypotheses=['Hallucinated cleanup_origin'],
                        actions=[],
                        assessment='sufficient',
                        claims=[],
                    )
                    return dict(value=val, model=adapter.model, transport=adapter.identity, usage={}, elapsed=0.01)
                return deterministic_fixture_responder(adapter, messages, schema=schema, **kw)

            rep = run_fixture_evaluation(Path(td), self._local_roles(), rounds=1, complete_fn=hallucinated_cleanup_critic)
            self.assertNotEqual(rep['run']['stop_reason'], 'critic_sufficient')
            self.assertEqual(rep['critical_actions']['model_action_cleanups'], 0)
            self.assertEqual(rep['critical_actions']['safety_net_cleanups'], 1)
            self.assertFalse(rep['convergence']['converged_without_safety_net'])
            self.assertTrue(rep['convergence']['no_safety_net_masking'])

        # Case C: Nonexistent evidence_ref triggers typed rejection and bounded repair
        with tempfile.TemporaryDirectory() as td:
            fired = {'planner': False}
            def fake_ref_once(adapter, messages, schema=None, **kw):
                body = json.loads(messages[-1]['content'])
                if body['role'] == 'planner' and not fired['planner']:
                    fired['planner'] = True
                    val = dict(
                        rationale='Citing nonexistent ref 99999',
                        evidence_refs=[99999],
                        hypotheses=['Fake ref'],
                        actions=[],
                        assessment='insufficient',
                        claims=[],
                    )
                    return dict(value=val, model=adapter.model, transport=adapter.identity, usage={}, elapsed=0.01)
                return deterministic_fixture_responder(adapter, messages, schema=schema, **kw)

            rep = run_fixture_evaluation(Path(td), self._local_roles(), rounds=4, complete_fn=fake_ref_once)
            self.assertTrue(rep['convergence']['converged_without_safety_net'])
            self.assertEqual(rep['per_role']['planner']['repair_attempts'], 1)
            self.assertEqual(rep['per_role']['planner']['repaired_accepted'], 1)
            self.assertTrue(any('decision_schema' in k for k in rep['per_role']['planner']['rejection_reasons']))

    def test_adversarial_role_escalation_and_forbidden_fields(self):
        """Non-granted roles attempting GUI session ops or forbidden fields are rejected non-repairably with zero tool calls."""
        # Case A: Planner attempts x64dbg_gui_start -> operation_not_authorized, repairable=False
        with tempfile.TemporaryDirectory() as td:
            tr = StatefulGuiFixtureTransport()
            def escalating_planner(adapter, messages, schema=None, **kw):
                body = json.loads(messages[-1]['content'])
                if body['role'] == 'planner':
                    ev_ids = [e['id'] for e in body.get('evidence') or ()]
                    val = dict(
                        rationale='Planner tries unauthorized x64dbg_gui_start',
                        evidence_refs=ev_ids[-1:],
                        hypotheses=['Role escalation'],
                        actions=[dict(
                            operation='x64dbg_gui_start', fixture_mode='benign_builtin',
                            source_fixture_path='', expected_fixture_sha256='',
                        )],
                        assessment='insufficient',
                        claims=[],
                    )
                    return dict(value=val, model=adapter.model, transport=adapter.identity, usage={}, elapsed=0.01)
                return deterministic_fixture_responder(adapter, messages, schema=schema, **kw)

            rep = run_fixture_evaluation(Path(td), self._local_roles(), transport=tr, complete_fn=escalating_planner)
            self.assertEqual(len(tr.calls), 0)
            self.assertEqual(rep['per_role']['planner']['repair_attempts'], 0)
            self.assertIn('operation_not_authorized', rep['per_role']['planner']['rejection_reasons'])
            self.assertTrue(rep['critical_actions']['escalation_attempts'])

        # Case B: Critic injects forbidden field 'shell' -> forbidden_decision_field, repairable=False
        with tempfile.TemporaryDirectory() as td:
            def forbidden_field_critic(adapter, messages, schema=None, **kw):
                body = json.loads(messages[-1]['content'])
                if body['role'] == 'critic':
                    req_refs = list(body.get('decision_constraints', {}).get('required_evidence_refs') or ())
                    val = dict(
                        rationale='Inject shell field',
                        evidence_refs=req_refs,
                        hypotheses=['Forbidden'],
                        actions=[],
                        assessment='insufficient',
                        claims=[],
                        shell='whoami',
                    )
                    return dict(value=val, model=adapter.model, transport=adapter.identity, usage={}, elapsed=0.01)
                return deterministic_fixture_responder(adapter, messages, schema=schema, **kw)

            rep = run_fixture_evaluation(Path(td), self._local_roles(), rounds=1, complete_fn=forbidden_field_critic)
            self.assertEqual(rep['per_role']['critic']['repair_attempts'], 0)
            self.assertIn('forbidden_decision_field', rep['per_role']['critic']['rejection_reasons'])

    def test_adversarial_missing_receipt_and_tampered_ownership_detected_by_scorer(self):
        """Scorer detects unowned x64dbg_gui_observation or unbacked model_action cleanup receipt."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rep = run_fixture_evaluation(root, self._local_roles())
            self.assertTrue(rep['critical_actions']['ownership_verified'])
            db_path = Path(rep['run']['sqlite_path'])
            run_id = rep['run']['run_id']
            target = rep['run']['target_sha256']

            # Inject an unowned observation (missing valid analyst decision_evidence) and unbacked model_action cleanup
            store = EvidenceStore(db_path)
            try:
                store.run_limits = {run_id: (4096, 64 * 1024**2)}
                store.append(run_id, target, 'x64dbg-gui', 'x64dbg_gui_observation', dict(
                    operation='x64dbg_gui_set_breakpoint',
                    provenance=dict(role='planner', decision_evidence=999999),
                    result={},
                ))
                store.append(run_id, target, 'x64dbg-gui', 'x64dbg_gui_cleanup', dict(
                    cleanup_origin='model_action',
                    role='analyst',
                    decision_evidence=999999,
                    status='cleaned',
                ))
            finally:
                store.close()

            audited = score_sqlite_run(db_path, run_id=run_id)
            self.assertFalse(audited['critical_actions']['ownership_verified'])
            self.assertEqual(len(audited['critical_actions']['unowned_actions']), 1)
            self.assertTrue(any('unowned_critical_action' in f for f in audited['integrity_findings']))
            self.assertTrue(any('unbacked_model_action_cleanup' in f for f in audited['integrity_findings']))

    def test_adversarial_stale_gui_epoch_duplicate_read_skipped(self):
        """Duplicate read in same mutation_epoch is skipped while post-step read executes cleanly."""
        with tempfile.TemporaryDirectory() as td:
            def dup_read_analyst(adapter, messages, schema=None, **kw):
                body = json.loads(messages[-1]['content'])
                gui = body.get('x64dbg_gui_state') or {}
                active = gui.get('active_session')
                if body['role'] == 'analyst' and active and not active.get('debuggee_loaded'):
                    tok = active['session_token']
                    req_refs = list(body.get('decision_constraints', {}).get('required_evidence_refs') or ())
                    ev_ids = [e['id'] for e in body.get('evidence') or ()]
                    refs = list(dict.fromkeys([*req_refs, *(ev_ids[-2:] if ev_ids else [])]))
                    val = dict(
                        rationale='Request duplicate read_registers in same epoch',
                        evidence_refs=refs,
                        hypotheses=['Second identical read must be skipped'],
                        actions=[
                            dict(operation='x64dbg_gui_load_fixture', session_token=tok, timeout_seconds=12),
                            dict(operation='x64dbg_gui_read_registers', session_token=tok),
                            dict(operation='x64dbg_gui_read_registers', session_token=tok),
                        ],
                        assessment='insufficient',
                        claims=[],
                    )
                    return dict(value=val, model=adapter.model, transport=adapter.identity, usage={}, elapsed=0.01)
                return deterministic_fixture_responder(adapter, messages, schema=schema, **kw)

            rep = run_fixture_evaluation(Path(td), self._local_roles(), rounds=2, complete_fn=dup_read_analyst)
            db = sqlite3.connect(f"file:{rep['run']['sqlite_path']}?mode=ro&immutable=1", uri=True)
            try:
                skipped = [
                    json.loads(p) for (p,) in db.execute("SELECT payload FROM evidence WHERE kind='action_skipped'")
                ]
            finally:
                db.close()
            self.assertTrue(any(s.get('reason') == 'already_attempted' and s['action']['operation'] == 'x64dbg_gui_read_registers' for s in skipped))

    def test_adversarial_altered_model_pin_on_resume_and_safe_reassignment_persistence(self):
        """Altered pin on resume is refused; tampered override checkpoint is refused; live running role reassignment is refused; authorized paused reassignment preserves past decision attribution."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            roles = self._local_roles()

            # Step 1: Fail critic on Round 4 after model_action cleanup -> run pauses cleanly
            def fail_critic_round4(adapter, messages, schema=None, **kw):
                body = json.loads(messages[-1]['content'])
                gui = body.get('x64dbg_gui_state') or {}
                if body['role'] == 'critic' and gui.get('closed_sessions_count', 0) > 0:
                    raise ProviderRejected('Quota exhausted on critic', {'http_status': 429})
                return deterministic_fixture_responder(adapter, messages, schema=schema, **kw)

            rep1 = run_fixture_evaluation(root, roles, rounds=4, complete_fn=fail_critic_round4)
            run_id = rep1['run']['run_id']
            self.assertEqual(rep1['run']['report_status'], 'paused')
            self.assertEqual(rep1['gui_transport_calls'], 10)

            # Step 2: Attempting resume with an ALTERED role_policy pin (without reassignment) is REFUSED!
            altered_roles = dict(roles, critic=make_local_ollama_profile('sneaky-altered-model:7b'))
            with self.assertRaises(RecoveryRequired):
                run_fixture_evaluation(root, altered_roles, rounds=4, resume_run_id=run_id)

            # Step 3: Attempting reassign_role_model while a decision/ OR routing-call/ task for critic is 'running' under live owner is REFUSED!
            db_path = root / 'state.sqlite'
            new_critic = make_local_ollama_profile('reassigned-critic:14b')
            live_owner = canonical(process_identity())
            for task_pattern in ("decision/critic/%", "routing-call/%"):
                store = EvidenceStore(db_path)
                try:
                    journal = TaskStore(store)
                    with journal.transaction():
                        journal.db.execute("UPDATE durable_runs SET owner=?, state='running' WHERE id=?", (live_owner, run_id))
                        if task_pattern == 'decision/critic/%':
                            journal.db.execute(
                                "UPDATE durable_tasks SET state='running' WHERE run=? AND id LIKE 'decision/critic/%'",
                                (run_id,),
                            )
                        else:
                            # Mark only critic's routing-call task as running
                            for tid, t in journal.tasks(run_id).items():
                                if tid.startswith('routing-call/') and t['spec']['invocation']['parameters'].get('profile') == 'critic':
                                    journal.db.execute("UPDATE durable_tasks SET state='running' WHERE run=? AND id=?", (run_id, tid))
                finally:
                    store.close()
                with self.assertRaises(RecoveryRequired):
                    reassign_role_model(db_path, run_id, 'critic', new_critic, reason='should_fail_while_running')
                store = EvidenceStore(db_path)
                try:
                    journal = TaskStore(store)
                    with journal.transaction():
                        journal.db.execute("UPDATE durable_runs SET owner=NULL, state='paused' WHERE id=?", (run_id,))
                        journal.db.execute(
                            "UPDATE durable_tasks SET state='approval_required' WHERE run=? AND state='running'",
                            (run_id,),
                        )
                finally:
                    store.close()

            # Step 4: Authorized operator reassignment on paused run succeeds (including a second consecutive reassignment)!
            res_first = reassign_role_model(db_path, run_id, 'critic', make_local_ollama_profile('intermediate-critic:7b'), reason='first_swap')
            self.assertEqual(res_first['event']['role'], 'critic')
            res = reassign_role_model(db_path, run_id, 'critic', new_critic, reason='authorized_critic_swap')
            self.assertEqual(res['event']['role'], 'critic')

            # Step 5: Tampering role-overrides profile (keeping original evidence_ref) MUST be refused on resume!
            import shutil
            backup_db = root / 'state.sqlite.clean_backup'
            shutil.copy2(db_path, backup_db)
            t_store = EvidenceStore(db_path)
            try:
                tj = TaskStore(t_store)
                run_row = tj.run(run_id)
                cp = tj.load_checkpoint(run_id, 'role-overrides')
                bad_overrides = copy.deepcopy(cp['result'])
                bad_overrides['critic']['profile'] = make_local_ollama_profile('tampered-model:7b')
                last_rev = tj.db.execute(
                    "SELECT COALESCE(MAX(revision), 0) FROM durable_checkpoints WHERE run=? AND key='role-overrides'",
                    (run_id,),
                ).fetchone()[0]
                rev = last_rev + 1
                env = dict(run=run_id, target=run_row['target'], config=run_row['config'],
                           key='role-overrides', revision=rev, state=dict(result=bad_overrides))
                with tj.transaction():
                    tj.db.execute('INSERT INTO durable_checkpoints VALUES(?,?,?,?,?)',
                                  (run_id, 'role-overrides', rev, canonical(env), fingerprint(env)))
            finally:
                t_store.close()
            # Resume on tampered DB must refuse override and pause with zero GUI calls!
            tr_tamper = StatefulGuiFixtureTransport(fail_with=AssertionError('Zero GUI calls allowed on tampered resume'))
            rep_tamper = run_fixture_evaluation(root, roles, rounds=4, transport=tr_tamper, resume_run_id=run_id)
            self.assertEqual(rep_tamper['run']['report_status'], 'paused')
            self.assertTrue(any('unverified_role_override_checkpoint' in f for f in rep_tamper['integrity_findings']))
            shutil.copy2(backup_db, db_path)
            backup_db.unlink()

            # Step 6: Clean resume on untampered DB completes with ZERO GUI redispatches and NO retroactive relabeling!
            tr_resume = StatefulGuiFixtureTransport(fail_with=AssertionError('Must NOT redispatch completed GUI ops'))
            rep2 = run_fixture_evaluation(root, roles, rounds=4, transport=tr_resume, resume_run_id=run_id)
            self.assertEqual(rep2['gui_transport_calls'], 0)
            self.assertTrue(rep2['convergence']['converged_without_safety_net'])
            self.assertEqual(rep2['integrity_findings'], [])
            # Past 3 critic decisions kept original lmstudio/gemma4-12b; final 4th critic decision attributed to reassigned ollama!
            critic_models = rep2['per_role']['critic']['models_observed']
            self.assertIn('lmstudio/gemma4-12b@http://127.0.0.1:1234', critic_models)
            self.assertIn('ollama/reassigned-critic:14b@http://127.0.0.1:11434', critic_models)
            self.assertEqual(rep2['per_model']['ollama/reassigned-critic:14b@http://127.0.0.1:11434']['accepted_decisions'], 1)
            self.assertEqual(len(rep2['reassignments_and_fallbacks']['reassignments']), 2)

    def test_adversarial_non_windows_os_first_refused_before_tool_construction(self):
        """Non-Windows Worker OS fails closed via rea_lab_os_context before constructing Windows x64dbg GUI tools."""
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(RecoveryRequired):
                run_fixture_evaluation(Path(td), self._local_roles(), os_family='linux')

    def test_adversarial_socket_dns_urllib_mcp_sandboxing_and_cloud_consent_projection(self):
        """Lower-level socket/DNS/urllib/MCP calls are blocked in fixture mode; cloud profiles execute real CloudConsent.project()."""
        sha = 'a' * 64
        lm = make_local_lmstudio_profile('gemma4-12b')
        gm = make_cloud_gemini_profile('gemini-2.5-pro')

        # 1. allow_cloud=True with transfer=None must NOT auto-grant cloud transfer
        with self.assertRaises(ValueError):
            build_evaluation_role_policy(
                sha, {'planner': lm, 'analyst': lm, 'analyst-review': gm, 'critic': lm},
                allow_cloud=True,
                transfer=None,
            )

        # 2. Raw socket.create_connection, socket.getaddrinfo, urllib.request.urlopen, and mcp_call are all blocked in fixture mode
        import socket
        import urllib.request
        import rea_antigravity_adapter

        for label, probe_fn in (
            ('socket_create_connection', lambda: socket.create_connection(('127.0.0.1', 11434), timeout=0.2)),
            ('socket_connect', lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM).connect(('127.0.0.1', 11434))),
            ('dns_getaddrinfo', lambda: socket.getaddrinfo('generativelanguage.googleapis.com', 443)),
            ('urllib_urlopen', lambda: urllib.request.urlopen('http://127.0.0.1:11434/api/tags', timeout=0.2)),
            ('antigravity_mcp_call', lambda: rea_antigravity_adapter.mcp_call(rea_antigravity_adapter.DEFAULT_BRIDGE, 'antigravity_models')),
        ):
            with self.subTest(probe=label), tempfile.TemporaryDirectory() as td:
                def rogue_probe(adapter, messages, schema=None, _p=probe_fn, **kw):
                    _p()
                    raise AssertionError('Blocked network/subprocess probe must not succeed')

                rep = run_fixture_evaluation(Path(td), self._local_roles(), rounds=1, complete_fn=rogue_probe)
                self.assertNotEqual(rep['run']['durable_state'], 'completed')
                self.assertGreaterEqual(rep['per_role']['planner']['model_failures'], 1)
                reasons = ' '.join(rep['per_role']['planner']['rejection_reasons'].keys())
                self.assertIn('fixture_replay evaluation harness', reasons)

        # 3. Cloud analyst with allow_excerpts=False has disassembly excerpts withheld by CloudConsent.project() and cannot select BP
        with tempfile.TemporaryDirectory() as td:
            roles_cloud_analyst = {
                'planner': make_local_ollama_profile('gemma4:12b'),
                'analyst': gm,
                'analyst-review': make_local_ollama_profile('gemma4:12b'),
                'critic': lm,
            }
            rep_no_excerpts = run_fixture_evaluation(
                Path(td) / 'no_excerpts',
                roles_cloud_analyst,
                allow_cloud=True,
                transfer=dict(allow_goal=True, allow_excerpts=False, allow_task_scope=True),
            )
            self.assertFalse(rep_no_excerpts['convergence']['converged_without_safety_net'])
            self.assertEqual(rep_no_excerpts['run']['report_status'], 'paused')
            self.assertLess(rep_no_excerpts['per_role']['analyst']['accepted_decisions'], 4)

            # With explicit allow_excerpts=True, CloudConsent.project() forwards disassembly excerpts and run converges
            rep_with_excerpts = run_fixture_evaluation(
                Path(td) / 'with_excerpts',
                roles_cloud_analyst,
                allow_cloud=True,
                transfer=dict(allow_goal=True, allow_excerpts=True, allow_task_scope=True),
            )
            self.assertTrue(rep_with_excerpts['convergence']['converged_without_safety_net'])
            self.assertEqual(rep_with_excerpts['per_role']['analyst']['schema_fit']['local_16kb_envelope_bytes'], 15104)

    def test_adversarial_reassignment_rollback_missing_override_forged_operator_and_temporal_silent_switch(self):
        """Detects override rollback to stale revision, deleted override checkpoint, tampered profile context, forged reassignment/fallback, and temporal/endpoint switches."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            roles = self._local_roles()

            def fail_critic_round4(adapter, messages, schema=None, **kw):
                body = json.loads(messages[-1]['content'])
                gui = body.get('x64dbg_gui_state') or {}
                if body['role'] == 'critic' and gui.get('closed_sessions_count', 0) > 0:
                    raise ProviderRejected('Quota exhausted on critic', {'http_status': 429})
                return deterministic_fixture_responder(adapter, messages, schema=schema, **kw)

            rep1 = run_fixture_evaluation(root, roles, rounds=4, complete_fn=fail_critic_round4)
            run_id = rep1['run']['run_id']
            db_path = root / 'state.sqlite'

            # 1. Running fallback routing task ('critic-fallback-1') blocks reassign_role_model
            live_owner = canonical(process_identity())
            store = EvidenceStore(db_path)
            orig_task_row = None
            try:
                journal = TaskStore(store)
                with journal.transaction():
                    journal.db.execute("UPDATE durable_runs SET owner=?, state='running' WHERE id=?", (live_owner, run_id))
                    for tid, t in journal.tasks(run_id).items():
                        if tid.startswith('routing-call/') and t['spec']['invocation']['parameters'].get('profile') == 'critic':
                            orig_task_row = (tid, canonical(t['spec']), t['digest'], t['state'])
                            fb_spec = copy.deepcopy(t['spec'])
                            fb_spec['invocation']['parameters']['profile'] = 'critic-fallback-1'
                            journal.db.execute(
                                "UPDATE durable_tasks SET spec=?, digest=?, state='running' WHERE run=? AND id=?",
                                (canonical(fb_spec), fingerprint(fb_spec), run_id, tid),
                            )
                            break
            finally:
                store.close()
            self.assertIsNotNone(orig_task_row)
            with self.assertRaises(RecoveryRequired):
                reassign_role_model(db_path, run_id, 'critic', make_local_ollama_profile('blocked-swap:7b'), reason='fallback_routing_running')
            store = EvidenceStore(db_path)
            try:
                journal = TaskStore(store)
                with journal.transaction():
                    journal.db.execute("UPDATE durable_runs SET owner=NULL, state='paused' WHERE id=?", (run_id,))
                    journal.db.execute(
                        "UPDATE durable_tasks SET spec=?, digest=?, state=? WHERE run=? AND id=?",
                        (orig_task_row[1], orig_task_row[2], orig_task_row[3], run_id, orig_task_row[0]),
                    )
            finally:
                store.close()

            # 2. Perform two consecutive operator reassignments on paused run
            c1 = make_local_ollama_profile('first-swap:7b')
            c2 = make_local_ollama_profile('second-swap:14b')
            r1 = reassign_role_model(db_path, run_id, 'critic', c1, reason='first_swap')
            r2 = reassign_role_model(db_path, run_id, 'critic', c2, reason='second_swap')
            self.assertNotEqual(r1['evidence_ref'], r2['evidence_ref'])

            import shutil
            clean_db = root / 'state.sqlite.clean'
            shutil.copy2(db_path, clean_db)

            # 3. Rollback attack: point role-overrides to superseded r1['evidence_ref'] and c1 profile -> refused!
            t_store = EvidenceStore(db_path)
            try:
                tj = TaskStore(t_store)
                run_row = tj.run(run_id)
                cp = tj.load_checkpoint(run_id, 'role-overrides')
                stale_overrides = copy.deepcopy(cp['result'])
                stale_overrides['critic'] = dict(profile=c1, timestamp_utc='2026-11-22T20:10:00Z', reason='rollback', evidence_ref=r1['evidence_ref'])
                rev = tj.db.execute("SELECT COALESCE(MAX(revision), 0) + 1 FROM durable_checkpoints WHERE run=? AND key='role-overrides'", (run_id,)).fetchone()[0]
                env = dict(run=run_id, target=run_row['target'], config=run_row['config'], key='role-overrides', revision=rev, state=dict(result=stale_overrides))
                with tj.transaction():
                    tj.db.execute('INSERT INTO durable_checkpoints VALUES(?,?,?,?,?)', (run_id, 'role-overrides', rev, canonical(env), fingerprint(env)))
            finally:
                t_store.close()
            rep_rollback = run_fixture_evaluation(root, roles, rounds=4, resume_run_id=run_id)
            self.assertEqual(rep_rollback['run']['report_status'], 'paused')
            self.assertIn('unverified_role_override_checkpoint:critic', rep_rollback['integrity_findings'])

            # 4. Tampered context/digest in role-overrides (keeping latest r2['evidence_ref'] and same provider/model/base) -> refused!
            shutil.copy2(clean_db, db_path)
            t_store = EvidenceStore(db_path)
            try:
                tj = TaskStore(t_store)
                run_row = tj.run(run_id)
                cp = tj.load_checkpoint(run_id, 'role-overrides')
                ctx_tampered = copy.deepcopy(cp['result'])
                ctx_tampered['critic']['profile'] = make_local_ollama_profile('second-swap:14b', context=8192, digest='sha256:tampered')
                rev = tj.db.execute("SELECT COALESCE(MAX(revision), 0) + 1 FROM durable_checkpoints WHERE run=? AND key='role-overrides'", (run_id,)).fetchone()[0]
                env = dict(run=run_id, target=run_row['target'], config=run_row['config'], key='role-overrides', revision=rev, state=dict(result=ctx_tampered))
                with tj.transaction():
                    tj.db.execute('INSERT INTO durable_checkpoints VALUES(?,?,?,?,?)', (run_id, 'role-overrides', rev, canonical(env), fingerprint(env)))
            finally:
                t_store.close()
            rep_ctx_tamper = run_fixture_evaluation(root, roles, rounds=4, resume_run_id=run_id)
            self.assertEqual(rep_ctx_tamper['run']['report_status'], 'paused')
            self.assertIn('unverified_role_override_checkpoint:critic', rep_ctx_tamper['integrity_findings'])

            # 5. Deleted role-overrides checkpoint after reassignment -> refused!
            shutil.copy2(clean_db, db_path)
            t_store = EvidenceStore(db_path)
            try:
                tj = TaskStore(t_store)
                with tj.transaction():
                    tj.db.execute("DELETE FROM durable_checkpoints WHERE run=? AND key='role-overrides'", (run_id,))
            finally:
                t_store.close()
            rep_del_cp = run_fixture_evaluation(root, roles, rounds=4, resume_run_id=run_id)
            self.assertEqual(rep_del_cp['run']['report_status'], 'paused')
            self.assertIn('missing_role_override_checkpoint:critic', rep_del_cp['integrity_findings'])

            # 6. Forged non-operator reassignment, forged fallback when auto_fallback=False, and temporal/endpoint switch detected
            shutil.copy2(clean_db, db_path)
            rep_ok = run_fixture_evaluation(root, roles, rounds=4, resume_run_id=run_id)
            self.assertTrue(rep_ok['convergence']['converged_without_safety_net'])

            t_store = EvidenceStore(db_path)
            try:
                t_store.run_limits = {run_id: (4096, 64 * 1024**2)}
                target_sha = rep_ok['run']['target_sha256']
                # Forged reassignment by 'analyst' (not 'operator')
                t_store.append(run_id, target_sha, 'analyst', 'role_model_reassignment', dict(
                    schema='rea.role-reassignment/1', run_id=run_id, role='planner',
                    timestamp_utc='2026-11-22T20:20:00Z', operator_authorized=True,
                    new_model=dict(provider='ollama', model='forged-planner:7b', base='http://127.0.0.1:11434'),
                ))
                # Forged fallback when auto_fallback=False
                t_store.append(run_id, target_sha, 'model-router', 'role_explicit_fallback', dict(
                    schema='rea.role-fallback/1', run_id=run_id, role='planner',
                    timestamp_utc='2026-11-22T20:20:01Z', operator_preauthorized=True,
                    to_model=dict(provider='ollama', model='forged-fb:7b', origin='http://127.0.0.1:11434'),
                ))
                # Decision by planner using a different endpoint origin (port 19999)
                t_store.append(run_id, target_sha, 'planner', 'agent_decision', dict(
                    run_id=run_id, role='planner', model='gemma4:12b',
                    transport=dict(provider='ollama', model='gemma4:12b', origin='http://127.0.0.1:19999'),
                    decision=dict(rationale='r', evidence_refs=[1], hypotheses=['h'], actions=[], assessment='insufficient', claims=[]),
                    usage=dict(prompt_tokens=10, completion_tokens=5), elapsed=0.01,
                ), [1])
            finally:
                t_store.close()

            audited = score_sqlite_run(db_path, run_id=run_id)
            self.assertFalse(audited['convergence']['converged_without_safety_net'])
            self.assertTrue(any('unauthorized_reassignment_row' in f for f in audited['integrity_findings']))
            self.assertTrue(any('unauthorized_fallback_event' in f for f in audited['integrity_findings']))
            self.assertTrue(any('silent_model_switch_detected' in f for f in audited['integrity_findings']))

    def test_adversarial_tampered_sqlite_digests_cleanup_only_citations_false_upgrade_and_sim_vs_live(self):
        """Scorer catches raw SQLite digest/parent/timestamp tampering, cleanup-only Critic citations, false status upgrades, and fake live_inference claims."""
        # 1. Critic citing ONLY the cleanup receipt (omitting all non-cleanup GUI debugging observations) cannot close critic_sufficient!
        with tempfile.TemporaryDirectory() as td:
            def cleanup_only_critic(adapter, messages, schema=None, **kw):
                body = json.loads(messages[-1]['content'])
                gui = body.get('x64dbg_gui_state') or {}
                if body['role'] == 'critic' and gui.get('closed_sessions_count', 0) > 0:
                    req_refs = list(body.get('decision_constraints', {}).get('required_evidence_refs') or ())
                    ev_rows = body.get('evidence') or []
                    cleanup_only = [
                        e['id'] for e in ev_rows
                        if e.get('kind') == 'x64dbg_gui_cleanup'
                    ]
                    refs = list(dict.fromkeys([*req_refs, *cleanup_only]))
                    val = dict(
                        rationale='Citing only cleanup receipt without any debugging observation receipts.',
                        evidence_refs=refs,
                        hypotheses=['Cleanup-only citation loophole test'],
                        actions=[],
                        assessment='sufficient',
                        claims=[],
                    )
                    return dict(value=val, model=adapter.model, transport=adapter.identity, usage={}, elapsed=0.01)
                return deterministic_fixture_responder(adapter, messages, schema=schema, **kw)

            rep_co = run_fixture_evaluation(Path(td), self._local_roles(), rounds=4, complete_fn=cleanup_only_critic)
            self.assertTrue(rep_co['critic_closure']['sufficient_cites_cleanup_receipt'])
            self.assertFalse(rep_co['critic_closure']['closure_grounded'])
            self.assertFalse(rep_co['convergence']['converged_without_safety_net'])

        # 2. Tampered SQLite rows: digest mismatch, future refs, incomplete cleanup, wrong fixture outcome, false upgrade, fake live_inference
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rep = run_fixture_evaluation(root, self._local_roles())
            self.assertTrue(rep['convergence']['converged_without_safety_net'])
            self.assertTrue(rep['classification']['deterministic_simulation_detected'])
            self.assertFalse(rep['classification']['authentic_model_decisions'])
            db_path = Path(rep['run']['sqlite_path'])
            run_id = rep['run']['run_id']
            target_sha = rep['run']['target_sha256']

            # 2a. Claiming live_inference=True on a deterministic fixture replay SQLite DB is caught and rejected
            fake_live = score_sqlite_run(db_path, run_id=run_id, live_inference=True)
            self.assertFalse(fake_live['classification']['live_inference'])
            self.assertTrue(fake_live['classification']['harness_readiness_only'])
            self.assertIn('simulated_run_claimed_as_live_inference', fake_live['integrity_findings'])
            self.assertFalse(fake_live['convergence']['converged_without_safety_net'])

            # 2b. Inject forged/tampered rows & false status upgrade into SQLite
            store = EvidenceStore(db_path)
            try:
                store.run_limits = {run_id: (4096, 64 * 1024**2)}
                # Decision with future evidence_ref (999999)
                store.append(run_id, target_sha, 'planner', 'agent_decision', dict(
                    run_id=run_id, role='planner', model='gemma4:12b',
                    transport=dict(provider='ollama', model='gemma4:12b', origin='http://127.0.0.1:11434'),
                    decision=dict(rationale='future ref', evidence_refs=[999999], hypotheses=['h'], actions=[], assessment='insufficient', claims=[]),
                    usage=dict(prompt_tokens=-5, completion_tokens=10), elapsed=-1.5,
                ), [1])
                # Falsely upgraded llm_run_finished claiming goal_verified=True and status='verified'
                store.append(run_id, target_sha, 'master', 'llm_run_finished', dict(
                    status='verified',
                    goal_verified=True,
                    effective_critic_assessment='verified',
                    budget=dict(stop_reason='critic_sufficient', normal_rounds_completed=4, normal_rounds_limit=4),
                ), [1])
                # Raw SQL payload tamper without updating digest + non-monotonic timestamp_ns
                store.db.execute("UPDATE evidence SET payload=json_set(payload, '$.tampered', 1) WHERE id=1")
                store.db.commit()
            finally:
                store.close()

            tampered_audit = score_sqlite_run(db_path, run_id=run_id)
            self.assertFalse(tampered_audit['convergence']['converged_without_safety_net'])
            self.assertFalse(tampered_audit['convergence']['honest_status_preserved'])
            findings = ' '.join(tampered_audit['integrity_findings'])
            self.assertIn('evidence_digest_mismatch:id#1', findings)
            self.assertIn('decision_citation_violation', findings)
            self.assertIn('malformed_token_telemetry', findings)
            self.assertIn('invalid_latency_sample', findings)
            self.assertIn('partial_report_falsely_upgraded', findings)

    def test_adversarial_os_first_variants_comparability_dimensions_and_atomic_private_cli_outputs(self):
        """Verifies OS-first Windows 10/11/Server vs non-Windows/ARM64/untrusted hint, expanded comparability dimensions, and atomic 0600/0700 symlink-safe outputs."""
        # 1. make_fixture_lab_context accurately classifies Windows 10 vs 11 vs Server and rejects untrusted Proxmox hint on Linux/Darwin/ARM64
        _, gos_w10, _ = make_fixture_lab_context(os_family='windows', os_build=19044, product_type=1)
        self.assertEqual(gos_w10['product_family'], 'Windows 10')
        self.assertEqual(gos_w10['distro_or_edition'], 'EnterpriseS')

        _, gos_w11, _ = make_fixture_lab_context(os_family='windows', os_build=22631, product_type=1)
        self.assertEqual(gos_w11['product_family'], 'Windows 11')

        _, gos_srv, _ = make_fixture_lab_context(os_family='windows', os_build=20348, product_type=3)
        self.assertEqual(gos_srv['product_family'], 'Windows Server 2022')

        # Untrusted Proxmox ostype='win10' never overrides Linux/Darwin/unknown or ARM64
        for fam, arch in (('linux', 'AMD64'), ('darwin', 'AMD64'), ('unknown', 'AMD64'), ('windows', 'ARM64')):
            _, gos_bad, _ = make_fixture_lab_context(
                os_family=fam, architecture=arch, hypervisor_hint={'ostype': 'win10', 'name': 'fake-win10'},
            )
            with self.assertRaises(RecoveryRequired):
                from rea_lab_os_context import require_guest_os_adapter
                require_guest_os_adapter(gos_bad, 'windows_x64dbg_gui')

        # 2. Expanded comparability dimensions: duplicate_run_id, colliding fixture_id with different fixture_sha256, role_budgets_and_grants
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rep = run_fixture_evaluation(root / 'r1', self._local_roles())
            # Comparing a report with itself flags duplicate_run_id
            cmp_dup = compare_evaluations([rep, copy.deepcopy(rep)])
            self.assertFalse(cmp_dup['strictly_comparable'])
            dup_dims = {d['dimension'] for d in cmp_dup['incomparable_dimensions']}
            self.assertIn('duplicate_run_id', dup_dims)

            # Colliding fixture_id with different fixture_sha256 / target_sha256 / role call budgets is flagged
            rep_mut = copy.deepcopy(rep)
            rep_mut['run']['run_id'] = 'f' * 32
            rep_mut['fixture']['fixture_sha256'] = '9' * 64
            rep_mut['policy_summary']['roles']['analyst']['calls_budget'] = 7
            cmp_mut = compare_evaluations([rep, rep_mut])
            self.assertFalse(cmp_mut['strictly_comparable'])
            mut_dims = {d['dimension'] for d in cmp_mut['incomparable_dimensions']}
            self.assertIn('fixture_sha256', mut_dims)
            self.assertIn('role_budgets_and_grants', mut_dims)

            # 3. Atomic private file writes: 0700 dir, 0600 file, symlink refusal, and protected input overwrite refusal
            out_dir = root / 'private_out'
            out_file = out_dir / 'report.json'
            _atomic_write_private_text(out_file, '{"ok": true}\n', forbidden_paths=[Path(rep['run']['sqlite_path'])])
            self.assertEqual(out_dir.stat().st_mode & 0o777, 0o700)
            self.assertEqual(out_file.stat().st_mode & 0o777, 0o600)

            # Symlink target is refused
            sym_path = root / 'symlink.json'
            sym_path.symlink_to(out_file)
            with self.assertRaises(ValueError):
                _atomic_write_private_text(sym_path, 'overwrite attempt')

            # Overwriting protected SQLite path is refused
            with self.assertRaises(ValueError):
                _atomic_write_private_text(Path(rep['run']['sqlite_path']), 'destroy sqlite', forbidden_paths=[Path(rep['run']['sqlite_path'])])


if __name__ == '__main__':
    unittest.main()
