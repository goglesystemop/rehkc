"""Synthetic per-request budgeting for the static role workflow."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

import test_live_gui_acceptance_fixes_r2 as r2
from rea_api_provider_registry import ModelCapabilities, ModelPricing
from rea_api_provider_runtime import (
    ApiProviderRuntimeContext, api_provider_runtime_scope, build_api_provider_adapter,
    build_api_provider_profile,
)
from rea_durable_analysis import configuration_for, local_authority, registry_for
from rea_inference import InferenceNotSent, InferenceUnresolved
from rea_inference_receipts import usage_summary
from rea_llm_orchestration import LlmAnalysis
from rea_model_adapter import LocalModelAdapter, object_schema
from rea_orchestrator import EvidenceStore
from rea_quality_routing import MeteredAdapter, register_routing_operations
from rea_request_budget import POLICY, plan
from rea_role_models import RoleModels
from rea_role_policy import SCHEMA as ROLE_SCHEMA
from rea_run_coordinator import RunCoordinator
from rea_task_store import BudgetExhausted, RecoveryRequired, SafePauseReached
from rehkc_goal_state import build_blocked_guidance


class LiveGuiAcceptanceFixesR5Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        r2.LiveGuiAcceptanceFixesR2Tests.setUpClass()

    def setUp(self):
        fx = r2.LiveGuiAcceptanceFixesR2Tests()
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.addCleanup(fx.tearDown)
        self.fx = fx
        self.target = fx.root / 'target.bin'
        self.target.write_bytes(b'private synthetic budget test')
        self.sha = hashlib.sha256(self.target.read_bytes()).hexdigest()
        self.transfer = dict(allow_goal=True, allow_task_scope=True, allow_excerpts=False)
        self.schema = object_schema({'ready': {'type': 'boolean'}})
        self.messages = self.envelope()
        self.wire = r2._WireCaptureTransport(default_model='fixture/r5')
        self.provider_registry = fx._make_registry()
        inst, _ = self.provider_registry.create_provider_instance(
            display_name='R5', base_url='https://r5.example.invalid/v1',
        )
        acct, _ = self.provider_registry.create_account(
            instance_id=inst.instance_id, display_label='Synthetic', raw_secret=r2.SYNTH_R2_KEY,
        )
        self.provider_registry.add_manual_model(
            instance_id=inst.instance_id, account_id=acct.account_id, raw_model_id='fixture/r5',
            enabled_for_roles=True,
            capabilities=ModelCapabilities(
                context_window_tokens=1048576, context_window_provenance='user_declared',
                max_output_tokens=131072, max_output_provenance='user_declared',
                structured_output_mode='prompt_only_strict_parse', structured_output_provenance='user_declared',
            ),
            pricing=ModelPricing(pricing_provenance='user_declared',
                                 input_per_million_micros=120000, output_per_million_micros=500000),
        )
        self.profile = build_api_provider_profile(
            self.provider_registry.load_snapshot(), registry_dir=self.provider_registry.directory,
            instance_id=inst.instance_id, account_id=acct.account_id, raw_model_id='fixture/r5',
        )
        self.runtime = ApiProviderRuntimeContext(
            registries={self.provider_registry.directory: self.provider_registry}, transport=self.wire, receipt_v2=True,
        )
        self.store = EvidenceStore(fx.root / 'journal.sqlite')
        self.addCleanup(self.store.close)

    def envelope(self, instruction='Synthetic bounded request.'):
        user = dict(target_sha256=self.sha, goal='Review the synthetic target.', role='planner',
                    instruction=instruction, evidence=[])
        return [{'role': 'system', 'content': 'Return a single JSON decision.'},
                {'role': 'user', 'content': json.dumps(user)}]

    def api(self, **kwargs):
        with api_provider_runtime_scope(self.runtime):
            return build_api_provider_adapter(self.profile, self.sha, self.transfer, **kwargs)

    def coordinator(self, model, budget, *, run_id=None, cost=0):
        registry = registry_for(model=model)
        register_routing_operations(registry, receipt_version=2)
        config = dict(configuration_for(model=model, goal='Review the synthetic target.'),
                      model_request_budget=POLICY)
        if isinstance(model, RoleModels):
            config['role_models'] = model.pin
        obj = RunCoordinator(self.target, self.store, registry, local_authority(registry),
                             configuration=config, run_id=run_id,
                             budgets=dict(tokens=budget, model_calls=10, cost_micros=cost))
        self.addCleanup(obj.close)
        return obj

    def meter(self, adapter, coordinator, *, price=0, prepare=None):
        profile = dict(id='planner', provider=adapter.identity['provider'], cost_per_call_micros=price)
        return MeteredAdapter(adapter, coordinator, profile, 'same-logical-scope', {},
                              prepare or (lambda *args: None), reserved=True)

    def assert_budget(self, coordinator, *, calls, tokens, cost=0):
        use = coordinator.journal.run(coordinator.run_id)['consumed']
        self.assertEqual((use['model_calls'], use['tokens'], use['cost_micros']), (calls, tokens, cost))

    def test_api_exact_fit_and_one_short_with_durable_wire_bound(self):
        adapter = self.api()
        estimate = plan(adapter, self.messages, self.schema, 'planner')
        needed = estimate['tokens']
        body, sent_cap, framing = adapter.describe_decision_request(self.messages, self.schema)
        self.assertEqual(needed, len(body) + 512 + 131072)
        self.assertEqual((sent_cap, framing), (131072, 512))
        self.assertEqual(estimate['request_sha256'], hashlib.sha256(body).hexdigest())

        with self.coordinator(adapter, needed - 1, cost=3) as c, patch.object(adapter, 'prepare') as prepare:
            meter = self.meter(adapter, c, price=3, prepare=lambda a, p, check: a.prepare(check=check))
            with self.assertRaises(BudgetExhausted) as stop:
                meter.complete(self.messages, self.schema)
            prepare.assert_not_called()
            self.assertEqual(stop.exception.budget['remaining'], needed - 1)
            self.assertEqual(stop.exception.budget['required'], needed)
            self.assert_budget(c, calls=0, tokens=0)
            self.assertEqual(self.wire.requests, [])
            snapshot = dict(state='paused', evidence=self.store.read(c.run_id, self.sha))
            guidance = build_blocked_guidance(snapshot)
            self.assertIn(f'{needed:,}', guidance['reason'])
            self.assertIn(f'{needed-1:,}', guidance['reason'])
            self.assertNotIn('Rol modelini değiştir', str(guidance))

        with self.coordinator(adapter, needed, cost=3) as c:
            meter = self.meter(adapter, c, price=3)
            first = meter.complete(self.messages, self.schema)
            self.assertEqual(first['value'], {'ready': True})
            second = meter.complete(self.messages, self.schema)
            self.assertEqual(first, second)
            self.assert_budget(c, calls=1, tokens=needed, cost=3)
            self.assertEqual(len(self.wire.requests), 1)
            self.assertEqual(json.loads(body), self.wire.requests[0]['body'])
            identity = meter.inspect_dispatch_state(self.messages, self.schema)
            events = c.journal.task_events(c.run_id, identity['task_key'])
            reserves = [payload for _, name, payload in events if name == 'model_request_budget_reserved']
            self.assertEqual(len(reserves), 1)
            self.assertEqual(reserves[0]['reservation'], estimate)
            measured = usage_summary(c.journal, c.run_id)
            self.assertEqual(measured['actual_usage']['total_tokens'], 19)
            actual = measured['api_provider_accounting']['per_request'][0]
            self.assertEqual(actual['coordinator_reserved_tokens'], needed)
            self.assertNotEqual(actual['usage']['total_tokens'], needed)
            terminal = first['provenance']['terminal_receipt']['api_provider_receipt']
            self.assertEqual(terminal['budget_reservation'], estimate)
            self.assertEqual(terminal['requested_max_output_tokens'], 131072)

    def test_reservation_rechecked_atomically_after_preparation(self):
        adapter = self.api()
        needed = plan(adapter, self.messages, self.schema, 'planner')['tokens']
        with self.coordinator(adapter, needed) as c:
            def concurrent_reservation(a, p, check):
                c.journal.reserve(c.run_id, c.owner, c.fence, tokens=1)
            meter = self.meter(adapter, c, prepare=concurrent_reservation)
            with self.assertRaises(BudgetExhausted):
                meter.complete(self.messages, self.schema)
            self.assertEqual(self.wire.requests, [])
            self.assert_budget(c, calls=0, tokens=1)
            state = meter.inspect_dispatch_state(self.messages, self.schema)
            self.assertTrue(state['unstarted'] and state['has_pre_dispatch_abort_event'])
            self.assertEqual(state['task_attempts'], 0)

    def test_pause_and_resume_replay_without_double_debit(self):
        adapter = self.api()
        needed = plan(adapter, self.messages, self.schema, 'planner')['tokens']
        c = self.coordinator(adapter, needed)
        run = c.run_id
        def pause():
            raise SafePauseReached('Synthetic pause before transport')
        with self.assertRaises(SafePauseReached):
            self.meter(adapter, c).complete(self.messages, self.schema, check=pause)
        self.assert_budget(c, calls=0, tokens=0)
        self.assertEqual(self.wire.requests, [])
        c.close()
        with self.coordinator(adapter, needed, run_id=run) as resumed:
            first = self.meter(adapter, resumed).complete(self.messages, self.schema)
            self.assertEqual(len(self.wire.requests), 1)
            self.assert_budget(resumed, calls=1, tokens=needed)
            # Close as paused without declaring the standalone fixture task an entire Goal workflow.
            resumed.close()
        with self.coordinator(adapter, needed, run_id=run) as replay:
            self.assertEqual(self.meter(adapter, replay).complete(self.messages, self.schema), first)
            self.assertEqual(len(self.wire.requests), 1)
            self.assert_budget(replay, calls=1, tokens=needed)

    def test_long_request_and_opaque_provider_are_distinguished_from_exact_usage(self):
        adapter = self.api()
        small = plan(adapter, self.messages, self.schema, 'planner')
        large_messages = self.envelope('Neutral text. ' * 2000)
        large = plan(adapter, large_messages, self.schema, 'planner')
        self.assertEqual(large['requested_output_tokens'], small['requested_output_tokens'])
        self.assertGreater(large['tokens'] - small['tokens'], 20000)
        with self.coordinator(adapter, small['tokens']) as c:
            with self.assertRaises(BudgetExhausted):
                self.meter(adapter, c).complete(large_messages, self.schema)
            self.assertEqual(self.wire.requests, [])
            self.assert_budget(c, calls=0, tokens=0)

        class UncappedCloud:
            identity = dict(provider='gemini')
            model, context, output_tokens = 'test-cloud', 32768, 4096

        old = plan(UncappedCloud(), self.messages, self.schema, 'analyst')
        self.assertEqual(old['basis'], 'legacy_uncapped_transport_allowance')
        self.assertIsNone(old['requested_output_tokens'])

    def test_ten_role_call_allowance_does_not_raise_fixed_token_limit(self):
        adapter = self.api()
        with self.coordinator(adapter, 1048576) as c:
            meter = self.meter(adapter, c)
            sent = 0
            for index in range(1, 11):
                messages = self.envelope(f'Synthetic logical request {index}.')
                try:
                    meter.complete(messages, self.schema)
                except BudgetExhausted as stop:
                    self.assertEqual(stop.budget['resource'], 'tokens')
                    self.assertGreater(stop.budget['required'], stop.budget['remaining'])
                    break
                sent += 1
            self.assertEqual(sent, 7)
            self.assertEqual(len(self.wire.requests), 7)
            row = c.journal.run(c.run_id)
            self.assertEqual(row['budgets']['tokens'], 1048576)
            self.assertEqual(row['consumed']['model_calls'], len(self.wire.requests))

    def test_fallback_is_charged_for_its_own_adapter_and_budget(self):
        primary = LocalModelAdapter('lmstudio', 'http://127.0.0.1:1234', 'synthetic-local', context=8192)
        backup = self.api()
        original = plan(primary, self.messages, self.schema, 'planner')['tokens']
        alternate = plan(backup, self.messages, self.schema, 'planner-fallback-1')['tokens']
        for opt_in, extra, want_sends in ((False, alternate, 0), (True, alternate-1, 0), (True, alternate, 1)):
            with self.subTest(opt_in=opt_in, extra=extra):
                policy = {'schema': ROLE_SCHEMA, 'transfer': self.transfer, 'target_sha256': self.sha}
                roles = RoleModels({'planner': ('planner', primary)}, {'planner': 2}, policy=policy,
                                   fallback=dict(auto_fallback=opt_in, adapters=[backup],
                                                 profiles=[self.profile]))
                with self.coordinator(roles, original + extra) as c, patch.object(
                    primary, 'request', side_effect=InferenceNotSent('Fixture proves primary unavailable'),
                ) as local:
                    roles.bind(c, lambda *args: None)
                    before = len(self.wire.requests)
                    if want_sends:
                        self.assertTrue(roles.complete(self.messages, self.schema)['value']['ready'])
                    else:
                        with self.assertRaises(BudgetExhausted if opt_in else InferenceNotSent):
                            roles.complete(self.messages, self.schema)
                    self.assertEqual(local.call_count, 1)
                    self.assertEqual(len(self.wire.requests) - before, want_sends)
                    self.assert_budget(c, calls=1+want_sends, tokens=original + (alternate if want_sends else 0))

    def test_ollama_wire_retry_is_reserved_only_if_it_can_send(self):
        for retry, budget_units in ((False, 1), (True, 1), (True, 2)):
            with self.subTest(retry=retry, budget_units=budget_units):
                adapter = LocalModelAdapter('ollama', 'http://127.0.0.1:11434', 'fake', context=8192)
                needed = plan(adapter, self.messages, self.schema, 'planner')['tokens']
                calls = []
                def synthetic(path, body, check, timeout):
                    check()
                    calls.append((path, body['options']['num_predict']))
                    if retry and len(calls) == 1:
                        raise http.client.RemoteDisconnected('Synthetic missing response')
                    return dict(model='fake', message={'content': '{"ready":true}'}, done_reason='stop')
                with self.coordinator(adapter, needed * budget_units) as c, patch.object(adapter, 'request', side_effect=synthetic):
                    meter = self.meter(adapter, c)
                    if retry and budget_units == 1:
                        with self.assertRaises(BudgetExhausted):
                            meter.complete(self.messages, self.schema)
                        with self.assertRaises(RecoveryRequired):
                            meter.complete(self.messages, self.schema)
                    else:
                        value = meter.complete(self.messages, self.schema)
                        self.assertEqual(value['transport_retries'], int(retry))
                    self.assertEqual(calls, [('/api/chat', adapter.output_tokens)] * budget_units)
                    self.assert_budget(c, calls=budget_units, tokens=needed * budget_units)

    def test_decision_repair_reserves_its_distinct_serialized_body(self):
        adapter = LocalModelAdapter('lmstudio', 'http://127.0.0.1:1234', 'fake', context=16384)
        roles = RoleModels({'planner': ('planner', adapter)}, {'planner': 2})
        wire = []
        def response(path, body, check, timeout):
            check()
            wire.append(body)
            inputs = json.loads(body['messages'][1]['content'])
            if len(wire) == 2:
                self.assertIn('decision_repair', inputs)
            content = json.dumps(dict(assessment='insufficient', rationale='Synthetic',
                hypotheses=['Unknown.'], actions=[], claims=[], missing_requirements=['Evidence.'],
                evidence_refs=[999] if len(wire) == 1 else [inputs['evidence'][0]['id']]))
            return dict(model='fake', choices=[dict(message=dict(content=content), finish_reason='stop')])
        with self.coordinator(roles, 65536) as c, patch.object(adapter, 'request', side_effect=response):
            roles.bind(c, lambda *args: None)
            c.master.record('fixture', 'header_observation', {'value': 'synthetic evidence'})
            loop = LlmAnalysis(c.master, roles, None, 'Review the synthetic target.')
            value, _ = loop.decide('planner', 'Plan a bounded investigation.', allowed_actions=[])
            self.assertIsNotNone(value, [e['payload']['reason'] for e in self.store.read(c.run_id, self.sha, 'model_failure')])
            self.assertEqual(len(wire), 2)
            sizes = [len(json.dumps(request).encode()) for request in wire]
            self.assertNotEqual(sizes[0], sizes[1])
            self.assert_budget(c, calls=2, tokens=sum(sizes) + 2*(adapter.output_tokens+256))

    def test_pre_send_retry_failure_preserves_the_initial_ambiguous_dispatch(self):
        adapter = LocalModelAdapter('ollama', 'http://127.0.0.1:11434', 'fake', context=8192)
        needed = plan(adapter, self.messages, self.schema, 'planner')['tokens']
        failures = [http.client.RemoteDisconnected('Synthetic lost response'),
                    InferenceNotSent('Synthetic retry did not connect')]
        with self.coordinator(adapter, 2*needed) as c, patch.object(adapter, 'request', side_effect=failures) as request:
            meter = self.meter(adapter, c)
            with self.assertRaises(InferenceUnresolved):
                meter.complete(self.messages, self.schema)
            state = meter.inspect_dispatch_state(self.messages, self.schema)
            self.assertTrue(state['any_dispatched_or_ambiguous'])
            with self.assertRaises(RecoveryRequired):
                meter.complete(self.messages, self.schema)
            self.assertEqual(request.call_count, 2)
            self.assert_budget(c, calls=2, tokens=2*needed)
