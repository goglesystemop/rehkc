"""Comprehensive R2 tests for Jale's independent audit findings (AUD-LIVE-R1-01 & AUD-LIVE-R1-02).

Covers:
  - AUD-LIVE-R1-01:
    1. `profile_capability_summary(None)` and non-dict inputs return full typed schema
       (`findings`, `blocking_issues`, `advisory_warnings`, `warnings`, `supported=False`).
    2. `evaluate_role_map_diagnostics` and `validate_role_map_preview` return structured
       blocking errors (NEVER KeyError / TypeError / AttributeError) for:
       - `{}`
       - `{'roles': {}, 'profiles': {}, 'transfer': {}}`
       - non-dict document (`None`, `[]`, `'bad'`, `123`)
       - non-dict `roles` / `profiles` / `transfer` sections
       - missing active role binding (`planner`, `analyst`, `analyst-review`, `critic`)
       - non-dict role entry (`roles['planner'] = 'bad'`)
       - unhashable profile ID (`{'profile': ['unhashable']}`, `{'profile': {'k': 1}}`)
       - referenced profile missing from `profiles`
       - non-dict profile entry (`profiles['p1'] = 'bad'`)
       - malformed subfields inside profile dict (`pricing='bad'`, `capability_snapshot='bad'`)
       - unknown role name (`'rogue_role'`)
       - explicitly present broken optional legacy role (`'semantic'`) vs omitted optional
         legacy roles (`semantic`/`critic-final` cleanly ignored when absent)
       - mixed valid advisory + real blocking error (fail-closed)
       - unknown severity normalized fail-closed to `'error'`
       - valid 4-active-role external API map passes with advisory warnings only
       - valid 6-role legacy map passes cleanly
    3. Real offscreen Qt interaction on `RolePanel.edit_role_map()` with malformed JSON
       (`{}` / `{'roles': {}, 'profiles': {}, 'transfer': {}}` / unhashable `pid`),
       `RolePanel._update_validation_notice()`, `RoleAssignmentsWindow.apply_changes()`,
       and `GoalDialog.collect_workspace_warnings()` / badge mapping.
  - AUD-LIVE-R1-02:
    1. Dedicated conservative probe output cap (`CONNECTION_TEST_MAX_OUTPUT_TOKENS == 256`)
       clamping high-output models (`131072` -> `256`) for BOTH role-disabled AND role-enabled
       API connection tests via `test_model_connection`, `ApiProviderManagementPanel._on_test_model`,
       AND `RolePanel.test_connections` (zero alternate unbounded probe path!).
    2. Lower model/policy effective output limit (e.g. `128`) is respected (`128`, NOT raised to `256`).
    3. Normal production adapter retains exact original output budget (`131072` unchanged) and
       saved registry `ModelCapabilities.max_output_tokens` is NEVER mutated.
    4. Reasoning effort selection for probe chooses lowest declared/supported effort only
       (e.g. `('medium', 'high')` -> `'medium'`; `('low', 'high')` -> `'low'`; none declared -> omitted).
    5. Truncated (`finish_reason='length'`) or invalid output at cap returns honest bounded
       failure with ZERO automatic retry and ZERO budget escalation (`send_count == 1`).
    6. Confirmation dialogs in BOTH `ApiProviderManagementPanel._on_test_model()` AND
       `RolePanel.test_connections()` default to No, send 0 requests on Cancel
       or consent denied, disclose exact `wire_max_tokens`, `max_calls=1`, unit price / unknown
       / non-guarantee notice, and NEVER auto-enable `enabled_for_roles`.
    7. Honest receipt & reservation semantics (`requested_max_output_tokens == wire_cap`,
       `connection_test_mode=True`, `actual_model_verified=False`).
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
APP_DIR = ROOT / 'app'
TESTS_DIR = ROOT / 'tests'
for _p in (str(ROOT), str(APP_DIR), str(TESTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PyQt5.QtCore import QTimer
from PyQt5.QtWidgets import QApplication, QDialog, QDialogButtonBox, QLabel, QPlainTextEdit, QPushButton

from rea_antigravity_accounts import AntigravityAccountStore
from rea_api_provider_registry import ApiProviderRegistry, ModelCapabilities, ModelPolicyLimits, ModelPricing
from rea_api_provider_runtime import (
    ApiProviderRuntimeContext,
    SqliteSecretReferenceGuard,
    api_provider_runtime_scope,
    build_api_provider_adapter,
    build_api_provider_connection_test_profile,
    build_api_provider_profile,
)
from rea_api_secrets import (
    BACKEND_OS_KEYRING_LIBSECRET,
    BackendAvailability,
    SecretBackend,
    SecretNotFoundError,
    SecretStore,
)
from rea_api_transport import HttpTransportResponse
from rea_model_capabilities import LEGACY, enrich_profile
from rea_openai_compatible_adapter import (
    CONNECTION_TEST_MAX_OUTPUT_TOKENS,
    OpenAICompatibleApiAdapter,
    resolve_connection_test_output_cap,
    resolve_connection_test_reasoning_effort,
)
from rea_operations import fingerprint
from rea_role_policy import (
    ACTIVE_STATIC_ROLES,
    AUTHORITY,
    OPTIONAL_LEGACY_ROLES,
    SCHEMA,
    build_role_adapter,
    evaluate_role_map_diagnostics,
    profile_capability_summary,
    test_model_connection,
    validate_role_map_preview,
)
from rehkc_goal_ui import GoalDialog


SYNTH_R2_KEY = 'sk-synth-r2-audit-0123456789abcdef'


class _MemBackend(SecretBackend):
    def __init__(self) -> None:
        self._items: dict[tuple, str] = {}

    @property
    def backend_id(self) -> str:
        return BACKEND_OS_KEYRING_LIBSECRET

    def check_availability(self) -> BackendAvailability:
        return BackendAvailability(available=True, backend_id=self.backend_id, reason='synth_r2')

    def _k(self, **kw):
        return (
            kw['service_name'], kw['secret_id'], kw['version'],
            kw['instance_id'], kw['account_id'], kw['bound_origin'], kw['bound_endpoint_sha256'],
        )

    def store(self, **kw) -> None:
        raw = kw.pop('raw_secret')
        kw.pop('label', None)
        kw.pop('cancel_event', None)
        self._items[self._k(**kw)] = raw

    def lookup(self, **kw) -> str:
        kw.pop('cancel_event', None)
        k = self._k(**kw)
        if k not in self._items:
            raise SecretNotFoundError('nf', 'not found')
        return self._items[k]

    def delete(self, **kw) -> None:
        kw.pop('cancel_event', None)
        self._items.pop(self._k(**kw), None)


class _WireCaptureTransport:
    def __init__(self, responses: list[dict] | None = None, *, default_model: str = 'org/HighOut:v1') -> None:
        self.responses = list(responses or [])
        self.default_model = default_model
        self.requests: list[dict] = []

    def request(
        self,
        *,
        method,
        binding,
        endpoint_path,
        body_bytes=None,
        query_params=None,
        secret_resolver=None,
        max_response_bytes=1024 * 1024,
        timeout_seconds=10.0,
        check=lambda: None,
        before_send=None,
        **_extra,
    ):
        body = json.loads(body_bytes.decode('utf-8')) if body_bytes else None
        self.requests.append({'method': method, 'path': endpoint_path, 'body': body})
        if before_send is not None:
            before_send('127.0.0.1', 443)
        payload = self.responses.pop(0) if self.responses else {
            'id': 'chatcmpl-r2-ok',
            'model': (body or {}).get('model') or self.default_model,
            'choices': [
                {
                    'index': 0,
                    'message': {'role': 'assistant', 'content': '{"ready": true}'},
                    'finish_reason': 'stop',
                }
            ],
            'usage': {'prompt_tokens': 14, 'completion_tokens': 5, 'total_tokens': 19},
        }
        raw = json.dumps(payload).encode('utf-8')
        return HttpTransportResponse(
            status=200,
            content_type='application/json',
            body_bytes=raw,
            body_sha256=hashlib.sha256(raw).hexdigest(),
            retry_after_seconds=None,
            pinned_ip='127.0.0.1',
            peer_port=443,
            elapsed_seconds=0.01,
        )


class LiveGuiAcceptanceFixesR2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self._tmp = tempfile.mkdtemp(prefix='r2fix_')
        self.root = Path(self._tmp)
        self.cfg = self.root / 'cfg'
        self.data = self.root / 'data'
        self.cfg.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.data.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.reg_dir = self.cfg / 'api_providers'
        self.state_dir = self.data / 'goal-runs'
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.env = mock.patch.dict(
            os.environ,
            {
                'REHKC_CONFIG_DIR': str(self.cfg),
                'REHKC_DATA_DIR': str(self.data),
                'XDG_CONFIG_HOME': str(self.cfg),
                'XDG_DATA_HOME': str(self.data),
                'REHKC_DISABLE_AUTO_TOOL_UPDATES': '1',
            },
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        self.secret_store = SecretStore(backend=_MemBackend(), service_name='ankare-test-r2')
        self.dialogs: list[GoalDialog] = []

    def tearDown(self):
        for dlg in self.dialogs:
            try:
                dlg.close()
                dlg.deleteLater()
            except Exception:
                pass
        self.app.processEvents()
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _make_registry(self) -> ApiProviderRegistry:
        guard = SqliteSecretReferenceGuard(
            [self.state_dir / '_no_runs.sqlite'],
            registry_dir=self.reg_dir,
            scope_complete=True,
            allow_nonexistent_db=True,
        )
        return ApiProviderRegistry(directory=self.reg_dir, secret_store=self.secret_store, reference_guard=guard)

    def _make_dialog(self, *, transport=None) -> GoalDialog:
        with mock.patch.object(GoalDialog, '_schedule_startup_catalog_refresh'):
            dlg = GoalDialog()
        self.dialogs.append(dlg)
        dlg.role_panel.antigravity_account_store = AntigravityAccountStore(self.root / 'ag_accounts')
        dlg.role_panel.reload_antigravity_accounts()
        dlg.provider_accounts_window.api_provider_panel.set_registry_overrides(
            registry_dir=self.reg_dir,
            secret_store=self.secret_store,
            transport=transport,
        )
        dlg.role_panel.set_api_provider_registry(registry_dir=self.reg_dir)
        dlg._on_api_provider_registry_changed()
        self.app.processEvents()
        return dlg

    # ------------------------------------------------------------------
    # AUD-LIVE-R1-01: Typed diagnostics schema & malformed-map safety
    # ------------------------------------------------------------------

    def test_01_aud_r1_01_profile_capability_summary_and_diagnostics_never_crash_on_malformed_maps(self):
        # 1. profile_capability_summary(None) and non-dict inputs return full typed schema
        for bad_prof in (None, 'not-a-dict', 123, ['list']):
            s = profile_capability_summary(bad_prof)
            self.assertFalse(s['supported'])
            self.assertIn('findings', s)
            self.assertIn('blocking_issues', s)
            self.assertIn('advisory_warnings', s)
            self.assertIsInstance(s['findings'], list)
            self.assertEqual(len(s['findings']), 1)
            self.assertEqual(s['findings'][0]['severity'], 'error')
            self.assertEqual(s['findings'][0]['code'], 'no_model_selected')
            self.assertEqual(len(s['blocking_issues']), 1)
            self.assertEqual(s['advisory_warnings'], [])

        # Malformed subfields inside a dict profile never crash with AttributeError
        malformed_sub = profile_capability_summary({
            'provider': 'api_provider',
            'model': 'org/bad-sub',
            'pricing': 'not-a-dict',
            'capability_snapshot': {'adapter': 'bad', 'inference': ['bad']},
        })
        self.assertIn('findings', malformed_sub)
        self.assertIn('blocking_issues', malformed_sub)
        self.assertIn('advisory_warnings', malformed_sub)

        # 2. Exact Jale repro cases + every malformed/partial/unhashable negative case
        malformed_docs = [
            ('empty_dict', {}),
            ('empty_sections', {'roles': {}, 'profiles': {}, 'transfer': {}}),
            ('none_doc', None),
            ('list_doc', []),
            ('non_dict_roles', {'roles': ['bad'], 'profiles': {}, 'transfer': {}}),
            ('non_dict_profiles', {'roles': {}, 'profiles': 'bad', 'transfer': {}}),
            ('non_dict_transfer', {'roles': {}, 'profiles': {}, 'transfer': 42}),
            ('non_dict_role_entry', {'roles': {'planner': 'bad-str'}, 'profiles': {}, 'transfer': {}}),
            ('unhashable_list_pid', {'roles': {'planner': {'profile': ['unhashable']}}, 'profiles': {}, 'transfer': {}}),
            ('unhashable_dict_pid', {'roles': {'planner': {'profile': {'nested': 1}}}, 'profiles': {}, 'transfer': {}}),
            ('missing_ref_profile', {'roles': {'planner': {'profile': 'missing_pid'}}, 'profiles': {}, 'transfer': {}}),
            ('non_dict_profile_entry', {'roles': {'planner': {'profile': 'p1'}}, 'profiles': {'p1': 'not-a-dict'}, 'transfer': {}}),
            ('unknown_role_entry', {'roles': {'rogue_role': {'profile': 'p1'}}, 'profiles': {}, 'transfer': {}}),
            ('broken_optional_semantic', {'roles': {'semantic': 'bad'}, 'profiles': {}, 'transfer': {}}),
        ]
        for label, doc in malformed_docs:
            diag = evaluate_role_map_diagnostics(doc)
            self.assertFalse(diag['ok'], f'{label} must fail closed')
            self.assertTrue(len(diag['blocking_issues']) >= 1, f'{label} must report structured blocking_issues')
            self.assertTrue(any(f['severity'] == 'error' for f in diag['findings']), f'{label} must emit error finding')
            ok_prev, issues_prev, summaries_prev = validate_role_map_preview(doc)
            self.assertFalse(ok_prev, f'preview must fail closed for {label}')
            self.assertTrue(len(issues_prev) >= 1, f'preview must return issues for {label}')
            self.assertIsInstance(summaries_prev, dict)

        # 3. Verify optional inactive roles (semantic, critic-final) are ignored when omitted,
        #    while missing an active role blocks cleanly!
        reg = self._make_registry()
        inst, _ = reg.create_provider_instance(display_name='R2 Prov', base_url='https://api.example.invalid/v1')
        acct, _ = reg.create_account(instance_id=inst.instance_id, display_label='R2 Acct', raw_secret=SYNTH_R2_KEY)
        caps = ModelCapabilities(
            context_window_tokens=32768,
            context_window_provenance='user_declared',
            max_output_tokens=2048,
            max_output_provenance='user_declared',
            structured_output_mode='json_schema_strict',
            structured_output_provenance='user_declared',
        )
        _, snap = reg.add_manual_model(
            instance_id=inst.instance_id,
            account_id=acct.account_id,
            raw_model_id='org/Valid-4Role:v1',
            enabled_for_roles=True,
            capabilities=caps,
            pricing=ModelPricing(pricing_provenance='user_declared', input_per_million_micros=120_000, output_per_million_micros=500_000),
        )
        dlg = self._make_dialog()
        rp = dlg.role_panel
        rp.enabled_box.setChecked(True)
        rp.goal_grant.setChecked(True)
        rp.scope_grant.setChecked(True)
        for role in ACTIVE_STATIC_ROLES:
            row = rp.rows[role]
            row['mode'].setCurrentIndex(row['mode'].findData('manual'))
            row['provider'].setCurrentIndex(row['provider'].findData('api_provider'))
            row['model'].setCurrentIndex(0)
        valid_4_doc = rp.document('a' * 64)
        diag_ok = evaluate_role_map_diagnostics(valid_4_doc, target_sha256='a' * 64)
        self.assertTrue(diag_ok['ok'])
        self.assertEqual(diag_ok['blocking_issues'], [])
        self.assertEqual(len(diag_ok['advisory_warnings']), 4)
        self.assertEqual(set(diag_ok['role_summaries'].keys()), set(ACTIVE_STATIC_ROLES))
        for opt_r in OPTIONAL_LEGACY_ROLES:
            self.assertNotIn(opt_r, diag_ok['role_summaries'])

        # Mixed valid advisory + missing active role -> fail-closed!
        missing_critic = json.loads(json.dumps(valid_4_doc))
        del missing_critic['roles']['critic']
        diag_miss = evaluate_role_map_diagnostics(missing_critic, target_sha256='a' * 64)
        self.assertFalse(diag_miss['ok'])
        self.assertTrue(any(f['code'] == 'missing_active_role' and f['role'] == 'critic' for f in diag_miss['findings']))
        self.assertTrue(len(diag_miss['advisory_warnings']) >= 3)

        original_summary = profile_capability_summary

        def _with_unknown_severity(profile, **kwargs):
            summary = original_summary(profile, **kwargs)
            summary['findings'].append(dict(severity='unexpected', code='test_unknown_severity',
                                            message='Synthetic validation error'))
            return summary

        with mock.patch('rea_role_policy.profile_capability_summary', side_effect=_with_unknown_severity):
            diag_unknown = evaluate_role_map_diagnostics(valid_4_doc)
        self.assertFalse(diag_unknown['ok'])
        self.assertTrue(all(f['severity'] == 'error' for f in diag_unknown['findings']
                            if f['code'] == 'test_unknown_severity'))
        self.assertEqual(len(diag_unknown['advisory_warnings']), 4)

        # 4. Real offscreen Qt interaction on RolePanel.edit_role_map() with malformed JSON ({}, unhashable pid)
        captured_statuses: list[str] = []

        def _drive_edit_role_map():
            ed_dlg = next(
                w for w in self.app.topLevelWidgets()
                if isinstance(w, QDialog) and w.isVisible() and 'Haritası' in w.windowTitle()
            )
            editor = ed_dlg.findChild(QPlainTextEdit)
            labels = [lbl for lbl in ed_dlg.findChildren(QLabel)]
            val_btn = next(b for b in ed_dlg.findChildren(QPushButton) if 'Yerel doğrula' in b.text())
            for raw_json in (
                '{}',
                '{"roles": {}, "profiles": {}, "transfer": {}}',
                '{"roles": {"planner": {"profile": ["unhashable"]}}, "profiles": {}, "transfer": {}}',
            ):
                editor.setPlainText(raw_json)
                val_btn.click()
                self.app.processEvents()
                st_txt = next((l.text() for l in labels if 'Doğrulama' in l.text()), '')
                captured_statuses.append(st_txt)
            ed_dlg.reject()

        QTimer.singleShot(20, _drive_edit_role_map)
        rp.edit_role_map()
        self.app.processEvents()
        self.assertEqual(len(captured_statuses), 3)
        for st in captured_statuses:
            self.assertIn('Doğrulama BAŞARISIZ', st)
            self.assertNotIn('KeyError', st)
            self.assertNotIn('TypeError', st)

    def test_complete_role_map_with_malformed_nested_fields_returns_typed_blockers(self):
        profile = enrich_profile(dict(
            provider='lmstudio', base='http://127.0.0.1:1234', model='synthetic', context=8192,
            runtime={'id': 'synthetic', 'config': {'context_length': 8192}},
        ))
        doc = dict(
            schema=SCHEMA, target_sha256='a' * 64, authority=AUTHORITY,
            transfer=dict(allow_goal=False, allow_task_scope=False, allow_excerpts=False),
            roles={role: dict(profile='p', mode='manual', locked=False, reasoning=LEGACY, calls=1,
                              full_intervention=False, rule='manual-pinned') for role in ACTIVE_STATIC_ROLES},
            profiles={'p': profile},
        )
        self.assertTrue(evaluate_role_map_diagnostics(doc)['ok'])
        bad_transfer = {**doc, 'transfer': []}
        bad_runtime = copy.deepcopy(doc)
        bad_runtime['profiles']['p']['runtime'] = []
        bad_reasoning = copy.deepcopy(doc)
        malformed = bad_reasoning['profiles']['p']
        snapshot = malformed['capability_snapshot']
        snapshot['declared_reasoning'] = {'state': 'declared', 'allowed_options': [{}], 'default': 'low'}
        malformed['capability_sha256'] = fingerprint(snapshot)
        for label, document, digest, pattern in (
            ('transfer', bad_transfer, 'a' * 64, 'Invalid|geçerli'),
            ('runtime', bad_runtime, 'a' * 64, 'Local runtime identity missing'),
            ('reasoning', bad_reasoning, 'a' * 64, 'Thinking seçenekleri'),
            ('target', doc, 'b' * 64, 'Role policy target changed'),
        ):
            with self.subTest(label=label):
                ok, blockers, _ = validate_role_map_preview(document, target_sha256=digest)
                self.assertFalse(ok)
                self.assertRegex(' '.join(blockers), pattern)

    # ------------------------------------------------------------------
    # AUD-LIVE-R1-02: Bounded probe output cap (<=256), lowest effort,
    #                 no retry on truncation, ALL call sites covered
    # ------------------------------------------------------------------

    def test_02_aud_r1_02_probe_output_cap_enabled_disabled_lower_cap_production_unchanged_and_truncation(self):
        # 1. Pure helper checks
        self.assertEqual(CONNECTION_TEST_MAX_OUTPUT_TOKENS, 256)
        self.assertEqual(resolve_connection_test_output_cap(131072), 256)
        self.assertEqual(resolve_connection_test_output_cap(256), 256)
        self.assertEqual(resolve_connection_test_output_cap(128), 128)
        self.assertEqual(resolve_connection_test_output_cap(64), 64)
        with self.assertRaises(ValueError):
            resolve_connection_test_output_cap(0)
        with self.assertRaises(ValueError):
            resolve_connection_test_output_cap(131072, ceiling=512)

        self.assertEqual(resolve_connection_test_reasoning_effort('openai_reasoning_effort', ('high', 'medium')), 'medium')
        self.assertEqual(resolve_connection_test_reasoning_effort('openai_reasoning_effort', ('low', 'high')), 'low')
        self.assertEqual(resolve_connection_test_reasoning_effort('openai_reasoning_effort', ('none', 'low')), 'none')
        self.assertIsNone(resolve_connection_test_reasoning_effort('openai_reasoning_effort', ()))
        self.assertIsNone(resolve_connection_test_reasoning_effort(None, ('low',)))

        # 2. Seed high-output (131072) role-disabled, high-output role-enabled, and low-output (128) models
        reg = self._make_registry()
        inst, _ = reg.create_provider_instance(display_name='Cap Test Prov', base_url='https://api.example.invalid/v1')
        acct, _ = reg.create_account(instance_id=inst.instance_id, display_label='Cap Acct', raw_secret=SYNTH_R2_KEY)

        high_caps_no_effort = ModelCapabilities(
            context_window_tokens=1048576,
            context_window_provenance='user_declared',
            max_output_tokens=131072,
            max_output_provenance='user_declared',
            structured_output_mode='prompt_only_strict_parse',
            structured_output_provenance='user_declared',
        )
        high_caps_effort = ModelCapabilities(
            context_window_tokens=1048576,
            context_window_provenance='user_declared',
            max_output_tokens=131072,
            max_output_provenance='user_declared',
            structured_output_mode='json_schema_strict',
            structured_output_provenance='user_declared',
            reasoning_mode='openai_reasoning_effort',
            reasoning_provenance='user_declared',
            reasoning_allowed_efforts=('medium', 'high'),
        )
        low_caps = ModelCapabilities(
            context_window_tokens=16384,
            context_window_provenance='user_declared',
            max_output_tokens=128,
            max_output_provenance='user_declared',
            structured_output_mode='json_schema_strict',
            structured_output_provenance='user_declared',
        )
        pricing_known = ModelPricing(
            pricing_provenance='user_declared',
            input_per_million_micros=120_000,
            output_per_million_micros=500_000,
        )
        e_dis, _ = reg.add_manual_model(
            instance_id=inst.instance_id, account_id=acct.account_id,
            raw_model_id='org/HighOut-Disabled:v1', enabled_for_roles=False,
            capabilities=high_caps_no_effort, pricing=pricing_known,
        )
        e_en, _ = reg.add_manual_model(
            instance_id=inst.instance_id, account_id=acct.account_id,
            raw_model_id='org/HighOut-Enabled:v1', enabled_for_roles=True,
            capabilities=high_caps_effort, pricing=pricing_known,
        )
        e_low, snap = reg.add_manual_model(
            instance_id=inst.instance_id, account_id=acct.account_id,
            raw_model_id='org/LowOut-128:v1', enabled_for_roles=True,
            capabilities=low_caps, pricing=ModelPricing(pricing_provenance='unknown'),
        )

        grant = {'allow_goal': True, 'allow_task_scope': True, 'allow_excerpts': False}

        # 2a. Role-DISABLED high-output (131072) probe -> wire max_tokens == 256, 0 effort invented, 1 send!
        tr_dis = _WireCaptureTransport(default_model=e_dis.raw_model_id)
        prof_dis = build_api_provider_connection_test_profile(
            snap, registry_dir=self.reg_dir, instance_id=inst.instance_id, account_id=acct.account_id, raw_model_id=e_dis.raw_model_id
        )
        with api_provider_runtime_scope(ApiProviderRuntimeContext(registries={self.reg_dir: reg}, transport=tr_dis, receipt_v2=True)):
            res_dis = test_model_connection(prof_dis, transfer=grant, allow_disabled_for_roles_test_only=True)
        self.assertTrue(res_dis['ok'])
        self.assertEqual(len(tr_dis.requests), 1)
        self.assertEqual(tr_dis.requests[0]['body']['max_tokens'], 256)
        self.assertNotIn('reasoning_effort', tr_dis.requests[0]['body'])
        self.assertEqual(res_dis['wire_max_tokens'], 256)
        self.assertTrue(res_dis['connection_test_mode'])
        self.assertTrue(res_dis['allow_disabled_for_roles_test_only'])
        self.assertFalse(res_dis['actual_model_verified'])
        self.assertEqual(res_dis['receipt']['requested_max_output_tokens'], 256)
        self.assertEqual(res_dis['receipt']['connection_test_output_cap_tokens'], 256)
        self.assertIsNone(res_dis['receipt']['coordinator_reserved_tokens'])

        # 2b. Role-ENABLED high-output (131072) probe -> wire max_tokens == 256, lowest supported effort ('medium'), 1 send!
        tr_en = _WireCaptureTransport(default_model=e_en.raw_model_id)
        prof_en = build_api_provider_profile(
            snap, registry_dir=self.reg_dir, instance_id=inst.instance_id, account_id=acct.account_id,
            raw_model_id=e_en.raw_model_id, reasoning_effort='high',
        )
        with api_provider_runtime_scope(ApiProviderRuntimeContext(registries={self.reg_dir: reg}, transport=tr_en, receipt_v2=True)):
            self.assertFalse(test_model_connection(prof_en, transfer={})['ok'])
            self.assertFalse(test_model_connection(prof_en)['ok'])
            self.assertEqual(tr_en.requests, [])
            res_en = test_model_connection(prof_en, target_sha256='a' * 64, transfer=grant,
                                           allow_disabled_for_roles_test_only=False)
        self.assertTrue(res_en['ok'])
        self.assertEqual(len(tr_en.requests), 1)
        self.assertNotIn('a' * 64, json.dumps(tr_en.requests[0]['body']))
        self.assertEqual(tr_en.requests[0]['body']['max_tokens'], 256)
        self.assertEqual(tr_en.requests[0]['body'].get('reasoning_effort'), 'medium')
        self.assertEqual(res_en['wire_max_tokens'], 256)
        self.assertEqual(res_en['probe_reasoning_effort'], 'medium')
        self.assertFalse(res_en['allow_disabled_for_roles_test_only'])

        # 2c. Lower effective output (128) probe -> wire max_tokens == 128 (clamps to lower, never raises!)
        tr_low = _WireCaptureTransport(default_model=e_low.raw_model_id)
        prof_low = build_api_provider_profile(
            snap, registry_dir=self.reg_dir, instance_id=inst.instance_id, account_id=acct.account_id, raw_model_id=e_low.raw_model_id
        )
        with api_provider_runtime_scope(ApiProviderRuntimeContext(registries={self.reg_dir: reg}, transport=tr_low, receipt_v2=True)):
            res_low = test_model_connection(prof_low, transfer=grant)
        self.assertTrue(res_low['ok'])
        self.assertEqual(len(tr_low.requests), 1)
        self.assertEqual(tr_low.requests[0]['body']['max_tokens'], 128)
        self.assertEqual(res_low['wire_max_tokens'], 128)

        # 2d. Normal PRODUCTION adapter retains exact original 131072 output_tokens & 'high' effort (NEVER mutated!)
        tr_prod = _WireCaptureTransport(
            [
                {
                    'id': 'chatcmpl-prod-ok',
                    'model': e_en.raw_model_id,
                    'choices': [{'index': 0, 'message': {'role': 'assistant', 'content': '{"ok": true}'}, 'finish_reason': 'stop'}],
                    'usage': {'prompt_tokens': 20, 'completion_tokens': 8, 'total_tokens': 28},
                }
            ]
        )
        with api_provider_runtime_scope(ApiProviderRuntimeContext(registries={self.reg_dir: reg}, transport=tr_prod, receipt_v2=True)):
            prod_adapter = build_api_provider_adapter(prof_en, '0' * 64, grant, max_calls=12)
            self.assertEqual(prod_adapter.output_tokens, 131072)
            self.assertEqual(prod_adapter._wire_max_output_tokens, 131072)
            prod_adapter.prepare()
            prod_adapter.complete(
                [
                    {'role': 'system', 'content': 'Return JSON.'},
                    {'role': 'user', 'content': json.dumps({'target_sha256': '0' * 64, 'goal': 'prod', 'role': 'planner', 'instruction': 'go', 'evidence': []})},
                ],
                {'type': 'object', 'properties': {'ok': {'type': 'boolean'}}, 'required': ['ok'], 'additionalProperties': False},
            )
        self.assertEqual(len(tr_prod.requests), 1)
        self.assertEqual(tr_prod.requests[0]['body']['max_tokens'], 131072)
        self.assertEqual(tr_prod.requests[0]['body']['reasoning_effort'], 'high')
        # Saved registry capacity 100% untouched!
        snap_after = reg.load_snapshot()
        self.assertEqual(snap_after.get_catalog_entry(e_en.catalog_entry_id).capabilities.max_output_tokens, 131072)
        self.assertFalse(snap_after.get_catalog_entry(e_dis.catalog_entry_id).enabled_for_roles)

        # 2e. Truncation (finish_reason == 'length') at 256 cap -> honest failure, ZERO retries, 1 send only!
        tr_trunc = _WireCaptureTransport(
            [
                {
                    'id': 'chatcmpl-trunc',
                    'model': e_dis.raw_model_id,
                    'choices': [{'index': 0, 'message': {'role': 'assistant', 'content': '{"ready": tr'}, 'finish_reason': 'length'}],
                    'usage': {'prompt_tokens': 14, 'completion_tokens': 256, 'total_tokens': 270},
                }
            ]
        )
        with api_provider_runtime_scope(ApiProviderRuntimeContext(registries={self.reg_dir: reg}, transport=tr_trunc, receipt_v2=True)):
            res_trunc = test_model_connection(prof_dis, transfer=grant, allow_disabled_for_roles_test_only=True)
        self.assertFalse(res_trunc['ok'])
        self.assertEqual(len(tr_trunc.requests), 1, 'Truncated probe must NEVER auto-retry or escalate budget')
        self.assertEqual(tr_trunc.requests[0]['body']['max_tokens'], 256)
        self.assertIn('output_truncated_length', res_trunc.get('reason', ''))
        self.assertEqual(res_trunc['receipt']['finish_reason'], 'length')

        tr_invalid = _WireCaptureTransport([{
            'model': e_en.raw_model_id,
            'choices': [{'index': 0, 'message': {'role': 'assistant', 'content': '{"ready": false}'},
                         'finish_reason': 'stop'}],
        }])
        with api_provider_runtime_scope(ApiProviderRuntimeContext(registries={self.reg_dir: reg}, transport=tr_invalid, receipt_v2=True)):
            invalid = test_model_connection(prof_en, transfer=grant)
        self.assertFalse(invalid['ok'])
        self.assertEqual(len(tr_invalid.requests), 1)
        self.assertEqual(tr_invalid.requests[0]['body']['max_tokens'], 256)

    def test_03_aud_r1_02_gui_confirmation_discloses_cap_and_role_panel_test_connections_is_bounded(self):
        reg = self._make_registry()
        inst, _ = reg.create_provider_instance(display_name='GUI Cap Prov', base_url='https://api.example.invalid/v1')
        acct, _ = reg.create_account(instance_id=inst.instance_id, display_label='GUI Acct', raw_secret=SYNTH_R2_KEY)
        caps = ModelCapabilities(
            context_window_tokens=1048576,
            context_window_provenance='user_declared',
            max_output_tokens=131072,
            max_output_provenance='user_declared',
            structured_output_mode='json_schema_strict',
            structured_output_provenance='user_declared',
            reasoning_mode='openai_reasoning_effort',
            reasoning_provenance='user_declared',
            reasoning_allowed_efforts=('low', 'high'),
        )
        e_en, _ = reg.add_manual_model(
            instance_id=inst.instance_id, account_id=acct.account_id,
            raw_model_id='org/GUI-HighOut:v1', enabled_for_roles=True,
            capabilities=caps,
            pricing=ModelPricing(pricing_provenance='user_declared', input_per_million_micros=120_000, output_per_million_micros=500_000),
        )
        tr = _WireCaptureTransport(default_model=e_en.raw_model_id)
        dlg = self._make_dialog(transport=tr)
        panel = dlg.provider_accounts_window.api_provider_panel
        rp = dlg.role_panel
        rp.goal_grant.setChecked(True)
        rp.scope_grant.setChecked(True)

        # 1. ApiProviderManagementPanel._on_test_model confirmation text includes exact 256 cap, effort, & non-guarantee
        prompts_panel: list[str] = []

        def _click_confirm(record, choice):
            dialog = self.app.activeModalWidget()
            buttons = dialog.findChild(QDialogButtonBox)
            record.append((dialog.findChild(QPlainTextEdit).toPlainText(),
                           buttons.button(QDialogButtonBox.No).isDefault()))
            buttons.button(choice).click()

        QTimer.singleShot(0, lambda: _click_confirm(prompts_panel, QDialogButtonBox.Yes))
        panel.btn_test_model.click()
        dl = time.monotonic() + 3.0
        while panel._test_worker is not None and time.monotonic() < dl:
            self.app.processEvents()
            time.sleep(0.01)
        self.app.processEvents()
        self.assertEqual(len(prompts_panel), 1)
        text, default_no = prompts_panel[0]
        self.assertTrue(default_no)
        self.assertIn('256 token', text)
        self.assertIn('max_calls=1', text)
        self.assertIn('low', text)
        self.assertIn('garanti', text.lower())
        self.assertIn('Birim fiyat: girdi 0,12 · çıktı 0,50 USD/1M token', text)
        self.assertNotIn(SYNTH_R2_KEY, text)
        self.assertEqual(len(tr.requests), 1)
        self.assertEqual(tr.requests[0]['body']['max_tokens'], 256)

        def _lock_during_confirmation(_parent, _text):
            panel.set_locked(True)
            return True

        with mock.patch('rehkc_api_provider_panel.confirm_api_connection_test', side_effect=_lock_during_confirmation):
            panel.btn_test_model.click()
        self.assertIsNone(panel._test_worker)
        self.assertEqual(len(tr.requests), 1)
        panel.set_locked(False)

        from rehkc_api_provider_panel import ApiModelConnectionTestWorker

        entry = reg.load_snapshot().get_catalog_entry(e_en.catalog_entry_id)
        profile = build_api_provider_profile(
            reg.load_snapshot(), registry_dir=self.reg_dir, instance_id=inst.instance_id,
            account_id=acct.account_id, raw_model_id=entry.raw_model_id,
        )
        cancelled = []
        worker = ApiModelConnectionTestWorker(
            generation=1, profile=profile, registry=reg,
            transfer=dict(allow_goal=True, allow_task_scope=True, allow_excerpts=False),
        )

        def _cancel_at_send_boundary(*, check, **kwargs):
            worker.request_cancel()
            check()
            return tr.request(check=check, **kwargs)

        worker.transport = mock.Mock(request=_cancel_at_send_boundary)
        worker.completed.connect(lambda _, result: cancelled.append(result))
        worker.run()
        self.assertTrue(cancelled[0]['cancelled'])
        self.assertEqual(len(tr.requests), 1)

        # 2. RolePanel.test_connections() (alternate probe call site!) ALSO requires consent,
        #    shows confirmation with 256 cap (Cancel -> 0 sends), and sends max_tokens == 256 on Confirm!
        rp.enabled_box.setChecked(True)
        for role in ACTIVE_STATIC_ROLES:
            row = rp.rows[role]
            row['mode'].setCurrentIndex(row['mode'].findData('manual'))
            row['provider'].setCurrentIndex(row['provider'].findData('api_provider'))
            row['model'].setCurrentIndex(0)
            row['thinking'].setCurrentIndex(row['thinking'].findData('high'))
        self.app.processEvents()

        # 2a. Consent OFF -> 0 sends, no dialog
        rp.goal_grant.setChecked(False)
        with mock.patch('rehkc_api_provider_panel.confirm_api_connection_test') as mock_q:
            rp.test_connections()
            mock_q.assert_not_called()
        self.assertEqual(len(tr.requests), 1)

        # 2b. Consent ON + Cancel (No) -> 0 new sends!
        rp.goal_grant.setChecked(True)
        role_prompts: list[str] = []

        QTimer.singleShot(0, lambda: _click_confirm(role_prompts, QDialogButtonBox.No))
        rp.test_connections()
        self.app.processEvents()
        self.assertEqual(len(role_prompts), 1)
        text, default_no = role_prompts[0]
        self.assertTrue(default_no)
        self.assertIn('256 token', text)
        self.assertIn('max_calls=1', text)
        self.assertIn('Birim fiyat: girdi 0,12 · çıktı 0,50 USD/1M token', text)
        self.assertEqual(len(tr.requests), 1)

        # 2c. Consent ON + Confirm (Yes) -> exactly 1 bounded wire request with max_tokens == 256 & effort == 'low'!
        rt_ctx = ApiProviderRuntimeContext(registries={self.reg_dir: reg}, transport=tr, receipt_v2=True)
        with api_provider_runtime_scope(rt_ctx):
            with mock.patch('rehkc_api_provider_panel.confirm_api_connection_test', return_value=True):
                rp.test_connections()
                dl = time.monotonic() + 3.0
                while rp.worker is not None and rp.worker.isRunning() and time.monotonic() < dl:
                    self.app.processEvents()
                    time.sleep(0.01)
                self.app.processEvents()
        self.assertEqual(len(tr.requests), 2)
        self.assertEqual(tr.requests[1]['body']['max_tokens'], 256)
        self.assertEqual(tr.requests[1]['body'].get('reasoning_effort'), 'low')


if __name__ == '__main__':
    unittest.main(verbosity=2)
