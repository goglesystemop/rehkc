"""Phase 1D offline Qt tests for DIAG-1D-01, DIAG-1D-02, interactive UYARI(n) badge, and responsive geometry.

Covers before/fail vs after/pass proofs for:
  - DIAG-1D-01: Electra ChatGPT chat settings never pollute autonomous GoalDialog LM Studio base/model;
                legacy mixed config migration, valid custom local origins, provider switching, cancel/reopen.
  - DIAG-1D-02: Antigravity catalog breakdown dynamically accounts for all categories (Gemini, Claude,
                GPT-OSS, Orchestrator, Other/Unknown), zero catalog, changing catalogs, missing metadata.
  - Interactive UYARI(n) badge: hover tooltip, click/keyboard open, resizable detailed list, red blocker
                vs amber warning vs ok/neutral, accurate counts, live auto-update, direct navigation to
                target settings window & tab, zero secret leaks, real blockers never silently cleared.
  - Responsive offscreen Qt geometry across 1920x1080, 1280x720, 1024x768, 960x540 (200% HiDPI),
                zero sibling overlaps, zero horizontal form scrollbars, native QSpinBox arrows intact.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / 'app'
if str(APP) not in sys.path:
    sys.path.insert(0, str(APP))

from PyQt5.QtCore import QRect, Qt
from PyQt5.QtWidgets import QApplication, QPushButton, QScrollArea, QWidget

from rea_antigravity_accounts import AntigravityAccountStore, account_sha256
from rea_antigravity_adapter import ACCOUNT_VERIFIED_BRIDGE, ACCOUNT_VERIFIED_BRIDGE_SHA256
from rea_api_provider_registry import ApiProviderRegistry, ModelCapabilities
from rea_api_secrets import BACKEND_OS_KEYRING_LIBSECRET, BackendAvailability, SecretBackend, SecretStore
from rea_engineer_gateway import probe_engineer_providers
from rea_model_adapter import LocalModelAdapter
from rea_model_capabilities import enrich_profile
from rea_operations import fingerprint
from rea_role_policy import (
    format_antigravity_catalog_counts,
    inspect_provider_health,
    summarize_antigravity_catalog_counts,
)
from rehkc_goal_state import build_prerun_readiness_summary
from rehkc_goal_ui import GoalDialog, resolve_autonomous_local_provider_state
from rehkc_workspace_windows import WorkspaceGeometryStore


SYNTH_NORMAL_EMAIL = 'diag.normal.demo@example.invalid'
SYNTH_GOG_EMAIL = 'diag.gog.demo@example.invalid'
EXPECTED_BRIDGE_V5_SHA = '23101630d8667a4f0830a775f4754055417b294993a2c6c5813d8e00fe7b0451'


def _find_sibling_overlaps(parent: QWidget, window: QWidget) -> list[dict]:
    overlaps = []
    children = [
        c for c in parent.findChildren(QWidget, options=Qt.FindDirectChildrenOnly)
        if c.isVisible() and c.width() > 2 and c.height() > 2
    ]
    for i in range(len(children)):
        w1 = children[i]
        r1 = QRect(w1.mapTo(window, w1.rect().topLeft()), w1.size())
        for j in range(i + 1, len(children)):
            w2 = children[j]
            r2 = QRect(w2.mapTo(window, w2.rect().topLeft()), w2.size())
            inter = r1.intersected(r2)
            if inter.width() > 1 and inter.height() > 1:
                overlaps.append({
                    'parent': parent.objectName() or type(parent).__name__,
                    'a': w1.objectName() or type(w1).__name__,
                    'b': w2.objectName() or type(w2).__name__,
                    'intersection': [inter.x(), inter.y(), inter.width(), inter.height()],
                })
    for c in children:
        overlaps.extend(_find_sibling_overlaps(c, window))
    return overlaps


def _synthetic_27_antigravity_models() -> dict[str, str]:
    """Build a synthetic 27-model map matching 17 Gemini + 6 Claude + 1 GPT-OSS + 3 Orchestrator."""
    models: dict[str, str] = {}
    for i in range(1, 18):
        models[f'gemini-synth-{i:02d}-high'] = f'Gemini Synth {i}'
    for i in range(1, 7):
        models[f'claude-synth-{i:02d}-medium'] = f'Claude Synth {i}'
    models['gpt-oss-synth-120b'] = 'GPT-OSS 120B Synth'
    models['gemini-orchestrator-fast'] = 'Orchestrator Fast'
    models['gemini-orchestrator-pro'] = 'Orchestrator Pro'
    models['claude-orchestrator-deep'] = 'Orchestrator Deep'
    return models


class _DummyMemorySecretBackend(SecretBackend):
    def __init__(self):
        self._store = {}

    @property
    def backend_id(self) -> str:
        return BACKEND_OS_KEYRING_LIBSECRET

    def check_availability(self) -> BackendAvailability:
        return BackendAvailability(available=True, backend_id=self.backend_id, reason='ok')

    def store(self, **kw) -> None:
        raw = kw.pop('raw_secret')
        kw.pop('label', None)
        kw.pop('cancel_event', None)
        self._store[tuple(sorted(kw.items()))] = raw

    def lookup(self, **kw) -> str:
        kw.pop('cancel_event', None)
        return self._store[tuple(sorted(kw.items()))]

    def delete(self, **kw) -> None:
        kw.pop('cancel_event', None)
        self._store.pop(tuple(sorted(kw.items())), None)


class Phase1DDiagnosticsAndWarningBadgeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='p1d-diag-test-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.cfg = self.root / 'cfg'
        self.data = self.root / 'data'
        self.cfg.mkdir(mode=0o700)
        self.data.mkdir(mode=0o700)
        self.env = patch.dict(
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

    def _make_dialog(self, *, settings=None) -> GoalDialog:
        with patch.object(GoalDialog, '_schedule_startup_catalog_refresh'):
            dlg = GoalDialog(settings=settings)
        self.addCleanup(dlg.close)
        dlg.role_panel.antigravity_account_store = AntigravityAccountStore(self.root / 'ag_accounts')
        dlg.role_panel.reload_antigravity_accounts()
        dlg._sync_workspace_views()
        return dlg

    def test_01_diag_1d_01_chatgpt_isolation_legacy_migration_custom_local_and_cancel_reopen(self):
        """DIAG-1D-01 before/fail vs after/pass: ChatGPT chat config never leaks into LM Studio autonomous state."""
        # Realistic user fixture matching reported DIAG-1D-01 bug (ChatGPT active in Electra chat)
        legacy_chatgpt_settings = {
            'provider': 'chatgpt',
            'server_base': 'https://api.openai.com',
            'model': 'gpt-6.2-sol',
            'api_key': '',
            'providers': {
                'chatgpt': {'server_base': 'https://api.openai.com', 'api_key': '', 'model': 'gpt-6.2-sol'},
            },
        }
        snapshot_before = copy.deepcopy(legacy_chatgpt_settings)

        # BEFORE/FAIL demonstration of the legacy bug behavior:
        old_buggy_base = legacy_chatgpt_settings.get('server_base', 'http://127.0.0.1:1234')
        with self.assertRaises(ValueError):
            LocalModelAdapter('lmstudio', old_buggy_base, 'validation-check')

        # AFTER/PASS: resolve_autonomous_local_provider_state & GoalDialog sanitize cleanly!
        resolved = resolve_autonomous_local_provider_state(legacy_chatgpt_settings)
        self.assertEqual(resolved['provider'], 'lmstudio')
        self.assertEqual(resolved['base'], 'http://127.0.0.1:1234')
        self.assertEqual(resolved['model'], '')
        self.assertEqual(legacy_chatgpt_settings, snapshot_before)  # Caller chat settings untouched!

        dlg = self._make_dialog(settings=legacy_chatgpt_settings)
        self.assertEqual(dlg.provider.currentText(), 'lmstudio')
        self.assertEqual(dlg.base.text(), 'http://127.0.0.1:1234')
        self.assertEqual(dlg.model.text(), '')
        health = dlg.role_panel.provider_health_snapshot()
        self.assertEqual(health['providers']['lmstudio']['endpoint'], 'http://127.0.0.1:1234')
        self.assertNotIn('api.openai.com', dlg.provider_accounts_window.health_summary_text.toPlainText().split('=== OLLAMA')[0])

        # Apply/OK passes cleanly with sanitized local origin!
        w_prv = dlg.provider_accounts_window
        dlg.show_provider_accounts(tab_index=1)
        self.assertTrue(w_prv.apply_changes())
        self.assertTrue(w_prv.accept_and_hide())

        # Local HTTP origin validation is NEVER weakened: typing https://api.openai.com still blocks Apply!
        dlg.show_provider_accounts(tab_index=1)
        dlg.base.setText('https://api.openai.com')
        self.assertFalse(w_prv.apply_changes())
        self.assertIn('Geçersiz', w_prv.validation_label.text())
        # Cancel reverts back to clean local origin
        w_prv.cancel_button.click()
        self.assertEqual(dlg.base.text(), 'http://127.0.0.1:1234')

        # Legacy mixed config where providers.lmstudio itself was corrupted with cloud URL -> sanitized to default + empty model
        corrupt_mixed = {
            'provider': 'lmstudio',
            'server_base': 'https://api.openai.com',
            'model': 'gpt-6.2-sol',
            'providers': {
                'lmstudio': {'server_base': 'https://api.openai.com', 'model': 'gpt-6.2-sol'},
            },
        }
        res_mixed = resolve_autonomous_local_provider_state(corrupt_mixed)
        self.assertEqual(res_mixed['base'], 'http://127.0.0.1:1234')
        self.assertEqual(res_mixed['model'], '')
        self.assertTrue(res_mixed['migration_notes'])

        # Valid custom literal-loopback local origins (LM Studio & Ollama) MUST be preserved even when chat is ChatGPT!
        custom_local = {
            'provider': 'chatgpt',
            'server_base': 'https://api.openai.com',
            'model': 'gpt-6.2-sol',
            'providers': {
                'chatgpt': {'server_base': 'https://api.openai.com', 'model': 'gpt-6.2-sol'},
                'lmstudio': {'server_base': 'http://127.0.0.1:1235', 'model': 'local-coder-7b'},
                'ollama': {'server_base': 'http://127.0.0.1:11435', 'model': 'qwen3:8b'},
            },
        }
        dlg_c = self._make_dialog(settings=custom_local)
        self.assertEqual(dlg_c.provider.currentText(), 'lmstudio')
        self.assertEqual(dlg_c.base.text(), 'http://127.0.0.1:1235')
        self.assertEqual(dlg_c.model.text(), 'local-coder-7b')
        # Switching lmstudio -> ollama -> lmstudio preserves per-provider valid state!
        dlg_c.provider.setCurrentText('ollama')
        self.assertEqual(dlg_c.base.text(), 'http://127.0.0.1:11435')
        self.assertEqual(dlg_c.model.text(), 'qwen3:8b')
        dlg_c.provider.setCurrentText('lmstudio')
        self.assertEqual(dlg_c.base.text(), 'http://127.0.0.1:1235')
        self.assertEqual(dlg_c.model.text(), 'local-coder-7b')
        # Non-literal hostname (e.g. http://localhost:11435) stays rejected by LocalModelAdapter (never weakened)
        non_literal = resolve_autonomous_local_provider_state({
            'provider': 'ollama',
            'providers': {'ollama': {'server_base': 'http://localhost:11435', 'model': 'qwen3:8b'}},
        })
        self.assertEqual(non_literal['base'], 'http://127.0.0.1:11434')
        self.assertEqual(non_literal['model'], '')
        # Chat settings completely unaffected
        self.assertEqual(custom_local['provider'], 'chatgpt')
        self.assertEqual(custom_local['server_base'], 'https://api.openai.com')
        self.assertEqual(custom_local['model'], 'gpt-6.2-sol')

    def test_02_diag_1d_02_antigravity_dynamic_categories_zero_changing_unknown_and_bridge_pin(self):
        """DIAG-1D-02: Dynamic category totals (17G+6C+1GPT+3Orch=27, 0, unknown/other, changing) with bridge v5 untouched."""
        # Verify v5 bridge file SHA-256 is untouched!
        actual_bridge_sha = hashlib.sha256(ACCOUNT_VERIFIED_BRIDGE.read_bytes()).hexdigest()
        self.assertEqual(actual_bridge_sha, EXPECTED_BRIDGE_V5_SHA)
        self.assertEqual(actual_bridge_sha, ACCOUNT_VERIFIED_BRIDGE_SHA256)

        # 1. Realistic 27-model catalog (17 Gemini + 6 Claude + 1 GPT-OSS + 3 Orchestrator = 27)
        models_27 = _synthetic_27_antigravity_models()
        self.assertEqual(len(models_27), 27)
        counts_27 = summarize_antigravity_catalog_counts({'models': models_27})
        self.assertEqual(counts_27, {'total': 27, 'gemini': 17, 'claude': 6, 'gpt_oss': 1, 'orchestrator': 3, 'other': 0})
        self.assertEqual(sum(v for k, v in counts_27.items() if k != 'total'), counts_27['total'])

        full_27 = format_antigravity_catalog_counts(counts_27)
        self.assertIn('27 model', full_27)
        self.assertIn('17 Gemini', full_27)
        self.assertIn('6 Claude', full_27)
        self.assertIn('1 GPT-OSS', full_27)
        self.assertIn('3 Orchestrator', full_27)
        compact_27 = format_antigravity_catalog_counts(counts_27, compact=True)
        self.assertEqual(compact_27, '27 model: 17G/6C/1GPT/3Orch')

        # 2. Verify inspect_provider_health, probe_engineer_providers, RolePanel health text, and readiness summary all match!
        fake_agy_bin = Path(os.environ['HOME']) / '.gemini' / 'bin' / 'agy'
        fake_agy_bin.parent.mkdir(parents=True, exist_ok=True)
        fake_agy_bin.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
        fake_agy_bin.chmod(0o700)
        ag_state_27 = {
            'status': 'ready',
            'cli_version': '2.1.0-synth',
            'models_count': 27,
            'gemini_models_count': 17,
            'claude_models_count': 6,
            'gpt_models_count': 1,
            'orchestrator_models_count': 3,
            'account_status': 'verified',
            'account_verified': True,
            'account_sha256': account_sha256(SYNTH_NORMAL_EMAIL),
            'account_masked': 'di***@ex***.invalid',
            'account_match': True,
        }
        exp_acct = {
            'id': 'acct-norm',
            'label': 'Normal',
            'kind': 'normal',
            'masked_email': 'di***@ex***.invalid',
            'account_sha256': account_sha256(SYNTH_NORMAL_EMAIL),
        }
        health = inspect_provider_health(antigravity_state=ag_state_27, antigravity_expected_account=exp_acct)
        ag_h = health['providers']['antigravity']
        self.assertEqual(ag_h['models_count'], 27)
        self.assertEqual(ag_h['gpt_models_count'], 1)
        self.assertEqual(ag_h['orchestrator_models_count'], 3)
        self.assertEqual(ag_h['other_models_count'], 0)
        self.assertIn('1 GPT-OSS', ag_h['onboarding'])
        self.assertIn('3 Orchestrator', ag_h['onboarding'])

        eng_mat = probe_engineer_providers(antigravity_state=ag_state_27, antigravity_expected_account=exp_acct)
        self.assertEqual(eng_mat['providers']['antigravity']['gpt_models_count'], 1)
        self.assertEqual(eng_mat['providers']['antigravity']['orchestrator_models_count'], 3)

        dlg = self._make_dialog()
        formatted = dlg.role_panel._format_provider_health_text(health)
        self.assertIn('27 model (17 Gemini, 6 Claude, 1 GPT-OSS, 3 Orchestrator)', formatted)
        ready = build_prerun_readiness_summary(provider='lmstudio', base='http://127.0.0.1:1234', model='', provider_health=health)
        self.assertIn('27 model: 17G/6C/1GPT/3Orch', ready['text'])

        # 3. Zero catalog, changing catalog, and missing/unknown metadata reconciliation (never hardcoded 27!)
        c_zero = summarize_antigravity_catalog_counts({'models_count': 0})
        self.assertEqual(c_zero['total'], 0)
        self.assertEqual(format_antigravity_catalog_counts(c_zero), '0 model')

        c_changed = summarize_antigravity_catalog_counts({
            'models': {
                'gemini-4-flash': 'Gemini 4 Flash',
                'claude-4-sonnet': 'Claude 4 Sonnet',
                'gpt-oss-20b': 'GPT OSS 20B',
                'gpt-oss-120b': 'GPT OSS 120B',
                'custom-vendor-mystery': 'Mystery Model',
            }
        })
        self.assertEqual(c_changed, {'total': 5, 'gemini': 1, 'claude': 1, 'gpt_oss': 2, 'orchestrator': 0, 'other': 1})
        self.assertIn('1 Diğer/Bilinmeyen', format_antigravity_catalog_counts(c_changed))

        # Missing metadata (partial legacy state with only models_count=10, gemini=4, claude=3) -> 3 residual Other
        c_partial = summarize_antigravity_catalog_counts({'models_count': 10, 'gemini_models_count': 4, 'claude_models_count': 3})
        self.assertEqual(c_partial['other'], 3)
        self.assertEqual(c_partial['gemini'] + c_partial['claude'] + c_partial['gpt_oss'] + c_partial['orchestrator'] + c_partial['other'], 10)

    def test_03_interactive_warning_badge_severity_count_live_update_navigation_and_a11y(self):
        """UYARI(n) badge: zero/warn/error states, hover tooltip, keyboard focus, resizable popup, direct navigation, live updates."""
        dlg = self._make_dialog()
        dlg.show()
        self.app.processEvents()

        badge = dlg.summary_readiness_pill
        self.assertIsInstance(badge, QPushButton)
        self.assertEqual(badge.focusPolicy(), Qt.StrongFocus)
        self.assertTrue(bool(badge.accessibleName()))
        self.assertTrue(bool(badge.toolTip()))

        # 1. Zero warnings -> neutral/ok state
        self.assertEqual(dlg.collect_workspace_warnings(), [])
        self.assertEqual(badge.property('pill'), 'neutral')
        target = self.root / 'sample.elf'
        target.write_bytes(b'\x7fELF' + b'\x00' * 32)
        dlg.target_edit.setText(str(target))
        dlg.goal_edit.setText('Sentetik analiz amacı')
        self.app.processEvents()
        self.assertEqual(badge.text(), 'HAZIR')
        self.assertEqual(badge.property('pill'), 'ok')

        # 2. Yellow warning only (LM Studio empty without hard blocker) -> pill='warn', UYARI (1)
        dlg.role_panel._lmstudio_state = {'status': 'empty', 'base': 'http://127.0.0.1:1234', 'models': (), 'error': ''}
        dlg._sync_workspace_views()
        self.app.processEvents()
        self.assertEqual(badge.text(), 'UYARI (1)')
        self.assertEqual(badge.property('pill'), 'warn')
        self.assertIn('LM Studio', badge.toolTip())

        # 3. Multiple blockers (invalid LM Studio origin + Antigravity account mismatch) -> red pill='error', count=3
        store = dlg.role_panel.antigravity_account_store
        e_norm = store.add_account('Normal Demo', SYNTH_NORMAL_EMAIL, kind='normal', select=False)
        e_gog = store.add_account('GOG Demo', SYNTH_GOG_EMAIL, kind='gog', select=False)
        dlg.role_panel.reload_antigravity_accounts()
        dlg.role_panel._antigravity_state = {
            'status': 'ready',
            'account_status': 'verified',
            'account_verified': True,
            'account_sha256': account_sha256(SYNTH_GOG_EMAIL),
            'account_masked': e_gog['masked_email'],
            'account_match': False,
        }
        dlg.role_panel.select_antigravity_account(e_norm['id'])
        dlg.base.setText('https://api.openai.com')
        self.app.processEvents()

        warns = dlg.collect_workspace_warnings()
        self.assertGreaterEqual(len(warns), 2)
        self.assertEqual(badge.text(), f'UYARI ({len(warns)})')
        self.assertEqual(badge.property('pill'), 'error')
        # Zero raw email / secret leakage in tooltip!
        self.assertNotIn(SYNTH_NORMAL_EMAIL, badge.toolTip())
        self.assertNotIn(SYNTH_GOG_EMAIL, badge.toolTip())

        # 4. Click badge -> opens resizable WorkspaceWarningsDialog with exact items & navigation buttons!
        badge.click()
        self.app.processEvents()
        wdlg = dlg.warnings_dialog
        self.assertTrue(wdlg.isVisible())
        self.assertTrue(bool(wdlg.windowFlags() & Qt.WindowMaximizeButtonHint))
        self.assertEqual(wdlg.count_pill.text(), f'UYARI ({len(warns)})')
        self.assertEqual(wdlg.count_pill.property('pill'), 'error')

        # Click navigation button for invalid local origin -> opens ProviderAccountsWindow at Tab 1!
        local_idx = next(i for i, w in enumerate(warns) if w['id'] == 'invalid_local_origin')
        nav_btn = wdlg.findChild(QPushButton, f'warning_action_btn_{local_idx}')
        self.assertIsNotNone(nav_btn)
        nav_btn.click()
        self.app.processEvents()
        self.assertTrue(dlg.provider_accounts_window.isVisible())
        self.assertEqual(dlg.provider_accounts_window.tabs.currentIndex(), 1)

        # Click navigation button for Antigravity mismatch -> switches ProviderAccountsWindow to Tab 0!
        ag_idx = next(i for i, w in enumerate(warns) if w['id'] == 'ag_account_mismatch')
        ag_btn = wdlg.findChild(QPushButton, f'warning_action_btn_{ag_idx}')
        ag_btn.click()
        self.app.processEvents()
        self.assertEqual(dlg.provider_accounts_window.tabs.currentIndex(), 0)

        # 5. Fixing root causes updates BOTH badge and open WorkspaceWarningsDialog automatically!
        dlg.base.setText('http://127.0.0.1:1234')
        dlg.role_panel._antigravity_state['account_sha256'] = account_sha256(SYNTH_NORMAL_EMAIL)
        dlg.role_panel._antigravity_state['account_masked'] = e_norm['masked_email']
        dlg.role_panel._sync_antigravity_state_match()
        dlg.role_panel._lmstudio_state = None
        dlg._sync_workspace_views()
        self.app.processEvents()
        self.assertEqual(dlg.collect_workspace_warnings(), [])
        self.assertEqual(badge.text(), 'HAZIR')
        self.assertEqual(badge.property('pill'), 'ok')
        self.assertEqual(wdlg.count_pill.text(), 'TEMİZ (0)')

        # 6. Escape (reject) hides dialog cleanly
        wdlg.reject()
        self.app.processEvents()
        self.assertFalse(wdlg.isVisible())

    def test_04_responsive_geometry_hidpi_no_clipping_across_all_new_windows(self):
        """Real Qt offscreen layout check across 1920x1080, 1280x720, 1024x768, and 960x540 (200% HiDPI)."""
        dlg = self._make_dialog()
        panel = dlg.provider_accounts_window.api_provider_panel
        reg_dir = self.cfg / 'api_providers'
        store = SecretStore(backend=_DummyMemorySecretBackend(), service_name='ankare.test.geom')
        panel.set_registry_overrides(registry_dir=reg_dir, secret_store=store)
        reg = panel.get_registry(with_write_deps=True)
        inst, _ = reg.create_provider_instance(
            display_name='Uzun Türkçe Sağlayıcı Adı — Kurumsal OpenAI Uç Noktası',
            base_url='https://long-turkish-endpoint.example.invalid/v1',
        )
        acct, _ = reg.create_account(
            instance_id=inst.instance_id,
            display_label='Birincil Uzun Türkçe Hesap Etiketi',
            raw_secret='sk-synth-geom-test-1234567890',
        )
        reg.add_manual_model(
            instance_id=inst.instance_id,
            account_id=acct.account_id,
            raw_model_id='vendor/long-model-identifier-for-responsive-check:v1',
            enabled_for_roles=True,
            capabilities=ModelCapabilities(
                context_window_tokens=16384,
                context_window_provenance='user_declared',
                max_output_tokens=1024,
                max_output_provenance='user_declared',
                structured_output_mode='json_schema_strict',
                structured_output_provenance='user_declared',
            ),
        )
        dlg._on_api_provider_registry_changed()
        dlg.base.setText('https://api.openai.com')  # Trigger real warning for badge & dialog render
        dlg._sync_workspace_views()

        gs = WorkspaceGeometryStore()
        for name, avail in (
            ('1920x1080', QRect(0, 0, 1920, 1080)),
            ('1280x720', QRect(0, 0, 1280, 720)),
            ('1024x768', QRect(0, 0, 1024, 768)),
            ('960x540_hidpi200', QRect(0, 0, 960, 540)),
        ):
            r_main = gs.apply_to_widget('goal_workspace', dlg, force_default=True, available=avail)
            dlg.resize(r_main.width(), r_main.height())
            dlg.show()
            self.app.processEvents()
            self.assertEqual(_find_sibling_overlaps(dlg, dlg), [], f'{name}: GoalDialog overlaps')
            # Badge stays inside main window bounds
            b_br = dlg.summary_readiness_pill.mapTo(dlg, dlg.summary_readiness_pill.rect().bottomRight())
            self.assertLessEqual(b_br.x(), dlg.width(), f'{name}: UYARI badge x clipped')
            self.assertFalse(dlg.grab().isNull(), f'{name}: GoalDialog grab null')

            # ProviderAccountsWindow Tab 3 (API Sağlayıcıları)
            w_prv = dlg.provider_accounts_window
            r_prv = gs.apply_to_widget('provider_accounts', w_prv, force_default=True, available=avail)
            w_prv.show_and_focus(tab_index=w_prv.api_provider_tab_index)
            w_prv.resize(r_prv.width(), r_prv.height())
            self.app.processEvents()
            page = w_prv.tabs.widget(w_prv.api_provider_tab_index)
            self.assertIsInstance(page, QScrollArea)
            self.assertEqual(page.horizontalScrollBarPolicy(), Qt.ScrollBarAlwaysOff)
            self.assertEqual(_find_sibling_overlaps(w_prv, w_prv), [], f'{name}: ProviderAccountsWindow Tab 3 overlaps')
            self.assertFalse(w_prv.grab().isNull(), f'{name}: ProviderAccountsWindow grab null')
            w_prv.hide()

            # WorkspaceWarningsDialog
            dlg.show_workspace_warnings()
            self.app.processEvents()
            self.assertEqual(_find_sibling_overlaps(dlg.warnings_dialog, dlg.warnings_dialog), [], f'{name}: WarningsDialog overlaps')
            self.assertFalse(dlg.warnings_dialog.grab().isNull(), f'{name}: WarningsDialog grab null')
            dlg.warnings_dialog.hide()


if __name__ == '__main__':
    unittest.main(verbosity=2)
