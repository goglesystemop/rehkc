"""Phase 1D offline Qt tests for Dynamic OpenAI-Compatible API Provider GUI & RolePanel integration.

Strictly offline, synthetic data, isolated temp config/data/registry dirs, in-memory fake SecretBackend,
and fake HTTP transport — ZERO real OS keyring calls, ZERO external network calls, ZERO writes to user config.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / 'app'
if str(APP) not in sys.path:
    sys.path.insert(0, str(APP))

from PyQt5.QtCore import Qt, QTimer
from PyQt5.QtWidgets import QApplication, QDialog, QDialogButtonBox, QMessageBox, QPushButton

from rea_antigravity_accounts import AntigravityAccountStore
from rea_api_provider_registry import (
    ApiProviderRegistry,
    ModelCapabilities,
    ModelPolicyLimits,
    ModelPricing,
)
from rea_api_provider_runtime import (
    ApiProviderRuntimeContext,
    SqliteSecretReferenceGuard,
    api_provider_runtime_scope,
    build_api_provider_profile,
)
from rea_api_secrets import BACKEND_OS_KEYRING_LIBSECRET, BackendAvailability, SecretBackend, SecretNotFoundError, SecretStore
from rea_api_transport import HttpTransportResponse
from rea_api_url_policy import EndpointPaths, NetworkPolicy
from rea_model_capabilities import enrich_profile
from rea_operations import Authority, OperationRegistry, fingerprint
from rea_orchestrator import EvidenceStore
from rea_role_policy import validate_policy
from rea_run_coordinator import RunCoordinator
from rehkc_api_provider_panel import (
    ApiModelDialog,
    ApiProviderManagementPanel,
    ProviderAccountDialog,
    ProviderInstanceDialog,
    RotateSecretDialog,
)
from rehkc_goal_ui import GoalDialog


SYNTH_KEY_A1 = 'sk-synth-phase1d-acctA1-NEVER-LEAK-91827364'
SYNTH_KEY_A1_V2 = 'sk-synth-phase1d-acctA1-ROTATED-v2-55443322'
SYNTH_KEY_A2 = 'sk-synth-phase1d-acctA2-SECOND-KEY-77665544'
SYNTH_KEY_B1 = 'sk-synth-phase1d-acctB1-OTHER-PROV-11223344'


class _InMemorySecretBackend(SecretBackend):
    """Strictly offline in-memory SecretBackend tracking every operation (0 OS keyring calls)."""

    def __init__(self):
        self._items: dict[tuple, str] = {}
        self.calls: list[str] = []

    @property
    def backend_id(self) -> str:
        return BACKEND_OS_KEYRING_LIBSECRET

    def check_availability(self) -> BackendAvailability:
        self.calls.append('check_availability')
        return BackendAvailability(available=True, backend_id=self.backend_id, reason='synthetic_ready')

    def _key(self, *, service_name, secret_id, version, instance_id, account_id, bound_origin, bound_endpoint_sha256):
        return (service_name, secret_id, version, instance_id, account_id, bound_origin, bound_endpoint_sha256)

    def store(self, **kw) -> None:
        self.calls.append(f"store:{kw['secret_id']}:v{kw['version']}")
        raw = kw.pop('raw_secret')
        kw.pop('label', None)
        kw.pop('cancel_event', None)
        self._items[self._key(**kw)] = raw

    def lookup(self, **kw) -> str:
        self.calls.append(f"lookup:{kw['secret_id']}:v{kw['version']}")
        kw.pop('cancel_event', None)
        k = self._key(**kw)
        if k not in self._items:
            raise SecretNotFoundError('synthetic_not_found', 'Secret not found in memory backend')
        return self._items[k]

    def delete(self, **kw) -> None:
        self.calls.append(f"delete:{kw['secret_id']}:v{kw['version']}")
        kw.pop('cancel_event', None)
        self._items.pop(self._key(**kw), None)


class _FakeDiscoveryTransport:
    """Offline fake HardenedApiTransport for GET /models discovery and cancel/stale tests."""

    def __init__(self, payloads: list[dict], *, delay_seconds: float = 0.0):
        self.payloads = list(payloads)
        self.delay_seconds = delay_seconds
        self.requests: list[dict] = []
        self.started_event = threading.Event()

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
        **_extra,
    ):
        self.requests.append({'method': method, 'origin': binding.canonical_origin, 'path': endpoint_path})
        self.started_event.set()
        if self.delay_seconds > 0:
            deadline = time.monotonic() + self.delay_seconds
            while time.monotonic() < deadline:
                check()
                time.sleep(0.01)
        check()
        idx = min(len(self.requests) - 1, len(self.payloads) - 1)
        body = json.dumps(self.payloads[idx]).encode('utf-8')
        return HttpTransportResponse(
            status=200,
            content_type='application/json',
            body_bytes=body,
            body_sha256=hashlib.sha256(body).hexdigest(),
            retry_after_seconds=None,
            pinned_ip='127.0.0.1',
            peer_port=443,
            elapsed_seconds=0.01,
        )


def _mock_lm_entry(model: str = 'local-gemma', base: str = 'http://127.0.0.1:1234') -> dict:
    prof = enrich_profile({
        'provider': 'lmstudio',
        'base': base,
        'model': model,
        'context': 16384,
        'runtime': {'id': model, 'config': {'context_length': 16384}},
    })
    return {'id': fingerprint(prof), 'label': f'{model} — yüklü (sentetik)', 'profile': prof}


class Phase1DApiProviderGuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='p1d-api-gui-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.cfg = self.root / 'cfg'
        self.data = self.root / 'data'
        self.reg_dir = self.cfg / 'api_providers'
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
        self.mem_backend = _InMemorySecretBackend()
        self.secret_store = SecretStore(backend=self.mem_backend, service_name='ankare.test.phase1d')

    def _make_dialog(self, *, transport=None, state_db_paths_provider=None) -> GoalDialog:
        with patch.object(GoalDialog, '_schedule_startup_catalog_refresh'):
            dlg = GoalDialog()
        self.addCleanup(dlg.close)
        dlg.role_panel.antigravity_account_store = AntigravityAccountStore(self.root / 'ag_accounts')
        dlg.role_panel.reload_antigravity_accounts()
        panel = dlg.provider_accounts_window.api_provider_panel
        panel.set_registry_overrides(
            registry_dir=self.reg_dir,
            secret_store=self.secret_store,
            transport=transport,
            state_db_paths_provider=state_db_paths_provider,
        )
        dlg.role_panel.set_api_provider_registry(registry_dir=self.reg_dir)
        dlg._sync_workspace_views()
        return dlg

    def test_01_zero_auto_calls_provider_account_crud_masked_secrets_and_reference_guard_blocking(self):
        """Opening UI performs 0 network/keyring calls; CRUD works through backend; active SQLite run blocks deletion."""
        transport = _FakeDiscoveryTransport([{'data': []}])
        dlg = self._make_dialog(transport=transport)
        w_prv = dlg.provider_accounts_window
        panel = w_prv.api_provider_panel

        # Extension hooks: API tab registered cleanly at index 3, legacy tab indices 0..2 preserved, extension hosts hidden
        self.assertEqual(w_prv.tabs.currentIndex(), 0)
        self.assertIn('Antigravity', w_prv.tabs.tabText(0))
        self.assertEqual(w_prv.api_provider_tab_index, 3)
        self.assertIn('API Sağlayıcıları', w_prv.tabs.tabText(3))
        self.assertFalse(w_prv.dynamic_provider_extension_host.isVisible())
        self.assertFalse(dlg.role_assignments_window.role_presets_extension_host.isVisible())

        # Show ProviderAccountsWindow & switch to API tab -> strictly 0 network & 0 secret backend calls!
        dlg.show_provider_accounts(tab_index=w_prv.api_provider_tab_index)
        self.app.processEvents()
        self.assertEqual(transport.requests, [])
        self.assertEqual(self.mem_backend.calls, [])

        # 1. Invalid URL rejected by backend validation inside ProviderInstanceDialog, then Cancel leaves registry empty
        def _drive_invalid_then_cancel():
            d = next(w for w in self.app.topLevelWidgets() if isinstance(w, ProviderInstanceDialog) and w.isVisible())
            d.display_name_edit.setText('Geçersiz Sağlayıcı')
            d.base_url_edit.setText('http://169.254.169.254/v1')
            d.accept()
            QTimer.singleShot(20, lambda: (self.assertTrue(d.error_label.isVisible()), d.reject()))

        QTimer.singleShot(15, _drive_invalid_then_cancel)
        panel.btn_add_provider.click()
        self.app.processEvents()
        self.assertEqual(panel.providers_table.rowCount(), 0)

        # 2. Add Provider A (HTTPS) via real Qt dialog
        def _drive_add_prov_a():
            d = next(w for w in self.app.topLevelWidgets() if isinstance(w, ProviderInstanceDialog) and w.isVisible())
            d.display_name_edit.setText('Sentetik Sağlayıcı A')
            d.base_url_edit.setText('https://api-alpha.example.invalid/v1')
            d.accept()

        QTimer.singleShot(15, _drive_add_prov_a)
        panel.btn_add_provider.click()
        self.app.processEvents()
        self.assertEqual(panel.providers_table.rowCount(), 1)
        inst_a = panel._current_instance()
        self.assertIsNotNone(inst_a)
        self.assertEqual(inst_a.display_name, 'Sentetik Sağlayıcı A')

        # 3. Add Account 1 with masked QLineEdit.Password input -> verify 0 plaintext leaks on disk or UI!
        def _drive_add_acct1():
            d = next(w for w in self.app.topLevelWidgets() if isinstance(w, ProviderAccountDialog) and w.isVisible())
            self.assertEqual(d.secret_edit.echoMode(), d.secret_edit.Password)
            d.label_edit.setText('Birincil Hesap A1')
            d.secret_edit.setText(SYNTH_KEY_A1)
            d.default_check.setChecked(True)
            d.accept()

        QTimer.singleShot(15, _drive_add_acct1)
        panel.btn_add_account.click()
        self.app.processEvents()
        self.assertEqual(panel.accounts_table.rowCount(), 1)
        acct_a1 = panel._current_account()
        self.assertIsNotNone(acct_a1)
        self.assertEqual(acct_a1.secret_ref.version, 1)

        # Zero secret leak check in registry.json, status label, health summary, and table items
        reg_text = (self.reg_dir / 'registry.json').read_text(encoding='utf-8')
        self.assertNotIn(SYNTH_KEY_A1, reg_text)
        self.assertNotIn(SYNTH_KEY_A1, panel.status_label.text())
        self.assertNotIn(SYNTH_KEY_A1, w_prv.health_summary_text.toPlainText())
        for c in range(panel.accounts_table.columnCount()):
            self.assertNotIn(SYNTH_KEY_A1, panel.accounts_table.item(0, c).text())

        # 4. Rotate secret v1 -> v2 (v1 automatically retained)
        def _drive_rotate():
            d = next(w for w in self.app.topLevelWidgets() if isinstance(w, RotateSecretDialog) and w.isVisible())
            self.assertEqual(d.new_secret_edit.echoMode(), d.new_secret_edit.Password)
            d.new_secret_edit.setText(SYNTH_KEY_A1_V2)
            d.accept()

        QTimer.singleShot(15, _drive_rotate)
        panel.btn_rotate_secret.click()
        self.app.processEvents()
        acct_a1 = panel._current_account()
        self.assertEqual(acct_a1.secret_ref.version, 2)
        self.assertEqual(len(acct_a1.retained_secret_refs), 1)
        self.assertEqual(acct_a1.retained_secret_refs[0].version, 1)
        self.assertTrue(panel.btn_purge_retained.isEnabled())
        self.assertNotIn(SYNTH_KEY_A1_V2, (self.reg_dir / 'registry.json').read_text(encoding='utf-8'))

        # 5. Add a manual admissible model & pin an active SQLite run referencing Provider A / Account 1 (v2)
        reg_w = panel.get_registry(with_write_deps=True)
        entry, snap = reg_w.add_manual_model(
            instance_id=inst_a.instance_id,
            account_id=acct_a1.account_id,
            raw_model_id='Vendor/Model-Alpha:Exact',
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
        prof_v2 = build_api_provider_profile(
            snap,
            registry_dir=self.reg_dir,
            instance_id=inst_a.instance_id,
            account_id=acct_a1.account_id,
            raw_model_id=entry.raw_model_id,
        )
        run_dir = self.data / 'goal-runs' / 'active-guard-run'
        run_dir.mkdir(parents=True, mode=0o700)
        state_db = run_dir / 'state.sqlite'
        target_bin = self.root / 'sample.elf'
        target_bin.write_bytes(b'\x7fELF' + b'\x00' * 32)
        ev_store = EvidenceStore(state_db)
        ctx = ApiProviderRuntimeContext(registries={self.reg_dir: reg_w})
        with api_provider_runtime_scope(ctx):
            coord = RunCoordinator(
                target_bin,
                ev_store,
                OperationRegistry(),
                Authority('operator', {}),
                configuration={'goal': 'guard test', 'role_policy': {'profiles': {'p1': prof_v2}}},
            )
            active_run_id = coord.run_id
        # Leave run in active/paused state (NOT completed!)
        ev_store.close()

        # Attempt to delete Provider A -> MUST be blocked by SqliteSecretReferenceGuard!
        panel.refresh_from_registry()
        with patch.object(QMessageBox, 'warning', return_value=QMessageBox.Yes):
            panel.btn_delete_provider.click()
        self.app.processEvents()
        self.assertEqual(panel.providers_table.rowCount(), 1)
        self.assertIn('engellendi', panel.status_label.text().lower())
        self.assertIn(active_run_id, panel.status_label.text())

        # Purge unreferenced retained v1 succeeds cleanly while active run pins v2!
        with patch.object(QMessageBox, 'warning', return_value=QMessageBox.Yes):
            panel.btn_purge_retained.click()
        self.app.processEvents()
        self.assertEqual(len(panel._current_account().retained_secret_refs), 0)

    def test_02_explicit_discovery_async_cancel_stale_discard_and_manual_model_capabilities(self):
        """Discovery runs only on explicit click, supports cancel/stale discard, and model dialog edits full contract."""
        slow_transport = _FakeDiscoveryTransport(
            [{'data': [{'id': 'Vendor/Discovered-Fast:v1', 'context_length': 32768}]}],
            delay_seconds=0.35,
        )
        dlg = self._make_dialog(transport=slow_transport)
        panel = dlg.provider_accounts_window.api_provider_panel

        reg_w = panel.get_registry(with_write_deps=True)
        inst, _ = reg_w.create_provider_instance(
            display_name='Keşif Sağlayıcı',
            base_url='https://discover.example.invalid/v1',
        )
        acct, _ = reg_w.create_account(
            instance_id=inst.instance_id,
            display_label='Keşif Hesap 1',
            raw_secret=SYNTH_KEY_A1,
        )
        panel.refresh_from_registry()
        self.assertEqual(slow_transport.requests, [])

        # 1. Start discovery and immediately cancel -> stale result MUST be discarded!
        self.assertTrue(panel.start_discovery_for_selected())
        self.assertTrue(panel.btn_cancel_discovery.isEnabled())
        self.assertTrue(slow_transport.started_event.wait(2.0))
        self.assertTrue(panel.cancel_active_discovery())
        deadline = time.monotonic() + 3.0
        while panel._discovery_worker is not None and time.monotonic() < deadline:
            self.app.processEvents()
            time.sleep(0.01)
        self.app.processEvents()
        self.assertIn('iptal', panel.status_label.text().lower())
        self.assertEqual(panel.models_table.rowCount(), 0)

        # 2. Run fast discovery -> populates catalog with exact raw_model_id, never fabricating unknown structured_output!
        fast_transport = _FakeDiscoveryTransport(
            [{'data': [{'id': 'Vendor/Discovered-Fast:v1', 'context_length': 32768}]}],
            delay_seconds=0.0,
        )
        panel.set_registry_overrides(transport=fast_transport)
        self.assertTrue(panel.start_discovery_for_selected())
        deadline = time.monotonic() + 3.0
        while panel._discovery_worker is not None and time.monotonic() < deadline:
            self.app.processEvents()
            time.sleep(0.01)
        self.app.processEvents()
        self.assertEqual(panel.models_table.rowCount(), 1)
        disc_entry = panel._current_model_entry()
        self.assertEqual(disc_entry.raw_model_id, 'Vendor/Discovered-Fast:v1')
        self.assertEqual(disc_entry.capabilities.structured_output_provenance, 'unknown')
        self.assertIsNone(disc_entry.capabilities.structured_output_mode)
        self.assertEqual(disc_entry.pricing.pricing_provenance, 'unknown')
        self.assertIsNone(disc_entry.pricing.input_per_million_micros)

        # 3. Edit model capabilities/policy/pricing via real ApiModelDialog -> becomes admissible
        def _drive_edit_model():
            d = next(w for w in self.app.topLevelWidgets() if isinstance(w, ApiModelDialog) and w.isVisible())
            d.enabled_for_roles_check.setChecked(True)
            d.out_prov_combo.setCurrentIndex(d.out_prov_combo.findData('user_declared'))
            d.out_tokens_spin.setValue(1024)
            d.so_prov_combo.setCurrentIndex(d.so_prov_combo.findData('user_declared'))
            d.so_mode_combo.setCurrentIndex(d.so_mode_combo.findData('json_object_prompt_guided'))
            d.rs_prov_combo.setCurrentIndex(d.rs_prov_combo.findData('user_declared'))
            d.rs_mode_combo.setCurrentIndex(d.rs_mode_combo.findData('openai_reasoning_effort'))
            d.effort_checks['low'].setChecked(True)
            d.effort_checks['high'].setChecked(True)
            d.prc_prov_combo.setCurrentIndex(d.prc_prov_combo.findData('user_declared'))
            d.prc_in_edit.setText('0,25')
            d.prc_out_edit.setText('1,00')
            d.accept()

        QTimer.singleShot(15, _drive_edit_model)
        panel.btn_edit_model.click()
        self.app.processEvents()
        updated = panel._current_model_entry()
        self.assertTrue(updated.enabled_for_roles)
        self.assertEqual(updated.capabilities.structured_output_mode, 'json_object_prompt_guided')
        self.assertEqual(updated.capabilities.reasoning_allowed_efforts, ('low', 'high'))
        self.assertEqual(updated.pricing.input_per_million_micros, 250_000)
        self.assertIn('HAZIR', panel.models_table.item(0, 5).text())

    def test_03_role_panel_multi_account_selection_reopen_disable_blocker_and_engineer(self):
        """Multi-account same-model distinction, coexistence with legacy, rename preservation, disable blocker, and engineer."""
        dlg = self._make_dialog()
        panel = dlg.provider_accounts_window.api_provider_panel
        rp = dlg.role_panel
        reg_w = panel.get_registry(with_write_deps=True)

        # Create 2 accounts on Provider A + 1 account on Provider B — ALL exposing the exact same raw_model_id!
        inst_a, _ = reg_w.create_provider_instance(
            display_name='Sağlayıcı Alfa',
            base_url='https://alfa.example.invalid/v1',
        )
        acct_a1, _ = reg_w.create_account(
            instance_id=inst_a.instance_id, display_label='Hesap Birincil', raw_secret=SYNTH_KEY_A1
        )
        acct_a2, _ = reg_w.create_account(
            instance_id=inst_a.instance_id, display_label='Hesap Yedek', raw_secret=SYNTH_KEY_A2
        )
        inst_b, _ = reg_w.create_provider_instance(
            display_name='Sağlayıcı Beta',
            base_url='https://beta.example.invalid/v1',
        )
        acct_b1, _ = reg_w.create_account(
            instance_id=inst_b.instance_id, display_label='Beta Anahtar', raw_secret=SYNTH_KEY_B1
        )
        caps = ModelCapabilities(
            context_window_tokens=16384,
            context_window_provenance='user_declared',
            max_output_tokens=1024,
            max_output_provenance='user_declared',
            structured_output_mode='json_schema_strict',
            structured_output_provenance='user_declared',
            reasoning_mode='openai_reasoning_effort',
            reasoning_provenance='user_declared',
            reasoning_allowed_efforts=('low', 'high'),
        )
        for inst_id, acct_id in (
            (inst_a.instance_id, acct_a1.account_id),
            (inst_a.instance_id, acct_a2.account_id),
            (inst_b.instance_id, acct_b1.account_id),
        ):
            reg_w.add_manual_model(
                instance_id=inst_id,
                account_id=acct_id,
                raw_model_id='shared/Same-Model-ID',
                enabled_for_roles=True,
                capabilities=caps,
            )

        # Mix with legacy LM Studio entry
        rp.set_catalog([_mock_lm_entry('local-gemma')])
        dlg._on_api_provider_registry_changed()
        self.app.processEvents()

        # All 3 api_provider accounts MUST remain distinct entries in RolePanel catalog (0 dedup collisions!)
        api_entries = [e for e in rp.catalog.values() if e['profile']['provider'] == 'api_provider']
        self.assertEqual(len(api_entries), 3)
        self.assertEqual(len({e['id'] for e in api_entries}), 3)

        # Assign Planner -> Alfa/Hesap Birincil (with reasoning_effort='high'), Analyst -> Beta/Beta Anahtar,
        # Critic -> legacy LM Studio (mixed-provider coexistence!)
        rp.enabled_box.setChecked(True)
        for role, prov_key, match_substr in (
            ('planner', 'api_provider', 'Hesap Birincil'),
            ('analyst', 'api_provider', 'Beta Anahtar'),
            ('analyst-review', 'api_provider', 'Hesap Yedek'),
            ('critic', 'lmstudio', 'local-gemma'),
            ('semantic', 'lmstudio', 'local-gemma'),
            ('critic-final', 'lmstudio', 'local-gemma'),
        ):
            row = rp.rows[role]
            row['mode'].setCurrentIndex(row['mode'].findData('manual'))
            row['provider'].setCurrentIndex(row['provider'].findData(prov_key))
            idx_m = next(i for i in range(row['model'].count()) if match_substr in row['model'].itemText(i))
            row['model'].setCurrentIndex(idx_m)

        # Planner has declared reasoning efforts -> choose 'high'
        p_row = rp.rows['planner']
        self.assertTrue(p_row['thinking'].isEnabled())
        p_row['thinking'].setCurrentIndex(p_row['thinking'].findData('high'))

        # Cloud consent OFF -> document() MUST fail closed!
        with self.assertRaises(ValueError):
            rp.document('0' * 64)

        # Enable cloud consent -> document() emits valid frozen rea.role-policy/2 with ZERO secret fields!
        rp.goal_grant.setChecked(True)
        rp.scope_grant.setChecked(True)
        doc = rp.document('a' * 64)
        validated = validate_policy(doc, target='a' * 64)
        p_prof = validated['profiles'][validated['roles']['planner']['profile']]
        self.assertEqual(p_prof['provider'], 'api_provider')
        self.assertEqual(p_prof['account_id'], acct_a1.account_id)
        self.assertEqual(p_prof['reasoning_effort'], 'high')
        doc_str = json.dumps(validated)
        for secret in (SYNTH_KEY_A1, SYNTH_KEY_A2, SYNTH_KEY_B1, 'masked_hint', 'key_fingerprint_sha256'):
            self.assertNotIn(secret, doc_str)

        # Serialize & reopen via set_document -> exact provider, account, model, and reasoning_effort restored!
        dlg2 = self._make_dialog()
        dlg2.role_panel.set_document(validated)
        self.assertEqual(dlg2.role_panel.rows['planner']['provider'].currentData(), 'api_provider')
        self.assertEqual(dlg2.role_panel.rows['planner']['thinking'].currentData(), 'high')
        self.assertEqual(dlg2.role_panel.rows['critic']['provider'].currentData(), 'lmstudio')

        # Renaming Provider Alfa MUST preserve valid Planner selection (does not wipe it!)
        reg_w.update_provider_instance(inst_a.instance_id, display_name='Sağlayıcı Alfa Yeniden Adlı')
        dlg._on_api_provider_registry_changed()
        self.app.processEvents()
        self.assertEqual(p_row['provider'].currentData(), 'api_provider')
        self.assertIn('Sağlayıcı Alfa Yeniden Adlı', p_row['model'].currentText())
        self.assertIn(p_row['model'].currentData(), rp.catalog)

        # Assistant Engineer dropdown exposes api_provider cleanly
        idx_eng_api = dlg.engineer_provider_combo.findData('api_provider')
        self.assertGreaterEqual(idx_eng_api, 0)
        dlg.engineer_provider_combo.setCurrentIndex(idx_eng_api)
        self.assertEqual(dlg.engineer_model_combo.count(), 3)

        # Disabling Provider Alfa MUST surface an explicit blocker in RolePanel & fail closed on document() (no silent fallback!)
        reg_w.update_provider_instance(inst_a.instance_id, enabled=False)
        dlg._on_api_provider_registry_changed()
        self.app.processEvents()
        self.assertIn('ENGELLİ', p_row['model'].currentText())
        ok_val, issues = rp.validate_local_setup()
        self.assertFalse(ok_val)
        self.assertTrue(any('planner' in i.lower() or 'engell' in i.lower() for i in issues))
        with self.assertRaises(ValueError):
            rp.document('a' * 64)

        # Active run lock disables all mutating buttons in ApiProviderManagementPanel
        dlg.job_dir = self.root / 'locked-job'
        dlg._controls()
        self.app.processEvents()
        self.assertFalse(panel.btn_add_provider.isEnabled())
        self.assertFalse(panel.btn_delete_provider.isEnabled())
        self.assertFalse(panel.btn_discover_models.isEnabled())

    def test_04_invalid_input_cancel_isolation_manual_model_test_and_fallbacks(self):
        """Invalid URL rejected in dialog, Cancel leaves committed registry untouched, manual model + test + fallbacks work."""
        test_transport = _FakeDiscoveryTransport(
            [
                {
                    'id': 'chatcmpl-synth-1d',
                    'model': 'Vendor/Manual-Exact:v2',
                    'choices': [
                        {
                            'index': 0,
                            'message': {'role': 'assistant', 'content': '{"ready": true}'},
                            'finish_reason': 'stop',
                        }
                    ],
                    'usage': {'prompt_tokens': 10, 'completion_tokens': 5, 'total_tokens': 15},
                }
            ]
        )
        dlg = self._make_dialog(transport=test_transport)
        panel = dlg.provider_accounts_window.api_provider_panel
        rp = dlg.role_panel

        # 1. Invalid insecure HTTP URL on public host -> dialog stays open with error; Cancel leaves registry empty!
        attempts = {'n': 0}

        def _drive_invalid_then_cancel():
            d = next(w for w in self.app.topLevelWidgets() if isinstance(w, ProviderInstanceDialog) and w.isVisible())
            if attempts['n'] == 0:
                attempts['n'] += 1
                d.display_name_edit.setText('Hatalı HTTP Sağlayıcı')
                d.base_url_edit.setText('http://insecure.example.invalid/v1')
                QTimer.singleShot(25, _drive_invalid_then_cancel)
                d.accept()
            else:
                self.assertTrue(d.error_label.isVisible())
                self.assertTrue(bool(d.error_label.text().strip()))
                d.reject()

        QTimer.singleShot(15, _drive_invalid_then_cancel)
        panel.btn_add_provider.click()
        self.app.processEvents()
        self.assertEqual(panel.providers_table.rowCount(), 0)

        # 2. Add valid provider + account, then test Cancel vs Accept on ApiModelDialog manual entry
        reg_w = panel.get_registry(with_write_deps=True)
        inst, _ = reg_w.create_provider_instance(
            display_name='Manuel Sağlayıcı',
            base_url='https://manual.example.invalid/v1',
        )
        acct, _ = reg_w.create_account(
            instance_id=inst.instance_id,
            display_label='Manuel Hesap',
            raw_secret=SYNTH_KEY_A1,
        )
        panel.refresh_from_registry()

        def _drive_manual_cancel():
            d = next(w for w in self.app.topLevelWidgets() if isinstance(w, ApiModelDialog) and w.isVisible())
            d.raw_model_id_edit.setText('Vendor/Cancelled-Model')
            d.reject()

        QTimer.singleShot(15, _drive_manual_cancel)
        panel.btn_add_manual_model.click()
        self.app.processEvents()
        self.assertEqual(panel.models_table.rowCount(), 0)

        def _drive_manual_accept():
            d = next(w for w in self.app.topLevelWidgets() if isinstance(w, ApiModelDialog) and w.isVisible())
            d.raw_model_id_edit.setText('Vendor/Manual-Exact:v2')
            d.enabled_for_roles_check.setChecked(True)
            d.ctx_prov_combo.setCurrentIndex(d.ctx_prov_combo.findData('user_declared'))
            d.ctx_tokens_spin.setValue(16384)
            d.out_prov_combo.setCurrentIndex(d.out_prov_combo.findData('user_declared'))
            d.out_tokens_spin.setValue(1024)
            d.so_prov_combo.setCurrentIndex(d.so_prov_combo.findData('user_declared'))
            d.so_mode_combo.setCurrentIndex(d.so_mode_combo.findData('json_schema_strict'))
            d.accept()

        QTimer.singleShot(15, _drive_manual_accept)
        panel.btn_add_manual_model.click()
        self.app.processEvents()
        self.assertEqual(panel.models_table.rowCount(), 1)
        self.assertEqual(panel._current_model_entry().raw_model_id, 'Vendor/Manual-Exact:v2')

        # 3. Explicit btn_test_model requires cloud consent first (fail closed), then succeeds with fake transport!
        panel.btn_test_model.click()
        self.app.processEvents()
        self.assertEqual(test_transport.requests, [])
        self.assertIn('izinleri', panel.status_label.text().lower())

        rp.goal_grant.setChecked(True)
        rp.scope_grant.setChecked(True)
        with patch('rehkc_api_provider_panel.confirm_api_connection_test', return_value=False):
            panel.btn_test_model.click()
            self.app.processEvents()
        self.assertEqual(test_transport.requests, [])
        self.assertIn('iptal', panel.status_label.text().lower())

        with patch('rehkc_api_provider_panel.confirm_api_connection_test', return_value=True):
            panel.btn_test_model.click()
            deadline = time.monotonic() + 3.0
            while panel._test_worker is not None and time.monotonic() < deadline:
                self.app.processEvents()
                time.sleep(0.01)
            self.app.processEvents()
        self.assertEqual(len(test_transport.requests), 1)
        self.assertIn('DOĞRULANDI', panel.status_label.text())
        self.assertNotIn(SYNTH_KEY_A1, panel.status_label.text())

        # 4. Global & per-role fallback slots with api_provider + RoleAssignmentsWindow Cancel reverts unapplied edits
        dlg.model.setText('local-gemma')
        rp.set_catalog([_mock_lm_entry('local-gemma')])
        dlg._on_api_provider_registry_changed()
        rp.apply_default()
        rp.enabled_box.setChecked(True)
        api_id = next(eid for eid, e in rp.catalog.items() if e['profile']['provider'] == 'api_provider')
        lm_id = next(eid for eid, e in rp.catalog.items() if e['profile']['provider'] == 'lmstudio')
        # Enable ordered fallback bench + per-role fallback for planner with api_provider
        rp.auto_fallback.setChecked(True)
        rp.fallback_slots[0].setCurrentIndex(rp.fallback_slots[0].findData(api_id))
        rp.role_fallback_preferences['planner'] = [api_id]
        doc = rp.document('b' * 64)
        validated = validate_policy(doc, target='b' * 64)
        self.assertTrue(any(p['provider'] == 'api_provider' for p in validated['profiles'].values()))
        self.assertTrue(validated['fallback']['auto_fallback'])
        self.assertEqual(len(validated['fallback']['profiles']), 1)
        self.assertEqual(len(validated['fallback']['per_role']['planner']), 1)

        # Open RoleAssignmentsWindow, edit planner to api_provider, then click Cancel -> must revert!
        w_rol = dlg.role_assignments_window
        w_rol.show_and_focus()
        self.app.processEvents()
        orig_prov = rp.rows['planner']['provider'].currentData()
        rp.rows['planner']['mode'].setCurrentIndex(rp.rows['planner']['mode'].findData('manual'))
        rp.rows['planner']['provider'].setCurrentIndex(rp.rows['planner']['provider'].findData('api_provider'))
        w_rol.cancel_button.click()
        self.app.processEvents()
        self.assertEqual(rp.rows['planner']['provider'].currentData(), orig_prov)


if __name__ == '__main__':
    unittest.main(verbosity=2)
