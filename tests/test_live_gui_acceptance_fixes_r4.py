"""Offline regressions for the menu-owned GoalDialog lifecycle (LIVE-R4-01)."""
import copy
import os
from pathlib import Path
import sys
import threading
import time
import unittest
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))

from PyQt5.QtCore import QTimer, Qt
from PyQt5.QtTest import QTest
from PyQt5.QtWidgets import QAction, QDialogButtonBox, QMainWindow, QPlainTextEdit

import test_live_gui_acceptance_fixes_r2 as r2
from rea_api_provider_registry import ModelCapabilities, ModelPricing
from rea_api_provider_runtime import ApiProviderRuntimeContext, api_provider_runtime_scope
from rea_role_policy import ACTIVE_STATIC_ROLES, OPTIONAL_LEGACY_ROLES
from rehkc_goal_ui import GoalDialog, install_goal_action


class LiveGuiAcceptanceFixesR4Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        r2.LiveGuiAcceptanceFixesR2Tests.setUpClass()
        cls.app = r2.LiveGuiAcceptanceFixesR2Tests.app

    def setUp(self):
        self.fixture = r2.LiveGuiAcceptanceFixesR2Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.addCleanup(self.fixture.tearDown)
        self.registry = self.fixture._make_registry()
        self.transport = r2._WireCaptureTransport(default_model='fixture/Enabled')
        self.instance, _ = self.registry.create_provider_instance(
            display_name='R4 fixture', base_url='https://r4.example.invalid/v1',
        )
        self.account, _ = self.registry.create_account(
            instance_id=self.instance.instance_id, display_label='Synthetic', raw_secret=r2.SYNTH_R2_KEY,
        )
        self.entries = {}
        for enabled in (True, False):
            entry, _ = self.registry.add_manual_model(
                instance_id=self.instance.instance_id, account_id=self.account.account_id,
                raw_model_id='fixture/Enabled' if enabled else 'fixture/Disabled',
                enabled_for_roles=enabled,
                capabilities=ModelCapabilities(
                    context_window_tokens=1048576, context_window_provenance='user_declared',
                    max_output_tokens=131072, max_output_provenance='user_declared',
                    structured_output_mode='json_schema_strict',
                    structured_output_provenance='user_declared',
                ),
                pricing=ModelPricing(
                    pricing_provenance='user_declared', input_per_million_micros=120_000,
                    output_per_million_micros=500_000,
                ),
            )
            self.entries[enabled] = entry
        self.runtime = ApiProviderRuntimeContext(
            registries={self.registry.directory: self.registry}, transport=self.transport, receipt_v2=True,
        )
        self.forbid_local_model_calls = self.enterContext(patch(
            'rea_model_adapter.LocalModelAdapter.request',
            side_effect=AssertionError('R4 must not contact a local model service'),
        ))
        self.main = QMainWindow()
        self.main.settings = {'provider': 'ollama'}
        install_goal_action(self.main)
        self.workspace = self.configure_main(self.main)
        self.role = self.workspace.role_panel
        self.api = self.workspace.provider_accounts_window.api_provider_panel

    def configure_main(self, main):
        main.show()
        self.open_from_menu('goal_analysis', main)
        dlg = main.goal_dialog
        self.addCleanup(self.close_main, main)
        panel = dlg.provider_accounts_window.api_provider_panel
        panel.set_registry_overrides(registry=self.registry, transport=self.transport)
        dlg.role_panel.set_api_provider_registry(registry=self.registry)
        dlg._on_api_provider_registry_changed()
        # Commit transfer settings via their owning window.
        self.open_from_menu('goal_provider_accounts', main)
        role = dlg.role_panel
        role.goal_grant.setChecked(True)
        role.scope_grant.setChecked(True)
        role.excerpt_grant.setChecked(False)
        dlg.provider_accounts_window.ok_button.click()
        self.assertFalse(dlg.provider_accounts_window.isVisible())

        self.open_from_menu('goal_role_assignments', main)
        role.enabled_box.setChecked(True)
        for name in ACTIVE_STATIC_ROLES:
            row = role.rows[name]
            row['mode'].setCurrentIndex(row['mode'].findData('manual'))
            row['provider'].setCurrentIndex(row['provider'].findData('api_provider'))
            row['model'].setCurrentIndex(0)
        dlg.role_assignments_window.apply_button.click()
        dlg.role_assignments_window.ok_button.click()
        self.assertFalse(dlg.role_assignments_window.isVisible())
        for name in ACTIVE_STATIC_ROLES:
            key = role.rows[name]['model'].currentData()
            self.assertEqual(role.catalog[key]['profile']['model'], 'fixture/Enabled')
        return dlg

    def close_main(self, main):
        dlg = main.goal_dialog
        if dlg is not None:
            self.assertTrue(dlg.shutdown())
        main.close()
        main.deleteLater()
        self.app.processEvents()

    def open_from_menu(self, name, main=None):
        main = self.main if main is None else main
        action = main.findChild(QAction, name)
        self.assertIsNotNone(action)
        action.trigger()
        self.app.processEvents()

    def until(self, predicate):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            self.app.processEvents()
            if predicate():
                return
            QTest.qWait(10)
        self.fail('Timed out waiting for the Qt condition')

    def confirm(self, button, answer=None, *, while_open=None):
        seen = []
        errors = []

        def handle_modal():
            modal = self.app.activeModalWidget()
            if modal is None:
                return
            try:
                box = modal.findChild(QDialogButtonBox)
                seen.append((modal.objectName(), modal.findChild(QPlainTextEdit).toPlainText(),
                             box.button(QDialogButtonBox.No).isDefault()))
                if while_open is not None:
                    while_open(modal, box)
                else:
                    box.button(answer).click()
            except Exception as exc:
                errors.append(exc)
                modal.reject()

        QTimer.singleShot(0, handle_modal)
        with api_provider_runtime_scope(self.runtime):
            button.click()
        self.app.processEvents()
        self.assertFalse(errors, errors)
        self.assertEqual(len(seen), 1, seen)
        name, label, default_no = seen[0]
        self.assertEqual(name, 'api_connection_test_confirmation')
        self.assertTrue(default_no)
        self.assertIn('256 token', label)
        self.assertIn('max_calls=1', label)
        self.assertNotIn(r2.SYNTH_R2_KEY, label)
        return label

    def select_model(self, enabled):
        for idx in range(self.api.models_table.rowCount()):
            if self.api.models_table.item(idx, 0).data(Qt.UserRole) == self.entries[enabled].catalog_entry_id:
                self.api.models_table.selectRow(idx)
                self.assertEqual(self.api._current_model_entry().enabled_for_roles, enabled)
                return
        self.fail('Synthetic API model was missing from the table')

    def pending_transport(self):
        started = threading.Event()
        release = threading.Event()
        send = self.transport.request
        self.addCleanup(release.set)

        def request(**kwargs):
            started.set()
            if not release.wait(5):
                raise TimeoutError('Synthetic request gate was never released')
            kwargs['check']()
            return send(**kwargs)

        return started, release, request

    def test_menu_reopens_every_managed_window_and_keeps_committed_state(self):
        dlg = self.workspace
        settings = dlg.analysis_settings_window
        roles = dlg.role_assignments_window
        providers = dlg.provider_accounts_window
        dlg.goal_edit.setText('R4 synthetic goal')
        dlg.target_edit.setText(str(self.fixture.root / 'synthetic-target.elf'))
        saved = roles.capture_snapshot()
        registry = self.registry.load_snapshot()
        dlg.move(23, 29)
        geometry = dlg.geometry()
        for close_kind, entry, visible_window in (
            ('button', 'goal_role_assignments', roles),
            ('window', 'goal_provider_accounts', providers),
            ('escape', 'goal_analysis_settings', settings),
            ('window', 'goal_analysis', dlg),
        ):
            with self.subTest(close=close_kind, reopen=entry):
                if close_kind == 'button':
                    self.open_from_menu('goal_role_assignments')
                    self.role.rows['planner']['calls'].setValue(9)
                    dlg.show_workspace_warnings()
                    dlg.close_button.click()
                elif close_kind == 'escape':
                    dlg.show_workspace_warnings()
                    QTest.keyClick(dlg, Qt.Key_Escape)
                else:
                    self.assertTrue(dlg.close())
                self.app.processEvents()
                self.assertFalse(dlg.isVisible())
                for window in (settings, roles, providers, dlg.warnings_dialog):
                    self.assertFalse(window.isVisible())
                    self.assertFalse(window._allow_real_close)
                self.assertFalse(self.role._closed or self.api._closed)
                self.assertFalse(dlg._startup_refresh_timer.isActive())
                self.open_from_menu(entry)
                self.assertIs(dlg, self.main.goal_dialog)
                self.assertTrue(visible_window.isVisible())
                self.assertEqual(dlg.geometry(), geometry)
                self.assertEqual(roles.capture_snapshot(), saved)
                self.assertEqual(dlg.goal_edit.text(), 'R4 synthetic goal')
                self.assertTrue(dlg.target_edit.text().endswith('synthetic-target.elf'))
                self.assertEqual(self.registry.load_snapshot(), registry)
        self.assertTrue(self.role.goal_grant.isChecked() and self.role.scope_grant.isChecked())
        self.assertFalse(self.role.excerpt_grant.isChecked())
        self.assertTrue(self.role.enabled_box.isChecked())
        self.assertTrue(all(self.role.rows[name]['model'].currentData() is None for name in OPTIONAL_LEGACY_ROLES))
        self.assertEqual(self.transport.requests, [])
        self.forbid_local_model_calls.assert_not_called()

    def test_reopened_role_and_provider_probes_and_discovery_require_explicit_action(self):
        self.workspace.close()
        self.open_from_menu('goal_role_assignments')
        self.confirm(self.role.test_models_button, QDialogButtonBox.No)
        self.assertIn('0 harici', self.role.notice.text())
        self.assertEqual(self.transport.requests, [])
        self.confirm(self.role.test_models_button, QDialogButtonBox.Yes)
        self.until(lambda: bool(self.role.last_connection_tests) and not self.role.pending_workers())
        self.assertEqual(len(self.role.last_connection_tests), 1)
        self.assertTrue(self.role.last_connection_tests[0]['ok'])
        self.assertEqual(len(self.transport.requests), 1)
        self.workspace.close()
        self.open_from_menu('goal_provider_accounts')
        for enabled in (True, False):
            self.select_model(enabled)
            self.confirm(self.api.btn_test_model, QDialogButtonBox.No)
            previous = len(self.transport.requests)
            self.confirm(self.api.btn_test_model, QDialogButtonBox.Yes)
            self.until(lambda: self.api._test_worker is None)
            self.assertEqual(len(self.transport.requests), previous + 1)
            self.assertTrue(self.api._last_test_result['ok'])
            self.assertEqual(self.api._last_test_result['enabled_for_roles_before'], enabled)
            self.assertIn('DOĞRULANDI', self.api.status_label.text())
        self.assertEqual([x['body']['max_tokens'] for x in self.transport.requests], [256, 256, 256])
        snapshot = self.registry.load_snapshot()
        for enabled, entry in self.entries.items():
            unchanged = snapshot.get_catalog_entry(entry.catalog_entry_id)
            self.assertEqual(unchanged.enabled_for_roles, enabled)
            self.assertEqual(unchanged.capabilities.max_output_tokens, 131072)
        self.transport.responses.append({'data': [{'id': 'fixture/Discovered'}]})
        changes = []
        self.api.registryChanged.connect(lambda: changes.append(self.api._snapshot.revision))
        self.api.btn_discover_models.click()
        self.until(lambda: self.api._discovery_worker is None)
        self.assertEqual(changes, [snapshot.revision + 1])
        self.assertEqual([x['method'] for x in self.transport.requests], ['POST', 'POST', 'POST', 'GET'])
        self.assertIn('tamamlandı', self.api.status_label.text())
        self.forbid_local_model_calls.assert_not_called()

    def test_closing_the_workspace_rejects_an_open_confirmation(self):
        for entry, panel in (
            ('goal_role_assignments', self.role.test_models_button),
            ('goal_provider_accounts', self.api.btn_test_model),
        ):
            with self.subTest(entry=entry):
                self.open_from_menu(entry)
                self.confirm(panel, while_open=lambda _modal, _box: self.workspace.close())
                self.assertFalse(self.workspace.isVisible())
                self.assertIsNone(self.app.activeModalWidget())
        self.assertEqual(self.transport.requests, [])

    def test_pending_api_and_role_tests_are_fenced_across_reopen(self):
        for role_test in (False, True):
            with self.subTest(role_test=role_test):
                self.open_from_menu('goal_role_assignments' if role_test else 'goal_provider_accounts')
                started, release, request = self.pending_transport()
                with patch.object(self.transport, 'request', side_effect=request) as capture:
                    # The gate invokes the worker's cancellation check before any fake send.
                    self.confirm(self.role.test_models_button if role_test else self.api.btn_test_model,
                                 QDialogButtonBox.Yes)
                    self.assertTrue(started.wait(3))
                    worker = self.role.worker if role_test else self.api._test_worker
                    self.assertTrue(self.workspace.close())
                    self.open_from_menu('goal_role_assignments' if role_test else 'goal_provider_accounts')
                    note = self.role.notice.text() if role_test else self.api.status_label.text()
                    release.set()
                    self.until(lambda: not worker.isRunning() and not self.api.pending_workers())
                    self.app.processEvents()
                    if role_test:
                        worker.result.emit([{'slot': 'stale', 'ok': True}])
                    else:
                        worker.completed.emit(worker.generation, {'ok': True, 'model': 'stale'})
                    self.app.processEvents()
                    self.assertEqual(capture.call_count, 1)
                    self.assertEqual(note, self.role.notice.text() if role_test else self.api.status_label.text())
                    self.assertFalse(self.role.last_connection_tests)
                    self.assertIsNone(self.api._last_test_result)
        self.assertEqual(self.transport.requests, [])

    def test_discovery_cancel_at_registry_commit_keeps_last_good_snapshot(self):
        self.open_from_menu('goal_provider_accounts')
        # Hold success and error commits at the actual atomic replacement boundary.
        for response in ({'data': [{'id': 'fixture/Late'}]}, {'malformed_response': []}):
            with self.subTest(response=response):
                started = threading.Event()
                release = threading.Event()
                self.addCleanup(release.set)

                def hold_replace(hook, *_paths):
                    if hook != 'before_temp_replace':
                        return
                    started.set()
                    if not release.wait(5):
                        raise TimeoutError('Synthetic revision gate was never released')

                before = self.registry.load_snapshot()
                self.transport.responses.append(response)
                with patch.object(self.registry, '_invoke_optional_hook', side_effect=hold_replace):
                    self.api.btn_discover_models.click()
                    self.assertTrue(started.wait(3))
                    self.assertTrue(self.workspace.close())
                    # Do not reopen until the test releases the held registry lock.
                    release.set()
                    self.until(lambda: self.api._discovery_worker is None)
                self.open_from_menu('goal_provider_accounts')
                self.assertEqual(self.registry.load_snapshot(), before)
        self.assertEqual([r['method'] for r in self.transport.requests], ['GET', 'GET'])

    def test_pending_discovery_reopens_before_the_cancelled_worker_returns(self):
        self.open_from_menu('goal_provider_accounts')
        before = self.registry.load_snapshot()
        changes = []
        self.api.registryChanged.connect(lambda: changes.append(self.api._snapshot.revision))
        started, release, request = self.pending_transport()
        with patch.object(self.transport, 'request', side_effect=request) as capture:
            self.api.btn_discover_models.click()
            self.assertTrue(started.wait(3))
            worker = self.api._discovery_worker
            self.assertTrue(self.workspace.close())
            self.open_from_menu('goal_provider_accounts')
            self.assertFalse(self.api.btn_discover_models.isEnabled())
            release.set()
            self.until(lambda: self.api._discovery_worker is None)
            worker.completed.emit(worker.generation, {'ok': True, 'observed_count': 2})
            self.app.processEvents()
            self.assertEqual(capture.call_count, 1)
        self.assertTrue(self.api.btn_discover_models.isEnabled())
        self.assertEqual(changes, [])
        self.assertEqual(self.transport.requests, [])
        self.assertEqual(self.registry.load_snapshot(), before)

    def test_local_and_antigravity_catalogue_late_results_are_fenced(self):
        for method, source in (
            ('refresh', 'rehkc_role_panel.local_catalog'),
            ('refresh_ollama', 'rehkc_role_panel.ollama_catalog'),
            ('refresh_antigravity', 'rea_antigravity_adapter.probe_health'),
        ):
            with self.subTest(method=method):
                self.open_from_menu('goal_role_assignments')
                started = threading.Event()
                release = threading.Event()
                self.addCleanup(release.set)

                def late_catalogue(*args, **kwargs):
                    started.set()
                    release.wait(5)
                    if method == 'refresh_antigravity':
                        return {'status': 'auth_required'}
                    return []

                if method == 'refresh':
                    self.workspace.provider.setCurrentText('lmstudio')
                    self.workspace._startup_refresh_timer.stop()
                catalog = copy.deepcopy(self.role.catalog)
                ag_state = self.role.antigravity_state()
                with patch(source, side_effect=late_catalogue):
                    getattr(self.role, method)()
                    self.assertTrue(started.wait(3))
                    self.assertTrue(self.workspace.close())
                    self.open_from_menu('goal_role_assignments')
                    note = self.role.notice.text()
                    release.set()
                    self.until(lambda: not self.role.pending_workers())
                    self.app.processEvents()
                self.assertEqual(self.role.catalog, catalog)
                self.assertEqual(self.role.antigravity_state(), ag_state)
                self.assertEqual(self.role.notice.text(), note)
        self.forbid_local_model_calls.assert_not_called()

    def test_shutdown_waits_for_a_cancelled_worker_before_disposal(self):
        self.open_from_menu('goal_provider_accounts')
        started, release, request = self.pending_transport()
        with patch.object(self.transport, 'request', side_effect=request):
            self.api.btn_discover_models.click()
            self.assertTrue(started.wait(3))
            worker = self.api._discovery_worker
            self.assertFalse(self.workspace.shutdown(wait_ms=0))
            self.assertTrue(worker.cancel_event.is_set())
            self.assertTrue(worker.isRunning())
            self.assertFalse(self.workspace._disposed or self.api._closed)
            self.assertTrue(self.workspace.isVisible())
            release.set()
            self.until(lambda: self.api._discovery_worker is None)
            self.assertTrue(self.workspace.shutdown())
            self.assertFalse(worker.isRunning())
        self.assertTrue(self.workspace._disposed and self.api._closed and self.role._closed)
        self.assertFalse(self.workspace.isVisible())
        self.assertFalse(self.api.btn_discover_models.isEnabled())
        self.assertEqual(self.transport.requests, [])

    def test_active_analysis_close_pauses_and_actual_main_exit_disposes(self):
        import rea_gui

        with patch.object(rea_gui, 'CONFIG_DIR', str(self.fixture.cfg)), \
             patch.object(rea_gui, 'CONFIG_FILE', str(self.fixture.cfg / 'gui_settings.json')), \
             patch.object(rea_gui.ReaMainWindow, '_refresh_models'), \
             patch.object(rea_gui.ReaMainWindow, '_refresh_command_catalog'), \
             patch.object(rea_gui.ReaMainWindow, '_poll_model_memory'):
            main = rea_gui.ReaMainWindow()
            main.autosave_timer.stop()
            main.memory_timer.stop()
            with patch.object(GoalDialog, '_schedule_startup_catalog_refresh'):
                dlg = self.configure_main(main)
        manager = dlg.privilege_panel._open_manager_for_path(self.fixture.root / 'audit.sqlite')
        with patch.object(manager, 'revoke_all_for_run', wraps=manager.revoke_all_for_run) as revoke, \
             patch.object(manager, 'close', wraps=manager.close) as close:
            dlg.privilege_panel._run_id = 'r4-fixture'
            # Use a private, inert child and exercise the real QProcess pause path.
            dlg.process.start(sys.executable, ['-c', 'import time; time.sleep(30)'])
            self.assertTrue(dlg.process.waitForStarted(3000))
            self.assertFalse(dlg.close())
            self.assertTrue(dlg._stopping)
            self.assertTrue(dlg.isVisible())
            self.assertFalse(dlg._workspace_suspended or dlg._disposed)
            revoke.assert_not_called()
            self.until(lambda: not dlg.is_running)
            self.assertTrue(dlg.close())
            self.assertIs(dlg.privilege_panel.manager, manager)
            self.assertEqual(revoke.call_count, 1)
            self.open_from_menu('goal_analysis', main)
            revoke.assert_called_once_with('r4-fixture', reason='gui_closed', actor='system')
            close.assert_not_called()
            self.assertTrue(main.close())
            self.assertTrue(dlg._disposed)
            self.assertIsNone(dlg.privilege_panel.manager)
            self.assertFalse(dlg.isVisible())
            self.assertTrue(dlg.role_panel._closed and dlg.provider_accounts_window.api_provider_panel._closed)
            self.assertTrue(all(w._allow_real_close and not w.isVisible() for w in dlg._managed_workspace_windows()))
            dlg._on_application_quit()
            close.assert_called_once()
        self.assertTrue((self.fixture.root / 'audit.sqlite').is_file())
        self.assertEqual(self.transport.requests, [])
        self.forbid_local_model_calls.assert_not_called()
