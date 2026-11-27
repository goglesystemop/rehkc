"""Offscreen Qt behavioral, layout, geometry, and SSOT tests for the multi-window
AnkaRe Goal-Oriented Static Analysis GUI (`rehkc_workspace_windows`, `rehkc_goal_ui`,
`rehkc_role_panel`, `rea_gui`).

Strictly offline, isolated config/data dirs, fake launchers/catalogs — ZERO network,
ZERO real provider calls, ZERO real CLI login, ZERO writes to user config.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / 'app'
if str(APP) not in sys.path:
    sys.path.insert(0, str(APP))

from PyQt5.QtCore import QRect, Qt, QTimer
from PyQt5.QtWidgets import (
    QApplication,
    QDialog,
    QPushButton,
    QScrollArea,
)

from rea_antigravity_accounts import AntigravityAccountStore, account_sha256
from rea_model_capabilities import enrich_profile
from rea_operations import fingerprint
import rehkc_goal_ui
from rehkc_goal_ui import GoalDialog
import rehkc_role_panel
from rehkc_workspace_windows import (
    AnalysisSettingsWindow,
    LAYOUT_SCHEMA,
    ProviderAccountsWindow,
    RoleAssignmentsWindow,
    WorkspaceGeometryStore,
    clamp_rect_to_available,
)


SYNTH_NORMAL_EMAIL = 'operator.normal.demo@example.invalid'
SYNTH_GOG_EMAIL = 'operator.gog.demo@example.invalid'


def _mock_lm_entry(model: str, base: str = 'http://127.0.0.1:1234', context: int = 16384) -> dict:
    prof = enrich_profile({
        'provider': 'lmstudio',
        'base': base,
        'model': model,
        'context': context,
        'runtime': {'id': model, 'config': {'context_length': context}},
    })
    return {'id': fingerprint(prof), 'label': f'{model} — yüklü (sentetik)', 'profile': prof}


def _mock_ollama_entry(model: str = 'qwen3:8b', base: str = 'http://127.0.0.1:11434') -> dict:
    prof = enrich_profile({
        'provider': 'ollama',
        'base': base,
        'model': model,
        'context': 16384,
        'digest': 'sha256:synth-ollama',
    })
    return {'id': fingerprint(prof), 'label': f'{model} — Ollama (sentetik)', 'profile': prof}


class GuiWorkspaceLayoutTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='ankare-ws-layout-test-')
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

    def _make_dialog(self, **kwargs) -> GoalDialog:
        with patch.object(GoalDialog, '_schedule_startup_catalog_refresh'):
            dlg = GoalDialog(**kwargs)
        self.addCleanup(dlg.close)
        # Swap in isolated Antigravity account store under temp root
        dlg.role_panel.antigravity_account_store = AntigravityAccountStore(self.root / 'ag_accounts')
        dlg.role_panel.reload_antigravity_accounts()
        dlg._sync_workspace_views()
        return dlg

    def test_01_three_independent_windows_single_instance_focus_close_reopen_and_ssot(self):
        """All 3 settings windows are independent top-level resizable/maximizable dialogs with SSOT."""
        dlg = self._make_dialog()
        self.assertIsInstance(dlg.analysis_settings_window, AnalysisSettingsWindow)
        self.assertIsInstance(dlg.role_assignments_window, RoleAssignmentsWindow)
        self.assertIsInstance(dlg.provider_accounts_window, ProviderAccountsWindow)
        self.assertFalse(hasattr(dlg, 'form_scroll'))

        # Verify top-level flags (minimize, maximize, close) on all 4 windows
        for win in (
            dlg,
            dlg.analysis_settings_window,
            dlg.role_assignments_window,
            dlg.provider_accounts_window,
        ):
            flags = win.windowFlags()
            self.assertTrue(bool(flags & Qt.WindowMaximizeButtonHint), win.objectName())
            self.assertTrue(bool(flags & Qt.WindowMinimizeButtonHint), win.objectName())
            self.assertTrue(win.isWindow(), win.objectName())

        # Open each window via main workspace navigation buttons — single instance & visible
        dlg.show()
        dlg.btn_open_analysis_settings.click()
        dlg.btn_open_role_assignments.click()
        dlg.btn_open_provider_accounts.click()
        self.app.processEvents()

        w_set = dlg.analysis_settings_window
        w_rol = dlg.role_assignments_window
        w_prv = dlg.provider_accounts_window
        self.assertTrue(w_set.isVisible())
        self.assertTrue(w_rol.isVisible())
        self.assertTrue(w_prv.isVisible())
        # ProviderAccountsWindow defaults to Tab 0 (Antigravity Hesap ve Oturum)
        self.assertEqual(w_prv.tabs.currentIndex(), 0)
        self.assertIn('Antigravity', w_prv.tabs.tabText(0))

        # Repeated calls reuse the exact same instance (no duplicate dialogs)
        dlg.show_provider_accounts()
        self.assertIs(dlg.provider_accounts_window, w_prv)

        # Closing child windows hides them WITHOUT shutting down RolePanel or dropping signals
        w_rol.close()
        w_prv.close()
        w_set.close()
        self.app.processEvents()
        self.assertFalse(w_rol.isVisible())
        self.assertFalse(w_prv.isVisible())
        self.assertFalse(w_set.isVisible())
        self.assertFalse(dlg.role_panel._closed)

        # Reopen works cleanly and signals still propagate to GoalDialog summary
        dlg.show_analysis_settings()
        dlg.goal_edit.setText('Sentetik PE fonksiyon analiz sorusu')
        self.app.processEvents()
        self.assertIn('Sentetik PE', dlg.summary_goal_label.fullText())

        # SSOT: widgets inside sub-windows are the exact live attributes on GoalDialog & RolePanel
        self.assertTrue(w_set.isAncestorOf(dlg.target_edit))
        self.assertTrue(w_set.isAncestorOf(dlg.goal_edit))
        self.assertTrue(w_set.isAncestorOf(dlg.task_form))
        self.assertTrue(w_set.isAncestorOf(dlg.privilege_panel))
        self.assertTrue(w_rol.isAncestorOf(dlg.role_panel))
        self.assertTrue(w_rol.isAncestorOf(dlg.role_panel.table))
        self.assertTrue(w_rol.isAncestorOf(dlg.engineer_group))
        self.assertTrue(w_prv.isAncestorOf(dlg.role_panel.antigravity_account_combo))
        self.assertTrue(w_prv.isAncestorOf(dlg.role_panel.antigravity_login_button))
        self.assertTrue(w_prv.isAncestorOf(dlg.provider))
        self.assertTrue(w_prv.isAncestorOf(dlg.role_panel.goal_grant))

        # Closing GoalDialog shuts down all child windows and marks RolePanel closed
        dlg.close()
        self.app.processEvents()
        self.assertTrue(dlg.role_panel._closed)

    def test_02_apply_cancel_revert_isolation_and_validation_focus(self):
        """Cancel reverts only that window's edits without clobbering sibling windows; invalid input blocks Apply."""
        dlg = self._make_dialog()
        target = self.root / 'sample.elf'
        target.write_bytes(b'\x7fELF' + b'\x00' * 32)
        dlg.target_edit.setText(str(target))
        dlg.goal_edit.setText('Orijinal hedef amacı')
        dlg.native_dispatch_spin.setValue(2)
        dlg.model.setText('alpha-model')
        dlg.role_panel.set_catalog([_mock_lm_entry('alpha-model'), _mock_lm_entry('beta-model')])
        dlg.role_panel.apply_default()

        # 1. Edit AnalysisSettingsWindow and cancel -> reverts cleanly
        dlg.show_analysis_settings()
        dlg.goal_edit.setText('Geri alınacak geçici amaç')
        dlg.native_dispatch_spin.setValue(4)
        dlg.analysis_settings_window.cancel_button.click()
        self.app.processEvents()
        self.assertEqual(dlg.goal_edit.text(), 'Orijinal hedef amacı')
        self.assertEqual(dlg.native_dispatch_spin.value(), 2)
        self.assertFalse(dlg.analysis_settings_window.isVisible())

        # 2. Validation error on non-existent target blocks Apply & shows error banner
        dlg.show_analysis_settings()
        dlg.target_edit.setText(str(self.root / 'missing_file.exe'))
        self.assertFalse(dlg.analysis_settings_window.apply_changes())
        self.assertTrue(dlg.analysis_settings_window.validation_frame.isVisible())
        self.assertIn('bulunamadı', dlg.analysis_settings_window.validation_label.text())
        self.assertEqual(dlg.analysis_settings_window.tabs.currentIndex(), 0)

        # Fix target -> Apply commits new baseline so later Cancel keeps it
        dlg.target_edit.setText(str(target))
        dlg.goal_edit.setText('Onaylanmış yeni amaç')
        self.assertTrue(dlg.analysis_settings_window.apply_changes())
        dlg.goal_edit.setText('Sonradan vazgeçilen amaç')
        dlg.analysis_settings_window.cancel_button.click()
        self.assertEqual(dlg.goal_edit.text(), 'Onaylanmış yeni amaç')

        # 3. Cross-window non-interference: commit role override in RoleAssignmentsWindow,
        #    then edit & cancel ProviderAccountsWindow -> RoleAssignmentsWindow edit stays intact!
        dlg.show_role_assignments()
        an_row = dlg.role_panel.rows['analyst']
        an_row['mode'].setCurrentIndex(an_row['mode'].findData('manual'))
        an_row['model'].setCurrentIndex(an_row['model'].findText('beta-model'))
        an_row['pin'].setChecked(True)
        dlg.role_panel.enabled_box.setChecked(True)
        self.assertTrue(dlg.role_assignments_window.accept_and_hide())

        dlg.show_provider_accounts()
        dlg.base.setText('http://example.invalid:9999')
        self.assertFalse(dlg.provider_accounts_window.apply_changes())
        self.assertEqual(dlg.provider_accounts_window.tabs.currentIndex(), 1)
        self.assertIn('Geçersiz', dlg.provider_accounts_window.validation_label.text())
        dlg.provider_accounts_window.cancel_button.click()
        self.assertEqual(dlg.base.text(), 'http://127.0.0.1:1234')
        # Analyst manual override from sibling window was NOT touched!
        self.assertEqual(an_row['model'].currentText(), 'beta-model')
        self.assertTrue(an_row['pin'].isChecked())

    def test_03_antigravity_mismatch_verify_official_fake_terminal_and_active_run_lock(self):
        """Antigravity expected vs observed mismatch, fake official terminal launch, and run-active lock."""
        dlg = self._make_dialog()
        store = dlg.role_panel.antigravity_account_store
        e_norm = store.add_account('Normal Sentetik', SYNTH_NORMAL_EMAIL, kind='normal', select=False)
        e_gog = store.add_account('GOG Sentetik', SYNTH_GOG_EMAIL, kind='gog', select=False)
        dlg.role_panel.reload_antigravity_accounts()

        dlg.show_provider_accounts()
        w_prv = dlg.provider_accounts_window
        self.app.processEvents()
        self.assertIn('SEÇİLMEDİ', w_prv.ag_expected_value.fullText())

        # Select Normal while observed CLI is GOG -> unmistakable UYUŞMAZLIK without raw email leak!
        dlg.role_panel._antigravity_state = {
            'status': 'ready',
            'account_status': 'verified',
            'account_verified': True,
            'account_sha256': account_sha256(SYNTH_GOG_EMAIL),
            'account_masked': e_gog['masked_email'],
            'account_match': False,
        }
        dlg.role_panel.select_antigravity_account(e_norm['id'])
        self.app.processEvents()
        self.assertIn('UYUŞMAZLIK', w_prv.ag_status_badge.text())
        self.assertIn('UYUŞMAZLIK', dlg.summary_antigravity_label.fullText())
        self.assertNotIn(SYNTH_NORMAL_EMAIL, w_prv.ag_expected_value.fullText())
        self.assertNotIn(SYNTH_GOG_EMAIL, w_prv.ag_observed_value.fullText())
        self.assertNotIn(SYNTH_NORMAL_EMAIL, dlg.role_panel.antigravity_session_label.text())

        # Switch observed CLI to Normal -> EŞLEŞTİ
        dlg.role_panel._antigravity_state['account_sha256'] = account_sha256(SYNTH_NORMAL_EMAIL)
        dlg.role_panel._antigravity_state['account_masked'] = e_norm['masked_email']
        dlg.role_panel._sync_antigravity_state_match()
        dlg.role_panel._update_antigravity_session_label()
        dlg._sync_workspace_views()
        self.assertIn('EŞLEŞTİ', w_prv.ag_status_badge.text())
        self.assertIn('EŞLEŞTİ', dlg.summary_antigravity_label.fullText())

        # Official agy terminal launch via fake launcher -> sets reprobe_required fail-closed
        launched_cmds = []

        def _fake_launcher(cmd, env):
            launched_cmds.append(list(cmd))
            return {
                'launched': True,
                'launch_state': 'launched_unverified',
                'window_verified': False,
                'verified': False,
                'requires_reprobe': True,
                'reason': 'Sahte terminal başlatıldı (pencere doğrulanmadı; yeniden doğrulama gerekli).',
            }

        fake_agy = self.root / 'fake_agy'
        fake_agy.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
        fake_agy.chmod(0o755)
        dlg.role_panel._antigravity_login_launcher = _fake_launcher
        dlg.role_panel._antigravity_login_kwargs = {
            'agy_path': fake_agy,
            'sandbox_dir': self.root / 'ag_sandbox',
            'workdir_base': self.root / 'ag_work',
        }
        dlg.role_panel._antigravity_login_timeout_ms = 3000

        def _drive_login_modal():
            modal = next(
                (w for w in self.app.topLevelWidgets()
                 if isinstance(w, QDialog) and w.isVisible() and 'Resmi Antigravity CLI' in w.windowTitle()),
                None,
            )
            if modal is None:
                QTimer.singleShot(20, _drive_login_modal)
                return
            btn = next(b for b in modal.findChildren(QPushButton) if 'terminalini aç' in b.text())
            close_b = next(b for b in modal.findChildren(QPushButton) if b.text() == 'Kapat')
            btn.click()

            def _wait_settled(tries=0):
                st = dlg.role_panel.antigravity_state() or {}
                if st.get('launch_state') == 'launched_unverified' or tries > 80:
                    close_b.click()
                else:
                    QTimer.singleShot(20, lambda: _wait_settled(tries + 1))

            QTimer.singleShot(20, _wait_settled)

        QTimer.singleShot(25, _drive_login_modal)
        outcome = dlg.role_panel.open_antigravity_official_login_dialog()
        if dlg.role_panel._antigravity_login_worker is not None:
            dlg.role_panel._antigravity_login_worker.wait(3000)
        self.assertEqual(outcome.get('launch_state'), 'launched_unverified')
        self.assertEqual(len(launched_cmds), 1)
        self.assertEqual(dlg.role_panel.antigravity_state().get('status'), 'reprobe_required')
        self.assertIn('YENİDEN DOĞRULAMA', w_prv.ag_status_badge.text())

        # Active run / pinned record lock disables all editing & refuses account changes!
        dlg.job_dir = self.root / 'pinned_job'
        dlg._controls()
        self.app.processEvents()
        for win in (dlg.analysis_settings_window, dlg.role_assignments_window, dlg.provider_accounts_window):
            self.assertFalse(win.lock_banner.isHidden(), win.objectName())
            self.assertFalse(win.apply_button.isEnabled(), win.objectName())
            self.assertEqual(win.cancel_button.text(), 'Kapat', win.objectName())
        self.assertTrue(w_prv.lock_banner.isVisible())
        self.assertFalse(dlg.role_panel.antigravity_account_combo.isEnabled())
        self.assertFalse(dlg.role_panel.antigravity_login_button.isEnabled())
        with self.assertRaises(ValueError):
            dlg.role_panel.select_antigravity_account(e_gog['id'])

    def test_04_geometry_persistence_screen_clamping_and_reset(self):
        """Window geometry persists in isolated config dir, clamps on small screens, and resets cleanly."""
        store = WorkspaceGeometryStore()
        self.assertTrue(store.path.is_relative_to(self.cfg))

        # Clamping off-screen / oversized coordinates on 1280x720 and 1024x768
        for avail_w, avail_h in ((1920, 1080), (1280, 720), (1024, 768), (2560, 1440)):
            avail = QRect(0, 0, avail_w, avail_h)
            oversized = QRect(3200, 2200, 2400, 1500)
            clamped = clamp_rect_to_available(oversized, avail, min_w=720, min_h=500)
            self.assertGreaterEqual(clamped.left(), avail.left())
            self.assertGreaterEqual(clamped.top(), avail.top())
            self.assertLessEqual(clamped.right(), avail.right())
            self.assertLessEqual(clamped.bottom(), avail.bottom())
            self.assertLessEqual(clamped.width(), avail_w)
            self.assertLessEqual(clamped.height(), avail_h)

        # Persist custom geometry and verify reload in a new GoalDialog
        dlg1 = self._make_dialog()
        dlg1.show()
        dlg1.resize(1120, 740)
        dlg1.show_provider_accounts()
        dlg1.provider_accounts_window.resize(910, 650)
        self.app.processEvents()
        dlg1.close()

        saved_json = json.loads(store.path.read_text(encoding='utf-8'))
        self.assertEqual(saved_json['schema'], LAYOUT_SCHEMA)
        self.assertIn('goal_workspace', saved_json['windows'])
        self.assertIn('provider_accounts', saved_json['windows'])

        # Reset clears saved overrides
        dlg2 = self._make_dialog()
        dlg2.reset_workspace_layout()
        reset_json = json.loads(store.path.read_text(encoding='utf-8'))
        self.assertEqual(reset_json['windows'], {})

    def test_05_offscreen_layout_geometry_no_clipping_and_no_horizontal_form_scroll(self):
        """Real offscreen Qt render geometry assertions across 1920x1080, 1280x720, and 1024x768 sizes."""
        dlg = self._make_dialog()
        dlg.role_panel.set_catalog([_mock_lm_entry('gemma-4-12b-local'), _mock_ollama_entry('qwen3:8b')])
        dlg.role_panel.enabled_box.setChecked(True)
        dlg.target_edit.setText('/synthetic/path/very_long_directory_name/subproject/sample_pe_binary.exe')
        dlg.goal_edit.setText('Hedef PE ikilisindeki doğrulama akışını ve dönüş değerlerini statik kanıtlarla incele.')

        for label, (w_main, h_main), (w_sub, h_sub) in (
            ('1920x1080', (1360, 860), (1040, 740)),
            ('1280x720', (1240, 680), (960, 640)),
            ('1024x768', (980, 700), (880, 640)),
        ):
            dlg.resize(w_main, h_main)
            dlg.show()
            self.app.processEvents()

            # Main workspace navigation buttons and primary controls must be visible and inside window bounds
            for btn in (
                dlg.btn_open_analysis_settings,
                dlg.btn_open_role_assignments,
                dlg.btn_open_provider_accounts,
                dlg.start_button,
                dlg.open_button,
                dlg.new_button,
                dlg.close_button,
            ):
                self.assertTrue(btn.isVisible(), f'{label}: {btn.text()} hidden')
                self.assertGreaterEqual(btn.height(), 24, f'{label}: {btn.text()} too short')
                self.assertGreaterEqual(btn.width(), 50, f'{label}: {btn.text()} too narrow')
                top_left = btn.mapTo(dlg, btn.rect().topLeft())
                bot_right = btn.mapTo(dlg, btn.rect().bottomRight())
                self.assertGreaterEqual(top_left.x(), 0, f'{label}: {btn.text()} left clipped')
                self.assertLessEqual(bot_right.x(), dlg.width(), f'{label}: {btn.text()} right clipped')
                self.assertLessEqual(bot_right.y(), dlg.height(), f'{label}: {btn.text()} bottom clipped')

            # Workspace splitter (role monitor + evidence tabs) must get generous vertical space (>= 45% height)
            self.assertGreaterEqual(
                dlg.workspace_splitter.height(),
                int(dlg.height() * 0.45),
                f'{label}: workspace splitter squeezed ({dlg.workspace_splitter.height()}/{dlg.height()})',
            )
            # Offscreen render succeeds cleanly
            pix = dlg.grab()
            self.assertFalse(pix.isNull(), f'{label}: main grab null')

            # Check all 3 settings windows across every tab: no horizontal scrollbars, footer buttons visible & inside bounds
            for win in (
                dlg.analysis_settings_window,
                dlg.role_assignments_window,
                dlg.provider_accounts_window,
            ):
                win.show_and_focus()
                win.resize(w_sub, h_sub)
                self.app.processEvents()
                for t_idx in range(win.tabs.count()):
                    win.tabs.setCurrentIndex(t_idx)
                    self.app.processEvents()
                    page = win.tabs.widget(t_idx)
                    if isinstance(page, QScrollArea):
                        self.assertEqual(
                            page.horizontalScrollBarPolicy(),
                            Qt.ScrollBarAlwaysOff,
                            f'{label} {win.objectName()} tab {t_idx} horizontal scrollbar enabled',
                        )
                        inner = page.widget()
                        if inner is not None:
                            self.assertLessEqual(
                                inner.width(),
                                page.viewport().width() + 6,
                                f'{label} {win.objectName()} tab {t_idx} inner overflow {inner.width()} > {page.viewport().width()}',
                            )
                for fbtn in (win.apply_button, win.ok_button, win.cancel_button):
                    if fbtn.isVisible():
                        self.assertGreaterEqual(fbtn.height(), 24)
                        br = fbtn.mapTo(win, fbtn.rect().bottomRight())
                        self.assertLessEqual(br.x(), win.width(), f'{label} {win.objectName()} {fbtn.text()} x clipped')
                        self.assertLessEqual(br.y(), win.height(), f'{label} {win.objectName()} {fbtn.text()} y clipped')
                wpix = win.grab()
                self.assertFalse(wpix.isNull(), f'{label} {win.objectName()} grab null')
                win.hide()

    def test_06_main_window_context_separation_and_extension_hooks(self):
        """Main window keeps 3 chat providers, adds Otonom analiz direct window menus, and extension hooks stay hidden until used."""
        import rea_gui

        with patch.object(rea_gui, 'CONFIG_DIR', str(self.cfg)), \
             patch.object(rea_gui, 'CONFIG_FILE', str(self.cfg / 'gui_settings.json')), \
             patch.object(rea_gui.ReaMainWindow, '_refresh_models'), \
             patch.object(rea_gui.ReaMainWindow, '_refresh_command_catalog'), \
             patch.object(rea_gui.ReaMainWindow, '_poll_model_memory'):
            win = rea_gui.ReaMainWindow()
            win.autosave_timer.stop()
            win.memory_timer.stop()
            self.addCleanup(win.close)

            # Chat provider dropdown stays strictly lmstudio/ollama/chatgpt with clear context tooltip
            providers = [win.combo_provider.itemData(i) for i in range(win.combo_provider.count())]
            self.assertEqual(providers, ['lmstudio', 'ollama', 'chatgpt'])
            self.assertIn('Antigravity', win.combo_provider.toolTip())

            # Otonom analiz menu directly exposes all 3 top-level windows
            otonom_menu = next(a.menu() for a in win.menuBar().actions() if a.text() == 'Otonom analiz')
            obj_names = {a.objectName(): a for a in otonom_menu.actions() if a.objectName()}
            for expected_name in (
                'goal_analysis',
                'goal_analysis_settings',
                'goal_role_assignments',
                'goal_provider_accounts',
                'model_evaluation',
                'lab_connections',
            ):
                self.assertIn(expected_name, obj_names)

            with patch.object(GoalDialog, '_schedule_startup_catalog_refresh'):
                obj_names['goal_provider_accounts'].trigger()
                self.app.processEvents()
            self.assertIsNotNone(win.goal_dialog)
            self.addCleanup(win.goal_dialog.close)
            self.assertTrue(win.goal_dialog.provider_accounts_window.isVisible())

            # Extension hooks are hidden by default (zero fake UI) and activate only when registered
            w_prv = win.goal_dialog.provider_accounts_window
            w_rol = win.goal_dialog.role_assignments_window
            self.assertFalse(w_prv.dynamic_provider_extension_host.isVisible())
            self.assertFalse(w_rol.role_presets_extension_host.isVisible())


if __name__ == '__main__':
    unittest.main(verbosity=2)
