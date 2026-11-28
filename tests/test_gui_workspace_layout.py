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
    QStyle,
    QStyleOptionSpinBox,
    QWidget,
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


def _mock_ag_entry(model: str = 'gemini-3-pro-high') -> dict:
    prof = enrich_profile({
        'provider': 'antigravity',
        'model': model,
        'context': 32768,
        'thinking_level': 'high',
        'bridge_sha256': 'a' * 64,
        'bridge_path': '/synthetic/antigravity_bridge.py',
        'bridge_version': '5.0.0',
    })
    return {'id': fingerprint(prof), 'label': f'{model} — Antigravity (sentetik)', 'profile': prof}


def _find_sibling_overlaps(parent: QWidget, window: QWidget) -> list[dict]:
    """Recursively detect any visible direct sibling widgets whose mapped rectangles intersect."""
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

    def test_07_aud_r1_01_monitor_table_zero_overlap_and_all_roles_accessible_across_resolutions(self):
        """AUD-GUI-R1-01: role_monitor_table never overlaps role_detail_label; all 4 roles are visible or scrollable."""
        dlg = self._make_dialog()
        gs = WorkspaceGeometryStore()
        for scr_name, avail, expect_all_visible in (
            ('2560x1440', QRect(0, 0, 2560, 1440), True),
            ('1920x1080', QRect(0, 0, 1920, 1080), True),
            ('1536x864_hidpi125', QRect(0, 0, 1536, 864), True),
            ('1280x720', QRect(0, 0, 1280, 720), True),
            ('1024x768', QRect(0, 0, 1024, 768), True),
            ('960x540_hidpi200', QRect(0, 0, 960, 540), False),
        ):
            clamped = gs.apply_to_widget('goal_workspace', dlg, force_default=True, available=avail)
            dlg.resize(clamped.width(), clamped.height())
            dlg.show()
            self.app.processEvents()
            overlaps = _find_sibling_overlaps(dlg, dlg)
            self.assertEqual(overlaps, [], f'{scr_name}: unexpected sibling overlaps {overlaps}')
            tbl = dlg.role_monitor_table
            vp = tbl.viewport()
            row3_y = tbl.rowViewportPosition(3)
            row3_h = tbl.rowHeight(3)
            row3_visible = (row3_y >= 0) and (row3_y + row3_h <= vp.height())
            vscroll_active = tbl.verticalScrollBar().isVisible() and tbl.verticalScrollBar().maximum() > 0
            if expect_all_visible:
                self.assertTrue(row3_visible, f'{scr_name}: 4th role row (critic) not fully visible')
            else:
                self.assertTrue(
                    row3_visible or vscroll_active,
                    f'{scr_name}: 4th role row neither visible nor vertically scrollable',
                )
            self.assertEqual(tbl.horizontalScrollBar().maximum(), 0, f'{scr_name}: monitor table hscroll active')

    def test_08_aud_r1_02_x_close_escape_and_cancel_consistency_and_snapshot_integrity(self):
        """AUD-GUI-R1-02: [X] closeEvent, Escape reject(), and Cancel consistently revert unapplied/rejected edits."""
        dlg = self._make_dialog()
        dlg.base.setText('http://127.0.0.1:1234')
        dlg.goal_edit.setText('Temiz başlangıç amacı')
        dlg.role_panel.set_catalog([_mock_lm_entry('alpha-model'), _mock_lm_entry('beta-model')])
        dlg.role_panel.apply_default()

        # 1. ProviderAccountsWindow: invalid Apply -> [X] close reverts & reopen keeps clean snapshot
        w_prv = dlg.provider_accounts_window
        dlg.show_provider_accounts()
        dlg.base.setText('http://remote-untrusted.example.invalid:9999')
        self.assertFalse(w_prv.apply_changes())
        self.assertTrue(w_prv.validation_frame.isVisible())
        w_prv.close()
        self.app.processEvents()
        self.assertFalse(w_prv.isVisible())
        self.assertEqual(dlg.base.text(), 'http://127.0.0.1:1234')
        dlg.show_provider_accounts()
        self.assertEqual(w_prv._snapshot['base'], 'http://127.0.0.1:1234')
        self.assertFalse(w_prv.validation_frame.isVisible())
        w_prv.close()

        # 2. AnalysisSettingsWindow: valid Apply commits new baseline; subsequent unapplied edit + [X]/Escape reverts only post-Apply edit
        w_set = dlg.analysis_settings_window
        dlg.show_analysis_settings()
        dlg.goal_edit.setText('Onaylanmış amaç v1')
        self.assertTrue(w_set.apply_changes())
        dlg.goal_edit.setText('Uygulanmamış geçici amaç')
        w_set.close()
        self.app.processEvents()
        self.assertEqual(dlg.goal_edit.text(), 'Onaylanmış amaç v1')
        dlg.show_analysis_settings()
        dlg.goal_edit.setText('Escape ile geri alınacak')
        w_set.reject()
        self.app.processEvents()
        self.assertEqual(dlg.goal_edit.text(), 'Onaylanmış amaç v1')

        # 3. RoleAssignmentsWindow: unapplied edit + [X] reverts; valid Tamam persists across reopen
        w_rol = dlg.role_assignments_window
        an_row = dlg.role_panel.rows['analyst']
        dlg.show_role_assignments()
        an_row['pin'].setChecked(True)
        w_rol.close()
        self.app.processEvents()
        self.assertFalse(an_row['pin'].isChecked())
        dlg.show_role_assignments()
        an_row['pin'].setChecked(True)
        self.assertTrue(w_rol.accept_and_hide())
        dlg.show_role_assignments()
        self.assertTrue(an_row['pin'].isChecked())
        w_rol.close()

        # 4. Locked state: [X] hides without mutating locked fields
        dlg.job_dir = self.root / 'locked_job'
        dlg._controls()
        dlg.show_analysis_settings()
        w_set.close()
        self.app.processEvents()
        self.assertFalse(w_set.isVisible())
        self.assertEqual(dlg.goal_edit.text(), 'Onaylanmış amaç v1')

    def test_09_aud_r1_03_hidden_expandable_sections_relayout_zero_overlap(self):
        """AUD-GUI-R1-03: Expanding collapsible groups while windows are hidden yields 0 overlaps on reopen."""
        dlg = self._make_dialog()
        w_set = dlg.analysis_settings_window
        w_rol = dlg.role_assignments_window
        gs = WorkspaceGeometryStore()

        # Prime & hide both windows
        for key, win in (('analysis_settings', w_set), ('role_assignments', w_rol)):
            win.show_and_focus(tab_index=0)
            r = gs.apply_to_widget(key, win, force_default=True, available=QRect(0, 0, 1280, 720))
            win.resize(r.width(), r.height())
            for t in range(win.tabs.count()):
                win.tabs.setCurrentIndex(t)
                self.app.processEvents()
            win.hide()
            self.app.processEvents()

        # Toggle expandable sections while windows are hidden (simulating open_record / programmatic updates)
        dlg.tool_allowlist_group.setChecked(True)
        dlg.legacy_contract_group.setChecked(True)
        dlg.privilege_panel.lab_advanced_attestation_checkbox.setChecked(True)
        idx_sc = dlg.engineer_mode_combo.findData('scoped_code_edit')
        if idx_sc >= 0:
            dlg.engineer_mode_combo.setCurrentIndex(idx_sc)

        # Reopen and sweep every tab -> strictly 0 overlaps!
        for win in (w_set, w_rol):
            win.show_and_focus(tab_index=0)
            self.app.processEvents()
            for t in range(win.tabs.count()):
                win.tabs.setCurrentIndex(t)
                self.app.processEvents()
                ovs = _find_sibling_overlaps(win, win)
                self.assertEqual(ovs, [], f'{win.objectName()} tab {t} overlaps after hidden expand: {ovs}')
            win.hide()

    def test_10_aud_r1_04_complete_snapshot_restore_lab_policy_model_edited_and_sibling_isolation(self):
        """AUD-GUI-R1-04: LAB selection, routing_policy, and _model_user_edited restore cleanly without clobbering siblings."""
        dlg = self._make_dialog()
        fake_lab = {
            'profile': {'id': 'win-lab-1', 'name': 'Windows 11 Reverse Lab'},
            'binding': {'id': 'win-lab-1', 'lab_id': 'win-lab-1', 'worker': {'os': 'Windows-11-x64'}},
        }
        fake_ida = {'host': '192.168.122.50', 'port': 13337}
        fake_hv = {'provider': 'proxmox', 'node': 'pve1', 'vmid': 115}
        with patch.object(dlg, '_sync_privilege_target_context'):
            dlg._set_lab(fake_lab, ida=fake_ida, hypervisor=fake_hv)
            dlg.ida_procedure.setText('sub_140001000')
            dlg.ida_open.setChecked(True)
        fake_policy = {'schema': 'rea.decision-routing/1', 'primary': {'provider': 'lmstudio'}}
        dlg.routing_policy = fake_policy
        dlg.policy_summary.setText('Sentetik aktif politika')
        dlg._controls()

        # 1. AnalysisSettingsWindow: lab_clear + Cancel restores LAB, IDA profile, hypervisor, and ida_procedure
        dlg.show_analysis_settings()
        dlg.lab_clear.click()
        self.assertIsNone(dlg.lab_selection)
        self.assertEqual(dlg.ida_procedure.text(), '')
        dlg.analysis_settings_window.cancel_button.click()
        self.assertIsNotNone(dlg.lab_selection)
        self.assertEqual(dlg.lab_ida_profile, fake_ida)
        self.assertEqual(dlg.lab_hypervisor, fake_hv)
        self.assertEqual(dlg.ida_procedure.text(), 'sub_140001000')
        self.assertTrue(dlg.ida_open.isChecked())

        # 2. RoleAssignmentsWindow: policy_clear + Cancel restores routing_policy (local mode where policy_clear is enabled)
        dlg_pol = self._make_dialog()
        dlg_pol.routing_policy = fake_policy
        dlg_pol.policy_summary.setText('Sentetik aktif politika')
        dlg_pol._controls()
        dlg_pol.show_role_assignments(tab_index=1)
        self.assertTrue(dlg_pol.policy_clear.isEnabled())
        dlg_pol.policy_clear.click()
        self.assertIsNone(dlg_pol.routing_policy)
        dlg_pol.role_assignments_window.cancel_button.click()
        self.assertEqual(dlg_pol.routing_policy, fake_policy)

        # 3. ProviderAccountsWindow: typing temp model + Cancel leaves _model_user_edited False
        dlg2 = self._make_dialog()
        self.assertFalse(dlg2._model_user_edited)
        dlg2.show_provider_accounts(tab_index=1)
        dlg2.model.setText('temp-model-cancelled')
        self.assertTrue(dlg2._model_user_edited)
        dlg2.provider_accounts_window.cancel_button.click()
        self.assertEqual(dlg2.model.text(), '')
        self.assertFalse(dlg2._model_user_edited)

        # 4. Simultaneously open sibling windows never clobber each other's committed edits
        dlg2.role_panel.set_catalog([_mock_lm_entry('alpha-model'), _mock_lm_entry('beta-model')])
        dlg2.show_analysis_settings()
        dlg2.show_role_assignments()
        dlg2.show_provider_accounts()
        # Apply valid edit in AnalysisSettingsWindow while sibling windows remain open
        dlg2.goal_edit.setText('Eşzamanlı pencere onaylı amaç')
        self.assertTrue(dlg2.analysis_settings_window.apply_changes())
        # Edit and cancel RoleAssignmentsWindow + ProviderAccountsWindow -> Analysis edit stays intact!
        dlg2.role_panel.rows['critic']['calls'].setValue(12)
        dlg2.role_assignments_window.close()
        dlg2.base.setText('http://127.0.0.1:9999')
        dlg2.provider_accounts_window.cancel_button.click()
        self.assertEqual(dlg2.goal_edit.text(), 'Eşzamanlı pencere onaylı amaç')
        self.assertEqual(dlg2.role_panel.rows['critic']['calls'].value(), 4)
        self.assertEqual(dlg2.base.text(), 'http://127.0.0.1:1234')

        # External Antigravity account store selection stays independent of form Cancel
        store2 = dlg2.role_panel.antigravity_account_store
        acct = store2.add_account('Normal Test', SYNTH_NORMAL_EMAIL, kind='normal', select=False)
        dlg2.role_panel.reload_antigravity_accounts()
        dlg2.show_provider_accounts(tab_index=0)
        dlg2.role_panel.select_antigravity_account(acct['id'])
        dlg2.provider_accounts_window.cancel_button.click()
        self.assertIsNotNone(dlg2.role_panel.selected_antigravity_account())

    def test_11_aud_r1_05_role_table_responsive_columns_and_spinbox_visible_arrows(self):
        """AUD-GUI-R1-05: RolePanel.table fits cleanly without horizontal scroll and QSpinBox arrows render visibly."""
        dlg = self._make_dialog()
        dlg.role_panel.set_catalog([_mock_lm_entry('gemma-4-12b-it-q4'), _mock_ag_entry('gemini-3-pro-high')])
        dlg.role_panel.enabled_box.setChecked(True)
        c_row = dlg.role_panel.rows['critic']
        c_row['mode'].setCurrentIndex(c_row['mode'].findData('manual'))
        c_row['provider'].setCurrentIndex(c_row['provider'].findData('antigravity'))
        c_row['model'].setCurrentIndex(c_row['model'].findText('gemini-3-pro-high'))

        gs = WorkspaceGeometryStore()
        w_rol = dlg.role_assignments_window
        w_rol.show_and_focus(tab_index=0)
        for scr_name, avail in (
            ('1920x1080', QRect(0, 0, 1920, 1080)),
            ('1280x720', QRect(0, 0, 1280, 720)),
            ('1024x768', QRect(0, 0, 1024, 768)),
            ('960x540_hidpi200', QRect(0, 0, 960, 540)),
        ):
            rect = gs.apply_to_widget('role_assignments', w_rol, force_default=True, available=avail)
            w_rol.resize(rect.width(), rect.height())
            self.app.processEvents()
            tbl = dlg.role_panel.table
            self.assertEqual(tbl.horizontalScrollBar().maximum(), 0, f'{scr_name}: RolePanel.table hscroll active')
            self.assertGreaterEqual(tbl.columnWidth(9), 100, f'{scr_name}: Yetenek/Durum column too narrow')
            self.assertTrue(bool(c_row['mode'].toolTip()))
            self.assertTrue(bool(c_row['provider'].toolTip()))
            self.assertTrue(bool(c_row['model'].toolTip()))

        # Verify QSpinBox up/down arrow pixels render visibly AND stepUp/stepDown work
        w_set = dlg.analysis_settings_window
        w_set.show_and_focus(tab_index=1)
        self.app.processEvents()
        for spin in (dlg.native_dispatch_spin, dlg.role_panel.rows['planner']['calls']):
            img = spin.grab().toImage()
            opt = QStyleOptionSpinBox()
            spin.initStyleOption(opt)
            up_r = spin.style().subControlRect(QStyle.CC_SpinBox, opt, QStyle.SC_SpinBoxUp, spin)
            dn_r = spin.style().subControlRect(QStyle.CC_SpinBox, opt, QStyle.SC_SpinBoxDown, spin)
            def _dark_px(im, r):
                cnt = 0
                for x in range(max(0, r.left() + 2), min(im.width(), r.right() - 1)):
                    for y in range(max(0, r.top() + 2), min(im.height(), r.bottom() - 1)):
                        col = im.pixelColor(x, y)
                        if (col.red() + col.green() + col.blue()) // 3 < 150:
                            cnt += 1
                return cnt
            self.assertGreaterEqual(_dark_px(img, up_r), 6, f'{spin} up-arrow invisible')
            self.assertGreaterEqual(_dark_px(img, dn_r), 6, f'{spin} down-arrow invisible')
            v0 = spin.value()
            spin.stepUp()
            self.assertEqual(spin.value(), v0 + 1)
            spin.stepDown()
            self.assertEqual(spin.value(), v0)

    def test_12_keyboard_shortcuts_focus_and_accessibility_smoke(self):
        """Keyboard shortcuts (Ctrl+1/2/3), Escape reject, accessible names, and tooltips work across all 4 windows."""
        dlg = self._make_dialog()
        self.assertEqual(dlg.action_open_analysis_settings.shortcut().toString(), 'Ctrl+1')
        self.assertEqual(dlg.action_open_role_assignments.shortcut().toString(), 'Ctrl+2')
        self.assertEqual(dlg.action_open_provider_accounts.shortcut().toString(), 'Ctrl+3')
        dlg.action_open_analysis_settings.trigger()
        dlg.action_open_role_assignments.trigger()
        dlg.action_open_provider_accounts.trigger()
        self.app.processEvents()
        for win in (dlg.analysis_settings_window, dlg.role_assignments_window, dlg.provider_accounts_window):
            self.assertTrue(win.isVisible(), win.objectName())
            self.assertTrue(bool(win.accessibleName()), win.objectName())
            win.reject()
            self.app.processEvents()
            self.assertFalse(win.isVisible(), win.objectName())


if __name__ == '__main__':
    unittest.main(verbosity=2)
