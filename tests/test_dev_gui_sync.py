"""Reproducible smoke/integration tests for AnkaRe Development live-source GUI synchronization.

Verifies live source provenance, real ReaMainWindow + menu wiring, GoalDialog startup
LM Studio autodiscovery (mocked catalog, zero network), manual per-role override,
LAB/x64dbg opt-in UI controls, ModelEvaluationDialog, subprocess source paths,
DEV channel window/desktop identity, tool auto-update guard, and stable preservation.
"""
import importlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / 'app'
if str(APP) not in sys.path:
    sys.path.insert(0, str(APP))

from PyQt5.QtCore import Qt
from PyQt5.QtWidgets import QApplication, QLabel
from rea_model_capabilities import enrich_profile
from rea_operations import fingerprint
import rehkc_boot
import rehkc_goal_ui
import rehkc_model_evaluation_ui
import rehkc_role_panel
import rehkc_tool_ui


def _mock_lmstudio_entry(model, base='http://127.0.0.1:1234', context=16384):
    profile = enrich_profile({
        'provider': 'lmstudio',
        'base': base,
        'model': model,
        'context': context,
        'runtime': {'id': model, 'config': {'context_length': context}},
    })
    return {
        'id': fingerprint(profile),
        'label': f'{model} — yüklü; reasoning yalnız metadata',
        'profile': profile,
    }


def _wait_until(app, predicate, timeout=4.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        app.processEvents()
        if predicate():
            return True
        time.sleep(0.01)
    app.processEvents()
    return bool(predicate())


class DevGuiSyncTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='ankare-dev-gui-test-')
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.cfg = self.work / 'config'
        self.data = self.work / 'data'
        self.tools = self.work / 'tools'
        self.cfg.mkdir(mode=0o700)
        self.data.mkdir(mode=0o700)
        self.tools.mkdir(mode=0o700)
        self.env = patch.dict(
            os.environ,
            {
                'REHKC_CONFIG_DIR': str(self.cfg),
                'REHKC_DATA_DIR': str(self.data),
                'REHKC_TOOLS_DIR': str(self.tools),
                'REHKC_CHANNEL': 'dev',
                'REHKC_DISABLE_AUTO_TOOL_UPDATES': '1',
            },
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        import rea_gui
        self.rea_gui = rea_gui
        for attr, val in (
            ('CONFIG_DIR', str(self.cfg)),
            ('CONFIG_FILE', str(self.cfg / 'gui_settings.json')),
            ('SESSION_DIR', str(self.data / 'sessions')),
        ):
            p = patch.object(rea_gui, attr, val)
            p.start()
            self.addCleanup(p.stop)

    def test_source_module_provenance(self):
        for module in (rehkc_boot, self.rea_gui, rehkc_goal_ui, rehkc_role_panel, rehkc_model_evaluation_ui, rehkc_tool_ui):
            resolved = Path(module.__file__).resolve()
            self.assertTrue(
                resolved.is_relative_to(APP.resolve()),
                f'{module.__name__} loaded from unexpected path: {resolved}',
            )
        self.assertEqual(rehkc_boot.APP.resolve(), APP.resolve())

    def test_boot_tool_environment_and_dependencies_in_source_checkout(self):
        fake_engine = self.work / 'engine-dir' / 'rea-engine'
        fake_engine.parent.mkdir(parents=True)
        fake_engine.write_text('#!/bin/sh\nexit 0\n')
        fake_engine.chmod(0o755)
        with patch('rehkc_tools.read_active', return_value=None), patch.dict(
            os.environ,
            {'REA_BIN_PATH': str(fake_engine), 'REHKC_CHANNEL': 'dev'},
            clear=False,
        ):
            os.environ.pop('REA_DIAGNOSTIC_ROOT', None)
            rehkc_boot.tool_environment()
            self.assertEqual(os.environ['REA_BIN_PATH'], str(fake_engine))
            self.assertEqual(os.environ['REA_DIAGNOSTIC_ROOT'], str(fake_engine.parent.resolve()))
            report = rehkc_boot.dependencies()
            self.assertEqual(report['channel'], 'dev')
            self.assertEqual(Path(report['app_root']).resolve(), APP.resolve())
            self.assertEqual(report['missing_x11_libraries'], [])
            self.assertEqual(report['rea_bin'], str(fake_engine))

    def test_dev_channel_disables_auto_tool_update_timer(self):
        with patch.object(self.rea_gui.ReaMainWindow, '_refresh_models'), patch.object(
            self.rea_gui.ReaMainWindow, '_refresh_command_catalog'
        ), patch.object(self.rea_gui.ReaMainWindow, '_poll_model_memory'):
            window = self.rea_gui.ReaMainWindow()
            window.autosave_timer.stop()
            window.memory_timer.stop()
            self.addCleanup(window.close)
            rehkc_tool_ui.install_tool_menu(self.app, window)
            self.assertFalse(window.managed_tools_timer.isActive())
            self.assertFalse(window.managed_tools_initial_timer.isActive())
            menu_titles = [a.text() for a in window.menuBar().actions()]
            self.assertIn('Analiz motorları', menu_titles)
            self.assertIn('Otonom analiz', menu_titles)
            self.assertIn('Analiz', menu_titles)

    def test_main_window_menus_goal_dialog_autodiscovery_override_lab_x64dbg_and_eval(self):
        mock_entries = [
            _mock_lmstudio_entry('mock-loaded-primary'),
            _mock_lmstudio_entry('mock-loaded-secondary'),
        ]
        with patch.object(self.rea_gui.ReaMainWindow, '_refresh_models'), patch.object(
            self.rea_gui.ReaMainWindow, '_refresh_command_catalog'
        ), patch.object(self.rea_gui.ReaMainWindow, '_poll_model_memory'), patch(
            'rehkc_role_panel.local_catalog', return_value=mock_entries
        ) as mock_cat, patch(
            'rea_model_adapter.LocalModelAdapter.complete',
            side_effect=AssertionError('Regression test must never run model inference'),
        ):
            window = self.rea_gui.ReaMainWindow()
            window.autosave_timer.stop()
            window.memory_timer.stop()
            self.addCleanup(window.close)

            # Open GoalDialog via actual menu bar action: Otonom analiz -> Amaç odaklı statik analiz…
            otonom_action = next(a for a in window.menuBar().actions() if a.text() == 'Otonom analiz')
            otonom_menu = otonom_action.menu()
            goal_action = next(a for a in otonom_menu.actions() if a.objectName() == 'goal_analysis')
            eval_action = next(a for a in otonom_menu.actions() if a.objectName() == 'model_evaluation')

            goal_action.trigger()
            self.assertIsNotNone(window.goal_dialog)
            dlg = window.goal_dialog
            self.addCleanup(dlg.close)

            # Verify startup LM Studio autodiscovery populates model + all 6 roles safely
            ok = _wait_until(self.app, lambda: dlg.role_panel.enabled_box.isChecked() and dlg.model.text() == 'mock-loaded-primary')
            self.assertTrue(ok, 'GoalDialog startup LM Studio autodiscovery did not complete')
            self.assertGreaterEqual(mock_cat.call_count, 1)
            self.assertEqual(dlg.model.text(), 'mock-loaded-primary')
            self.assertTrue(dlg.role_panel.enabled_box.isChecked())
            self.assertFalse(dlg.role_panel.auto_fallback.isChecked())
            for role, row in dlg.role_panel.rows.items():
                self.assertEqual(row['model'].currentText(), 'mock-loaded-primary', f'role={role}')
                self.assertFalse(row['authority'].isChecked(), f'LAB geniş must default OFF for {role}')

            # Verify manual per-role override + pin
            analyst_row = dlg.role_panel.rows['analyst']
            analyst_row['mode'].setCurrentIndex(analyst_row['mode'].findData('manual'))
            analyst_row['model'].setCurrentIndex(analyst_row['model'].findData(mock_entries[1]['id']))
            analyst_row['pin'].setChecked(True)
            doc = dlg.role_panel.document('a' * 64)
            analyst_pid = doc['roles']['analyst']['profile']
            planner_pid = doc['roles']['planner']['profile']
            self.assertEqual(doc['profiles'][analyst_pid]['model'], 'mock-loaded-secondary')
            self.assertEqual(doc['profiles'][planner_pid]['model'], 'mock-loaded-primary')
            self.assertFalse(doc['authority']['full_intervention'])

            # Verify LAB selection UI and x64dbg GUI opt-in defaults & gating
            self.assertFalse(dlg.x64dbg_gui_enable.isChecked())
            self.assertFalse(dlg.x64dbg_gui_enable.isEnabled())
            fake_binding = {
                'lab_id': '1' * 32,
                'enrollment_sha256': '2' * 64,
                'worker': {'os': 'Windows', 'architecture': 'x86_64', 'worker_id': '3' * 32, 'machine_id': '4' * 32},
            }
            dlg._set_lab(
                {'profile': str(self.work / 'enroll.json'), 'binding': fake_binding},
                x64dbg_gui={'supported': True, 'gui_ready': True, 'session': {'active_console_session_id': 1}},
            )
            self.assertTrue(dlg.x64dbg_gui_enable.isEnabled())
            self.assertIn('x64dbg GUI hazır', dlg.lab_status.text())
            dlg.x64dbg_gui_enable.setChecked(True)
            self.assertTrue(dlg.x64dbg_gui_enable.isChecked())
            dlg._set_lab(None)
            self.assertFalse(dlg.x64dbg_gui_enable.isChecked())
            self.assertFalse(dlg.x64dbg_gui_enable.isEnabled())

            # Verify GoalDialog subprocess command points to live source app/rea_goal_analysis.py
            prog, argv = dlg._command(['--durable'])
            self.assertEqual(Path(prog).resolve(), Path(sys.executable).resolve())
            self.assertEqual(Path(argv[3]).resolve(), (APP / 'rea_goal_analysis.py').resolve())

            # Open ModelEvaluationDialog via menu action and verify source subprocess path
            eval_action.trigger()
            self.assertIsNotNone(window.model_evaluation_dialog)
            eval_dlg = window.model_evaluation_dialog
            self.addCleanup(eval_dlg.close)
            self.assertTrue(eval_dlg.isVisible())
            self.assertEqual(
                Path(rehkc_model_evaluation_ui.__file__).with_name('rea_model_evaluation.py').resolve(),
                (APP / 'rea_model_evaluation.py').resolve(),
            )

    def test_dev_launcher_isolation_and_stable_preservation(self):
        dev_bin = Path.home() / '.local/bin/ankare-dev'
        dev_desktop = Path.home() / '.local/share/applications/io.github.goglesystemop.ankare-dev.desktop'
        stable_bin = Path.home() / '.local/bin/rehkc'
        stable_desktop = Path.home() / '.local/share/applications/io.github.goglesystemop.rehkc.desktop'
        if not dev_bin.is_file() or not dev_desktop.is_file():
            self.skipTest('AnkaRe Development user launcher not installed in this environment')

        # Verify distinct launcher & desktop metadata, live source pointer, and isolated config/data
        dev_bin_text = dev_bin.read_text(encoding='utf-8')
        self.assertIn(str(ROOT), dev_bin_text)
        self.assertIn('rehkc_boot.py', dev_bin_text)
        self.assertIn('.config/ankare-dev', dev_bin_text)
        self.assertIn('.local/share/ankare-dev', dev_bin_text)
        self.assertIn('REHKC_CHANNEL', dev_bin_text)
        self.assertIn('REHKC_DISABLE_AUTO_TOOL_UPDATES', dev_bin_text)

        dev_desktop_text = dev_desktop.read_text(encoding='utf-8')
        self.assertIn('Name=AnkaRe Development', dev_desktop_text)
        self.assertIn(f'Exec="{dev_bin}" %f', dev_desktop_text)
        self.assertIn('StartupWMClass=AnkaRe Development', dev_desktop_text)
        self.assertIn('Categories=Development;', dev_desktop_text)
        self.assertNotIn('MimeType=', dev_desktop_text)

        # Verify stable launcher & desktop remain completely distinct and intact
        if stable_bin.is_file() and stable_desktop.is_file():
            stable_desktop_text = stable_desktop.read_text(encoding='utf-8')
            self.assertIn('Name=REHKC', stable_desktop_text)
            self.assertIn('StartupWMClass=REHKC', stable_desktop_text)
            self.assertNotEqual(dev_desktop.name, stable_desktop.name)
            self.assertNotIn('ankare-dev', stable_bin.read_text(encoding='utf-8'))

        # Verify live --smoke-test via ankare-dev executable runs offscreen cleanly with live source provenance
        report_path = self.work / 'smoke.json'
        env = dict(os.environ, QT_QPA_PLATFORM='offscreen')
        env.pop('DISPLAY', None)
        env.pop('WAYLAND_DISPLAY', None)
        proc = subprocess.run(
            [str(dev_bin), '--smoke-test', '--report', str(report_path)],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=45,
        )
        self.assertEqual(proc.returncode, 0, f'ankare-dev --smoke-test failed:\n{proc.stdout}\n{proc.stderr}')
        report = json.loads(report_path.read_text(encoding='utf-8'))
        self.assertTrue(report['ok'])
        self.assertEqual(report['channel'], 'dev')
        self.assertEqual(report['desktop_file'], 'io.github.goglesystemop.ankare-dev')
        self.assertEqual(report['app_name'], 'AnkaRe Development')
        self.assertIn('DEV', report['window_title'])
        self.assertEqual(Path(report['gui_module']).resolve(), (APP / 'rea_gui.py').resolve())
        self.assertEqual(Path(report['app_root']).resolve(), APP.resolve())
        self.assertIn('Otonom analiz', report['menus'])
        self.assertGreater(report['engine_catalog'], 100)
        self.assertTrue(report['config_isolated'])
        self.assertTrue(report['sessions_isolated'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
