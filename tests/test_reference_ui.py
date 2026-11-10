"""Offscreen Qt acceptance with a real controller and simulated engine receipts."""
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

os.environ['QT_QPA_PLATFORM'] = 'offscreen'
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'app'))

from PyQt5.QtCore import QProcess
from PyQt5.QtTest import QTest
from PyQt5.QtWidgets import QAction, QApplication, QFileDialog


# Keep the CLI, journal and receipt-import logic real in the child process.
# Only the tool adapters and the admission digest are test doubles.
WORKER = r"""
from contextlib import redirect_stdout
import hashlib
from io import StringIO
import json
from pathlib import Path
from types import SimpleNamespace
import signal
import sys
import time
from unittest.mock import patch

root, mode, *argv = sys.argv[1:]
root = Path(root)
sys.path[:0] = [str(root / 'app'), str(root / 'tests')]
import rea_reference_analysis as cli
from rea_x64dbg import OPERATION as DEBUG
from test_reference_analysis import SimulatedLab, SimulatedTools

signal.signal(signal.SIGTERM, signal.default_int_handler)

target = Path(argv[0])
job = Path(argv[argv.index('--state') + 1]).parent
digest = hashlib.sha256(target.read_bytes()).hexdigest()
resuming = '--resume' in argv
outcomes = job / 'simulated-receipts.json'

class Lab(SimulatedLab):
    def execute(self, ctx, action):
        result = super().execute(ctx, action)
        with (job / 'simulated-dispatches.txt').open('a', encoding='utf-8') as log:
            log.write(ctx.operation_identity['task'] + '\n')
        outcomes.write_text(json.dumps(self.outcomes), encoding='utf-8')
        if action['operation'] == DEBUG and not resuming:
            (job / 'simulation-ready').touch()
            deadline = time.monotonic() + 10
            while not (job / 'simulation-continue').exists():
                ctx.check()
                if time.monotonic() >= deadline:
                    raise RuntimeError('Test did not release its simulated debugger')
                time.sleep(.01)
        return result

class Tools(SimulatedTools):
    def close(self):
        return True

lab = Lab(digest, failure=mode == 'partial')
if resuming:
    lab.outcomes.update(json.loads(outcomes.read_text(encoding='utf-8')))
(job / ('resume-argv.json' if resuming else 'start-argv.json')).write_text(
    json.dumps(argv), encoding='utf-8')
with patch.object(cli, 'BRANCH_SHA256', digest), \
     patch('rea_debug_analysis.FIXTURE_SHA256', digest), \
     patch.object(cli, 'LabTools', SimpleNamespace(from_config=lambda _: lab)), \
     patch.object(cli, 'select_tools', return_value=Tools(lab)):
    if mode in ('bad-result-shape', 'wrong-result-target'):
        with redirect_stdout(StringIO()) as stdout:
            code = cli.main(argv)
        result = [] if mode == 'bad-result-shape' else dict(
            json.loads(stdout.getvalue()), target_sha256='f' * 64)
        print(json.dumps(result))
    else:
        code = cli.main(argv)
    raise SystemExit(code)
"""


class ReferenceUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.target = self.root / 'Örnek ; $(sadece-dosya-adı).exe'
        self.target.write_bytes(b'Inert PE workflow test input')
        self.profile = self.root / 'Özel worker.json'
        self.profile.write_text('{}', encoding='utf-8')
        self.profile.chmod(0o600)
        self.engine = self.root / 'Approved engine'
        self.engine.write_bytes(b'Inert engine path for a tool simulation')
        self.engine.chmod(0o700)
        configuration = self.root / 'config'
        state = self.root / 'data'
        env = patch.dict(os.environ, {
            'REHKC_CONFIG_DIR': str(configuration), 'REHKC_DATA_DIR': str(state),
            'REHKC_TOOLS_DIR': str(self.root / 'tools'),
        })
        env.start()
        self.addCleanup(env.stop)
        import rea_gui

        for key, value in {
            'CONFIG_DIR': configuration, 'CONFIG_FILE': configuration / 'gui_settings.json',
            'SESSION_DIR': state / 'sessions',
        }.items():
            override = patch.object(rea_gui, key, str(value))
            override.start()
            self.addCleanup(override.stop)
        for name in ('_refresh_models', '_refresh_command_catalog'):
            override = patch.object(rea_gui.ReaMainWindow, name)
            override.start()
            self.addCleanup(override.stop)
        self.window_type = rea_gui.ReaMainWindow
        self.windows = []
        self.addCleanup(self.close_windows)

    def close_windows(self):
        for window in reversed(self.windows):
            dialog = getattr(window, 'reference_dialog', None)
            if dialog is not None and dialog.process.state() != QProcess.NotRunning:
                dialog.process.kill()
                dialog.process.waitForFinished(5000)
            window.close()
            window.deleteLater()
        self.app.processEvents()

    def open_dialog(self, target=''):
        window = self.window_type()
        self.windows.append(window)
        window.autosave_timer.stop()
        window.memory_timer.stop()
        window.target_path = str(target)
        window.settings['rea_bin'] = str(self.engine)
        action = window.findChild(QAction, 'reference_analysis')
        self.assertIsNotNone(action, 'The main REHKC window must expose the reference action')
        action.trigger()
        self.app.processEvents()
        dialog = window.reference_dialog
        self.assertTrue(dialog.isVisible())
        return window, dialog

    def choose(self, button, path):
        with patch.object(QFileDialog, 'getOpenFileName', return_value=(str(path), '')):
            button.click()

    def select_inputs(self, dialog):
        self.choose(dialog.browse_target, self.target)
        self.choose(dialog.browse_profile, self.profile)
        self.choose(dialog.browse_engine, self.engine)
        self.assertEqual(dialog.target_edit.text(), str(self.target))
        self.assertEqual(dialog.profile_edit.text(), str(self.profile))
        self.assertEqual(dialog.engine_edit.text(), str(self.engine))

    def simulate_tools(self, dialog, mode):
        original = dialog._command

        def command(argv):
            program, args = original(argv)
            self.assertEqual(Path(program), Path(sys.executable))
            self.assertEqual(args[:3], ['-E', '-s', '-B'])
            self.assertEqual(Path(args[3]), ROOT / 'app' / 'rea_reference_analysis.py')
            return program, [*args[:3], '-c', WORKER, str(ROOT), mode, *args[4:]]

        dialog._command = command

    def wait_until(self, predicate, description):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            self.app.processEvents()
            if predicate():
                return
            QTest.qWait(10)
        self.fail(description)

    def assert_private_job(self, dialog):
        job = Path(dialog.job_dir)
        record = job / 'run.json'
        self.assertEqual(job.stat().st_mode & 0o777, 0o700)
        for path in (record, Path(dialog.state_path)):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        document = json.loads(record.read_text(encoding='utf-8'))
        self.assertEqual(document['run_id'], dialog.run_id)
        self.assertEqual(document['target'], str(self.target))
        self.assertEqual(document['profile'], str(self.profile))
        self.assertEqual(document['engine'], str(self.engine))
        return record

    def await_debugger(self, dialog):
        self.wait_until(lambda: dialog.job_dir is not None
                        and (Path(dialog.job_dir) / 'simulation-ready').is_file()
                        and dialog.run_id and dialog.progress.value() >= 1,
                        'The running dialog did not show persisted stage progress')
        self.assertEqual(dialog.process.state(), QProcess.Running)
        self.assertIn(dialog.run_id, dialog.run_label.text())
        self.assertFalse(dialog.start_button.isEnabled())
        self.assertGreaterEqual(dialog.stages.rowCount(), 4)

    def complete_simulated_job(self, mode):
        _, dialog = self.open_dialog()
        self.select_inputs(dialog)
        self.simulate_tools(dialog, mode)
        dialog.start_button.click()
        self.await_debugger(dialog)
        (Path(dialog.job_dir) / 'simulation-continue').touch()
        self.wait_until(lambda: dialog.process.state() == QProcess.NotRunning
                        and '"verified"' in dialog.report_text.toPlainText(),
                        'The controller did not display its durable report')
        return dialog

    def test_normal_menu_prefills_target_and_browse_buttons_select_exact_paths(self):
        _, dialog = self.open_dialog(self.target)
        self.assertEqual(dialog.target_edit.text(), str(self.target))
        self.assertEqual(dialog.engine_edit.text(), str(self.engine))
        self.select_inputs(dialog)
        self.assertTrue(dialog.start_button.isEnabled())
        self.assertFalse(dialog.resume_button.isEnabled())

    def test_live_progress_and_partial_exit_show_durable_evidence(self):
        _, dialog = self.open_dialog()
        self.select_inputs(dialog)
        self.simulate_tools(dialog, 'partial')
        dialog.start_button.click()
        self.await_debugger(dialog)
        job = Path(dialog.job_dir)
        self.assert_private_job(dialog)
        argv = json.loads((job / 'start-argv.json').read_text(encoding='utf-8'))
        self.assertEqual(argv[0], str(self.target))
        self.assertEqual(argv[argv.index('--lab-config') + 1], str(self.profile))
        self.assertEqual(argv[argv.index('--engine') + 1], str(self.engine))
        self.assertNotIn('--resume', argv)
        (job / 'simulation-continue').touch()
        self.wait_until(lambda: dialog.process.state() == QProcess.NotRunning
                        and '"partial"' in dialog.report_text.toPlainText(),
                        'The partial CLI exit did not display its report')
        self.assertEqual(dialog.process.exitCode(), 2)
        self.assertIn('simulated Frida failure', dialog.report_text.toPlainText())
        ghidra_row, = [row for row in range(dialog.evidence_table.rowCount())
                       if dialog.evidence_table.item(row, 0).text() == 'ghidra']
        ref = int(dialog.evidence_table.item(ghidra_row, 1).text())
        dialog.evidence_table.selectRow(ghidra_row)
        evidence = json.loads(dialog.evidence_text.toPlainText())
        self.assertEqual((evidence['id'], evidence['kind']), (ref, 'tool_result'))
        self.assertEqual(evidence['payload']['result']['engine'], 'ghidra')
        failure_row, = [row for row in range(dialog.evidence_table.rowCount())
                        if dialog.evidence_table.item(row, 2).text() == 'tool_failure']
        dialog.evidence_table.selectRow(failure_row)
        self.assertIn('simulated Frida failure', dialog.evidence_text.toPlainText())

    def test_malformed_or_foreign_client_output_cannot_replace_the_journal_report(self):
        for mode in ('bad-result-shape', 'wrong-result-target'):
            with self.subTest(mode=mode):
                dialog = self.complete_simulated_job(mode)
                self.assertIn('İstemci yanıtı doğrulanamadı', dialog.status_label.text())
                self.assertEqual(json.loads(dialog.report_text.toPlainText())['run_id'], dialog.run_id)
                self.assertFalse(dialog.timer.isActive())

    def test_record_with_different_target_path_is_refused_even_with_the_same_bytes(self):
        dialog = self.complete_simulated_job('resume')
        record_path = self.assert_private_job(dialog)
        alternate = self.root / 'alternate.exe'
        alternate.write_bytes(self.target.read_bytes())
        record = json.loads(record_path.read_text(encoding='utf-8'))
        record['target'] = str(alternate)
        record_path.write_text(json.dumps(record), encoding='utf-8')
        _, reopened = self.open_dialog()
        self.choose(reopened.open_button, record_path)
        self.assertIn('hedefi eşleşmiyor', reopened.status_label.text())
        self.assertIsNone(reopened.run_id)
        self.assertFalse(reopened.resume_button.isEnabled())
        self.assertFalse(reopened.report_text.toPlainText())

    def test_damaged_evidence_clears_the_previously_rendered_report_and_detail(self):
        dialog = self.complete_simulated_job('resume')
        ghidra_row, = [row for row in range(dialog.evidence_table.rowCount())
                       if dialog.evidence_table.item(row, 0).text() == 'ghidra']
        ref = int(dialog.evidence_table.item(ghidra_row, 1).text())
        dialog.evidence_table.selectRow(ghidra_row)
        self.assertTrue(dialog.evidence_text.toPlainText())
        with closing(sqlite3.connect(dialog.state_path)) as db, db:
            db.execute("UPDATE evidence SET payload='{}' WHERE id=?", (ref,))
        dialog._refresh()
        self.assertIsNone(dialog.snapshot)
        self.assertEqual(dialog.evidence_table.rowCount(), 0)
        self.assertFalse(dialog.report_text.toPlainText())
        self.assertFalse(dialog.evidence_text.toPlainText())
        self.assertIn('Kayıt doğrulanamadı', dialog.status_label.text())

    def test_process_cut_reopens_and_resumes_same_run_without_redispatch(self):
        first, dialog = self.open_dialog()
        self.select_inputs(dialog)
        self.simulate_tools(dialog, 'resume')
        dialog.start_button.click()
        self.await_debugger(dialog)
        record = self.assert_private_job(dialog)
        run_id = dialog.run_id
        state_path = Path(dialog.state_path)
        with closing(sqlite3.connect(state_path.as_uri() + '?mode=ro', uri=True)) as db:
            before = db.execute('SELECT id,digest FROM evidence WHERE run=? ORDER BY id', (run_id,)).fetchall()
        self.assertTrue(before)
        dialog.process.kill()
        self.wait_until(lambda: dialog.process.state() == QProcess.NotRunning
                        and dialog.resume_button.isEnabled(), 'Interrupted job was not resumable')
        self.assertEqual(dialog.process.exitStatus(), QProcess.CrashExit)
        first.close()

        _, reopened = self.open_dialog()
        self.choose(reopened.open_button, record)
        self.assertEqual(reopened.run_id, run_id)
        self.assertEqual(Path(reopened.state_path), state_path)
        self.assertEqual(reopened.target_edit.text(), str(self.target))
        self.assertTrue(reopened.resume_button.isEnabled())
        self.simulate_tools(reopened, 'resume')
        reopened.resume_button.click()
        self.wait_until(lambda: reopened.process.state() == QProcess.NotRunning
                        and '"verified"' in reopened.report_text.toPlainText(),
                        'Reopened dialog did not resume and show verified evidence')
        self.assertEqual(reopened.run_id, run_id)
        job = state_path.parent
        resumed = json.loads((job / 'resume-argv.json').read_text(encoding='utf-8'))
        self.assertEqual(resumed[resumed.index('--resume') + 1], run_id)
        self.assertEqual(Path(resumed[resumed.index('--state') + 1]), state_path)
        self.assertEqual((job / 'simulated-dispatches.txt').read_text().splitlines(),
                         ['reference/frida', 'reference/x64dbg'])
        with closing(sqlite3.connect(state_path.as_uri() + '?mode=ro', uri=True)) as db:
            self.assertEqual(db.execute('SELECT id,state FROM durable_runs').fetchall(), [(run_id, 'completed')])
            attempts = db.execute('SELECT attempts FROM durable_tasks WHERE run=?', (run_id,)).fetchall()
            self.assertEqual(attempts, [(1,)] * 4)
            after = dict(db.execute('SELECT id,digest FROM evidence WHERE run=?', (run_id,)))
        self.assertTrue(all(after[ident] == digest for ident, digest in before))
        self.assertGreater(reopened.evidence_table.rowCount(), 0)

    def test_pause_button_preserves_uncertain_operation_for_explicit_resume(self):
        _, dialog = self.open_dialog()
        self.select_inputs(dialog)
        self.simulate_tools(dialog, 'resume')
        dialog.start_button.click()
        self.await_debugger(dialog)
        run_id = dialog.run_id
        state_path = Path(dialog.state_path)
        dialog.stop_button.click()
        self.wait_until(lambda: dialog.process.state() == QProcess.NotRunning
                        and dialog.resume_button.isEnabled(), 'The local controller did not pause')
        self.assertEqual(dialog.process.exitStatus(), QProcess.NormalExit)
        self.assertEqual(dialog.process.exitCode(), 2)
        with closing(sqlite3.connect(state_path.as_uri() + '?mode=ro', uri=True)) as db:
            self.assertEqual(db.execute('SELECT id,state,owner FROM durable_runs').fetchall(),
                             [(run_id, 'approval_required', None)])
            self.assertEqual(db.execute('SELECT state,attempts,receipt FROM durable_tasks '
                                        'WHERE run=? AND id=?', (run_id, 'reference/x64dbg')).fetchone(),
                             ('unknown', 1, None))
        dialog.resume_button.click()
        self.wait_until(lambda: dialog.process.state() == QProcess.NotRunning
                        and '"verified"' in dialog.report_text.toPlainText(),
                        'The paused reference job did not resume')
        self.assertEqual(dialog.run_id, run_id)
        self.assertEqual((state_path.parent / 'simulated-dispatches.txt').read_text().splitlines(),
                         ['reference/frida', 'reference/x64dbg'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
