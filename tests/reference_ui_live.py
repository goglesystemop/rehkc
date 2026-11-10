"""Opt-in Qt acceptance using an isolated, pinned Windows reference Worker."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
import os
from pathlib import Path
import signal
import sqlite3
import sys
import time
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'app'), str(ROOT / 'tests')]

from PyQt5.QtCore import QProcess, QTimer, Qt
from PyQt5.QtTest import QTest
from PyQt5.QtWidgets import QAction, QApplication, QFileDialog, QTabWidget

from hybrid_resume_proof import snapshot
from rea_lab_registry import load_json, validate_profile
from rea_x64dbg import OPERATION as BRANCH_DEBUG
from rea_x64dbg_advanced import OPERATION as BEHAVIOR_DEBUG
from reference_analysis_live import (
    CORRELATION, DEBUG, FRIDA, GHIDRA, completed_proof, require, save,
)
from windows_worker_live import ssh
from windows_x64dbg_recovery_live import WATCHER


def wait_for(app, predicate, message, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        app.processEvents()
        if predicate():
            return
        time.sleep(.01)
    raise TimeoutError(message)


def open_reference(app, window, dialog_type):
    action = window.findChild(QAction, 'reference_analysis')
    require(action is not None and action.isEnabled(), 'Reference action unavailable in REHKC')
    action.trigger()
    dialogs = lambda: [widget for widget in app.topLevelWidgets()
                       if isinstance(widget, dialog_type) and widget.isVisible()]
    wait_for(app, dialogs, 'REHKC menu did not open the reference dialog', 5)
    dialog, = dialogs()
    return dialog


def choose_path(button, edit, path):
    with patch.object(QFileDialog, 'getOpenFileName', return_value=(str(path), '')) as picker:
        QTest.mouseClick(button, Qt.LeftButton)
    require(picker.called and Path(edit.text()).resolve() == path,
            'File picker selection did not reach the reference dialog')


def choose_record(dialog, record):
    with patch.object(QFileDialog, 'getOpenFileName', return_value=(str(record), '')) as picker:
        QTest.mouseClick(dialog.open_button, Qt.LeftButton)
    require(picker.called, 'The GUI did not open its durable run file picker')


def table_rows(table):
    return [[table.item(row, column).text() if table.item(row, column) else ''
             for column in range(table.columnCount())] for row in range(table.rowCount())]


def task_rows(state, run_id):
    # SQLite may need to roll back the private test DB's hot journal after a cut.
    with closing(sqlite3.connect(state, timeout=2)) as db:
        tasks = {task: dict(state=status, attempts=attempts, receipt=receipt)
                 for task, status, attempts, receipt in db.execute(
                     'SELECT id,state,attempts,receipt FROM durable_tasks WHERE run=?', (run_id,))}
        imports = [row[0] for row in db.execute(
            'SELECT task FROM durable_imports WHERE run=? ORDER BY task', (run_id,))]
    return tasks, imports


def launch_cut(app, dialog, args, proof, ticks):
    work = args.work / 'cut'
    work.mkdir(mode=0o700)
    production_command = dialog._command

    def gated_command(argv):
        program, _ = production_command(argv)
        # Only the first child uses the previous live test's synchronization gate.
        return program, ['-I', '-B', str(ROOT / 'tests/reference_analysis_live.py'),
                         '--cut-child', str(work), *argv]

    with patch.object(dialog, '_command', side_effect=gated_command):
        QTest.mouseClick(dialog.start_button, Qt.LeftButton)
        require(dialog.process.state() != QProcess.NotRunning, 'Reference GUI did not launch a controller')
        wait_for(app, lambda: (work / 'intent.json').is_file()
                 or dialog.process.state() == QProcess.NotRunning,
                 'Reference GUI child did not reach the debugger submission gate', args.timeout)
    require(dialog.process.state() == QProcess.Running,
            'Reference GUI child exited before the live interruption')
    intent = json.loads((work / 'intent.json').read_text(encoding='utf-8'))
    document = intent['document']
    run_id = document['run_id']
    dialog._refresh()
    require(document['task_id'] == DEBUG and str(dialog.run_id) == run_id,
            'Visible run ID does not match the native debugger intent')

    rows = table_rows(dialog.stages)
    require(len(rows) == 4 and all(name in row[0].lower() for name, row in
                                  zip(('ghidra', 'frida', 'x64dbg'), rows)),
            'GUI stage table does not list the three reference engines')
    require([row[1] for row in rows] == ['Tamamlandı', 'Tamamlandı', 'Çalışıyor', 'Bekliyor']
            and all(row[2] == '1' for row in rows[:3]) and dialog.progress.value() == 2 and ticks[0] >= 3,
            'GUI did not render active progress while processing Qt events')
    proof['progress'] = dict(run_id=run_id, stages=rows, timer_ticks=ticks[0])
    require(dialog.grab().save(str(args.work / 'progress.png')), 'Could not save progress screenshot')

    profile = load_json(args.profile, private=True)
    registry = validate_profile(load_json(Path(profile['registry_profile']), private=True))
    cut_event = {'analysis.' + BRANCH_DEBUG: 'x64dbg_breakpoint',
                 'analysis.' + BEHAVIOR_DEBUG: 'x64dbg_read_hit_ready'}[document['operation']]
    payload = dict(profile=profile, scope=intent['scope'], scenario='control',
                   operation=document['operation_id'], cut_event=cut_event)
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(ssh, registry, args.python, WATCHER, payload, 75)
        (work / 'armed').touch(exist_ok=False)
        wait_for(app, future.done, 'Pinned Windows cut observer did not return', 80)
        rc, raw, stderr = future.result()
    (work / 'observer.stdout.json').write_bytes(raw)
    (work / 'observer.stderr.log').write_bytes(stderr)
    require(rc == 0, 'Pinned Windows cut observer failed. See the preserved observer logs.')
    cut = json.loads(raw.decode('utf-8-sig'))
    running = cut['at_cut']['status']
    require(running['id'] == document['operation_id'] and running['state'] == 'running'
            and running['receipt_sha'] is None
            and cut_event in {row['event'] for row in cut['at_cut']['events']},
            'Windows Control was not cut during the intended native event')
    require(len(cut['processes_after']) == 2 and all(row['exited'] for row in cut['processes_after'].values()),
            'Could not verify both owned Windows child exits')
    require(dialog.process.state() == QProcess.Running, 'Local test child exited before the pause')
    child_pid = int(dialog.process.processId())
    # This gated test child does not use the production CLI's SIGTERM handler.
    dialog.process.kill()
    wait_for(app, lambda: dialog.process.state() == QProcess.NotRunning,
             'SIGKILL did not interrupt the isolated local controller', 15)
    require(dialog.process.exitStatus() == QProcess.CrashExit
            and dialog.process.exitCode() == signal.SIGKILL, 'Expected SIGKILL of the isolated test child')
    state = Path(dialog.state_path)
    tasks, imports = task_rows(state, run_id)
    for task in (GHIDRA, FRIDA):
        row = tasks[task]
        require(row['state'] == 'completed' and row['attempts'] == 1 and row['receipt'] is not None,
                f'{task} was not durable before the cut')
    require(tasks[DEBUG] == dict(state='running', attempts=1, receipt=None) and imports == [FRIDA],
            'Local interruption must occur before x64dbg receipt import')
    proof['cut'] = dict(document=document, event=cut_event, observer=cut, local_pid=child_pid,
                        local_signal='SIGKILL', local_exit_code=dialog.process.exitCode(),
                        tasks=tasks, imports=imports)
    record = Path(dialog.job_dir) / 'run.json'
    require(record.is_file(), 'GUI did not persist a reopenable run record')
    return record, state, run_id


def resume_from_ui(app, dialog, args, run_id):
    QTest.mouseClick(dialog.resume_button, Qt.LeftButton)
    require(dialog.process.state() != QProcess.NotRunning, 'Reference resume did not start')
    wait_for(app, lambda: dialog.process.state() == QProcess.NotRunning,
             'Reference resume did not complete', args.timeout + 15)
    require(dialog.process.exitCode() == 0 and dialog.process.exitStatus() == QProcess.NormalExit,
            'Reference resume failed')
    dialog._refresh()
    report = json.loads(dialog.report_text.toPlainText())
    require(report['run_id'] == run_id and report['status'] == 'verified',
            'GUI report did not show the verified original run')
    stages = table_rows(dialog.stages)
    require(len(stages) == 4 and all(row[1:] == ['Tamamlandı', '1'] for row in stages)
            and dialog.progress.value() == 4,
            'GUI does not show four completed, single-attempt stages')
    evidence = table_rows(dialog.evidence_table)
    ids = {int(row[1].lstrip('#')) for row in evidence if row[1].lstrip('#').isdigit()}
    require(set(report['evidence_refs'].values()) <= ids,
            'GUI evidence table is missing referenced evidence IDs')
    return report, stages, evidence


def display_receipt(dialog, report, operation_id, screenshot=None):
    ref = report['evidence_refs']['x64dbg_receipt']
    row = next(index for index, values in enumerate(table_rows(dialog.evidence_table))
               if values[1] == str(ref))
    dialog.findChild(QTabWidget).setCurrentIndex(1)
    dialog.evidence_table.setCurrentCell(row, 1)
    evidence = json.loads(dialog.evidence_text.toPlainText())
    require(evidence['id'] == ref and evidence['kind'] == 'lab_completion_receipt'
            and evidence['payload']['receipt']['operation_id'] == operation_id,
            'Opened evidence did not display the authenticated native receipt')
    if screenshot is not None:
        require(dialog.grab().save(str(screenshot)), 'Could not save evidence detail screenshot')
    return ref


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('profile', 'target', 'engine', 'work'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--python', default=r'C:\Python311\python.exe')
    parser.add_argument('--timeout', type=float, default=240)
    args = parser.parse_args()
    for name in ('profile', 'target', 'engine'):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    args.work = args.work.resolve()
    for key in ('REHKC_CONFIG_DIR', 'REHKC_DATA_DIR'):
        value = os.environ.get(key)
        if not value or not Path(value).resolve().is_relative_to(args.work.parent):
            parser.error(f'{key} must point inside the private live test workspace')
    if os.environ.get('QT_QPA_PLATFORM') != 'offscreen':
        parser.error('QT_QPA_PLATFORM=offscreen is required')
    os.environ['REA_BIN_PATH'] = str(args.engine)
    args.work.mkdir(mode=0o700, parents=True, exist_ok=False)

    from rea_gui import ReaMainWindow
    from rehkc_reference_ui import ReferenceDialog

    app = QApplication([])
    app.setQuitOnLastWindowClosed(False)
    ticks = [0]
    timer = QTimer()
    timer.timeout.connect(lambda: ticks.__setitem__(0, ticks[0] + 1))
    timer.start(25)
    proof = dict(schema='rea.reference-ui-live-proof/1', status='incomplete', qt_platform=app.platformName())
    windows = []
    dialogs = []
    try:
        # Unrelated model and catalog discovery stay out of this GUI proof.
        with patch.object(ReaMainWindow, '_refresh_models'), patch.object(ReaMainWindow, '_refresh_command_catalog'):
            window = ReaMainWindow()
            windows.append(window)
            window.show()
            dialog = open_reference(app, window, ReferenceDialog)
            dialogs.append(dialog)
            choose_path(dialog.browse_target, dialog.target_edit, args.target)
            choose_path(dialog.browse_profile, dialog.profile_edit, args.profile)
            choose_path(dialog.browse_engine, dialog.engine_edit, args.engine)
            record, state, run_id = launch_cut(app, dialog, args, proof, ticks)
            dialog.close()
            dialogs.remove(dialog)
            window.close()
            windows.remove(window)
            app.processEvents()

            reopened = ReaMainWindow()
            windows.append(reopened)
            reopened.show()
            resumed = open_reference(app, reopened, ReferenceDialog)
            dialogs.append(resumed)
            require(resumed is not dialog, 'Resume must use a new GUI dialog')
            choose_record(resumed, record)
            require(str(resumed.run_id) == run_id and Path(resumed.state_path) == state,
                    'Reopening the GUI run record changed the durable identity')
            report, stages, evidence = resume_from_ui(app, resumed, args, run_id)
            initial = completed_proof(args, state, report)
            debug = initial['native'][DEBUG]
            cut = proof['cut']
            require(debug['operation_id'] == cut['document']['operation_id']
                    and debug['session'] == cut['observer']['at_cut']['status']['session'],
                    'Resume did not import the same Executor operation')
            require(all(initial['task_receipts'][task] == cut['tasks'][task]['receipt']
                        for task in (GHIDRA, FRIDA)), 'Pre-cut task receipts changed')
            require(set(initial['task_receipts']) == {GHIDRA, FRIDA, DEBUG, CORRELATION},
                    'Completed proof is missing a reference stage')
            require(resumed.grab().save(str(args.work / 'verified.png')), 'Could not save report screenshot')
            visible_receipt = display_receipt(resumed, report, debug['operation_id'], args.work / 'provenance.png')
            proof['resumed'] = dict(report=report, stages=stages, evidence=evidence,
                                    visible_receipt=visible_receipt, attestation=initial)
            before = snapshot(state, run_id)
            repeated, _, _ = resume_from_ui(app, resumed, args, run_id)
            after = completed_proof(args, state, repeated)
            require(repeated == report and after == initial and snapshot(state, run_id) == before,
                    'Repeated GUI resume changed the report, evidence or dispatch counts')
            proof['repeat'] = after

            resumed.close()
            dialogs.remove(resumed)
            reopened.close()
            windows.remove(reopened)
            app.processEvents()
            offline_window = ReaMainWindow()
            windows.append(offline_window)
            offline_window.show()
            offline = open_reference(app, offline_window, ReferenceDialog)
            dialogs.append(offline)
            with patch.object(offline, '_command', side_effect=AssertionError('Offline viewer launched a child')) as command, \
                    patch('rea_lab_client.LabTools.from_config',
                          side_effect=AssertionError('Offline viewer connected to a Worker')) as lab:
                choose_record(offline, record)
                require(json.loads(offline.report_text.toPlainText()) == report,
                        'Offline reopen did not display the committed original report')
                offline_receipt = display_receipt(offline, report, debug['operation_id'])
                require(offline_receipt == visible_receipt and not command.called and not lab.called
                        and offline.process.state() == QProcess.NotRunning,
                        'Offline viewer changed the receipt or started a controller')
            require(snapshot(state, run_id) == before, 'Offline view changed the durable workflow')
            proof['offline_reopen'] = dict(run_id=run_id, visible_receipt=offline_receipt,
                                           report_matches=True, controller_launched=False,
                                           worker_connected=False, sqlite_unchanged=True)
            proof['status'] = 'passed'
            print(json.dumps(dict(status='passed', run_id=run_id, gui_repeat_resumes=1)))
    finally:
        timer.stop()
        for dialog in dialogs:
            if dialog.process.state() != QProcess.NotRunning:
                dialog.process.kill()
                dialog.process.waitForFinished(5000)
            dialog.close()
        for window in windows:
            window.close()
        app.processEvents()
        save(args.work / 'proof.json', proof)


if __name__ == '__main__':
    main()
