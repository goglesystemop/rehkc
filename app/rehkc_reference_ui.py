"""Desktop view of the existing durable reference CLI; no second scheduler."""
import json
from pathlib import Path
import re
import sys
import uuid

from PyQt5.QtCore import QProcess, QTimer, Qt
from PyQt5.QtWidgets import (QDialog, QFileDialog, QFormLayout, QHBoxLayout, QLabel,
                            QLineEdit, QPlainTextEdit, QProgressBar, QPushButton,
                            QTableWidget, QTableWidgetItem, QTabWidget, QVBoxLayout, QWidget)

from rea_lab_platform import get_platform
from rea_lab_registry import load_json
from rehkc_paths import data_dir
from rehkc_reference_state import read_evidence, read_state


SCHEMA = 'rea.reference-ui/1'
STAGES = [('reference/ghidra', 'Ghidra'), ('reference/frida', 'Frida'),
          ('reference/x64dbg', 'x64dbg'), ('debug/correlation', 'Korelasyon')]
STATES = {'waiting': 'Bekliyor', 'running': 'Çalışıyor', 'completed': 'Tamamlandı',
          'paused': 'Durakladı', 'failed': 'Hata', 'approval_required': 'İnceleme gerekiyor',
          'unknown': 'Sonuç belirsiz', 'cancelled': 'İptal edildi'}


class ReferenceDialog(QDialog):
    def __init__(self, parent=None, target='', engine=''):
        super().__init__(parent)
        self.setWindowTitle('REHKC — Referans analizi')
        self.resize(940, 760)
        self.job_dir = self.state_path = self.run_id = None
        self.record = self.snapshot = None
        self._output = self._errors = b''
        self._displayed_report = None
        self._stopping = False
        self.process = QProcess(self)
        self.process.readyReadStandardOutput.connect(self._drain)
        self.process.readyReadStandardError.connect(self._drain)
        self.process.finished.connect(self._finished)
        self.process.errorOccurred.connect(self._process_error)
        layout = QVBoxLayout(self)
        note = QLabel('Ghidra → Frida → x64dbg → kanıt korelasyonu. '
                      'Yalnız onaylı, kaynağı bilinen iki PE örneği ve hedefe kayıtlı Worker profili desteklenir. '
                      'Bu akış model çağırmaz.')
        note.setWordWrap(True)
        layout.addWidget(note)
        form = QFormLayout()
        for key, label, value, pattern in (
                ('target', 'Hedef PE', target, 'Windows PE (*.exe *.dll);;Tüm dosyalar (*)'),
                ('profile', 'Worker profili', '', 'Worker profili (*.json)'),
                ('engine', 'REA motoru', engine, 'Tüm dosyalar (*)')):
            edit, button = QLineEdit(str(value)), QPushButton('Seç…')
            setattr(self, key + '_edit', edit)
            setattr(self, 'browse_' + key, button)
            row = QHBoxLayout()
            row.addWidget(edit)
            row.addWidget(button)
            form.addRow(label, row)
            button.clicked.connect(lambda checked=False, e=edit, p=pattern: self._choose(e, p))
        layout.addLayout(form)
        controls = QHBoxLayout()
        for key, label, callback in (
                ('open', 'Kayıt aç…', self._choose_record), ('new', 'Yeni analiz', self.new),
                ('start', 'Başlat', self.start), ('resume', 'Aynı görevden devam', self.resume),
                ('stop', 'Yerel işlemi duraklat', self.pause)):
            button = QPushButton(label)
            setattr(self, key + '_button', button)
            button.clicked.connect(callback)
            controls.addWidget(button)
        layout.addLayout(controls)
        self.run_label = QLabel('Henüz görev yok')
        self.run_label.setTextFormat(Qt.PlainText)
        self.run_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.run_label.setWordWrap(True)
        layout.addWidget(self.run_label)
        self.status_label = QLabel('Hedef ve Worker profili seçin.')
        self.status_label.setTextFormat(Qt.PlainText)
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)
        self.progress = QProgressBar()
        self.progress.setRange(0, len(STAGES))
        self.progress.setFormat('%v / %m adım tamamlandı')
        layout.addWidget(self.progress)
        self.stages = QTableWidget(len(STAGES), 3)
        self.stages.setHorizontalHeaderLabels(['Adım', 'Kalıcı durum', 'Deneme'])
        self.stages.setEditTriggers(QTableWidget.NoEditTriggers)
        self.stages.horizontalHeader().setStretchLastSection(True)
        self.stages.setFixedHeight(155)
        layout.addWidget(self.stages)
        tabs = QTabWidget()
        self.report_text = QPlainTextEdit()
        self.report_text.setReadOnly(True)
        tabs.addTab(self.report_text, 'Kanıt raporu')
        evidence = QWidget()
        evidence_layout = QVBoxLayout(evidence)
        self.evidence_table = QTableWidget(0, 3)
        self.evidence_table.setHorizontalHeaderLabels(['Kaynak', 'Kanıt ID', 'Tür'])
        self.evidence_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.evidence_table.horizontalHeader().setStretchLastSection(True)
        self.evidence_table.itemSelectionChanged.connect(self._show_evidence)
        self.evidence_text = QPlainTextEdit()
        self.evidence_text.setReadOnly(True)
        evidence_layout.addWidget(self.evidence_table)
        evidence_layout.addWidget(self.evidence_text)
        tabs.addTab(evidence, 'Kanıtlar ve provenance')
        self.log_text = QPlainTextEdit()
        self.log_text.setReadOnly(True)
        tabs.addTab(self.log_text, 'İşlem günlüğü')
        layout.addWidget(tabs)
        self.close_button = QPushButton('Kapat')
        self.close_button.clicked.connect(self.close)
        layout.addWidget(self.close_button)
        self.timer = QTimer(self)
        self.timer.setInterval(250)
        self.timer.timeout.connect(self._refresh)
        self._render_tasks({})
        self._controls()

    @property
    def is_running(self):
        return self.process.state() != QProcess.NotRunning

    def _controls(self):
        running, selected = self.is_running, self.job_dir is not None
        for key in ('target', 'profile', 'engine'):
            getattr(self, key + '_edit').setReadOnly(running or selected)
            getattr(self, 'browse_' + key).setEnabled(not running and not selected)
        self.open_button.setEnabled(not running)
        self.new_button.setEnabled(not running)
        self.start_button.setEnabled(not running and not selected)
        self.resume_button.setEnabled(not running and bool(self.run_id))
        self.stop_button.setEnabled(running and not self._stopping)

    def _choose(self, edit, pattern):
        path, _ = QFileDialog.getOpenFileName(self, 'Dosya seç', edit.text(), pattern)
        if path:
            edit.setText(path)

    def _choose_record(self):
        path, _ = QFileDialog.getOpenFileName(self, 'Analiz kaydı aç',
                                             str(data_dir() / 'reference-runs'), 'Analiz kaydı (run.json)')
        if path:
            self.open_record(path)

    def _write_record(self):
        storage = get_platform().storage
        temporary, stream = storage.temporary_file(self.job_dir, 'record-')
        try:
            with stream:
                stream.write((json.dumps(self.record, ensure_ascii=False, indent=2) + '\n').encode())
                storage.flush_file(stream)
            storage.atomic_replace(temporary, self.job_dir / 'run.json')
            storage.flush_directory(self.job_dir)
        finally:
            temporary.unlink(missing_ok=True)

    def new(self):
        if self.is_running:
            return
        self.job_dir = self.state_path = self.run_id = None
        self.record = self.snapshot = self._displayed_report = None
        self.report_text.clear()
        self.evidence_table.setRowCount(0)
        self.evidence_text.clear()
        self.log_text.clear()
        self.run_label.setText('Henüz görev yok')
        self.status_label.setText('Yeni analiz için hedef ve Worker profili seçin.')
        self._render_tasks({})
        self._controls()

    def open_record(self, path):
        if self.is_running:
            return
        try:
            path = Path(path).absolute()
            if path.name != 'run.json' or not path.parent.is_dir():
                raise ValueError('run.json analiz kaydı seçilmeli')
            get_platform().storage.private_directory(path.parent)
            record = load_json(path, private=True)
            if (not isinstance(record, dict) or set(record) != {'schema', 'target', 'profile', 'engine', 'run_id'}
                    or record['schema'] != SCHEMA
                    or any(not isinstance(record[k], str) or not Path(record[k]).is_absolute()
                           for k in ('target', 'profile', 'engine'))
                    or record['run_id'] is not None and not re.fullmatch('[a-f0-9]{32}', record['run_id'])):
                raise ValueError('Geçersiz analiz kaydı')
            state = read_state(path.parent / 'state.sqlite', with_report=True)
            if state and record['run_id'] and state['run_id'] != record['run_id']:
                raise ValueError('Kayıt ile SQLite RUN_ID eşleşmiyor')
            if state and Path(state['target_path']) != Path(record['target']):
                raise ValueError('Kayıt ile SQLite hedefi eşleşmiyor')
            self.new()
            self.job_dir, self.state_path = path.parent, path.parent / 'state.sqlite'
            self.record, self.run_id = record, record['run_id']
            for key in ('target', 'profile', 'engine'):
                getattr(self, key + '_edit').setText(record[key])
            self.status_label.setText('Kayıt açıldı. Devam, aynı hedef ve sabit yapılandırmayı doğrular.')
            self._refresh()
            self._controls()
        except (ValueError, OSError, TypeError) as exc:
            self.status_label.setText('Kayıt açılamadı: ' + str(exc))

    def start(self):
        if self.is_running or self.job_dir is not None:
            return
        try:
            paths = {key: Path(getattr(self, key + '_edit').text().strip()).resolve(strict=True)
                     for key in ('target', 'profile', 'engine')}
            if any(not path.is_file() for path in paths.values()):
                raise ValueError('Hedef, profil ve motor için normal dosya seçilmeli')
            storage = get_platform().storage
            root = storage.private_directory(data_dir() / 'reference-runs')
            self.job_dir = storage.private_directory(root / uuid.uuid4().hex)
            self.state_path = self.job_dir / 'state.sqlite'
            self.record = dict(schema=SCHEMA, **{k: str(v) for k, v in paths.items()}, run_id=None)
            self._write_record()
            self._launch()
        except (ValueError, OSError) as exc:
            self.status_label.setText('Başlatılamadı: ' + str(exc))
            self._controls()

    def resume(self):
        if not self.is_running and self.run_id:
            self._launch(resume=True)

    def _command(self, argv):
        return sys.executable, ['-E', '-s', '-B', str(Path(__file__).with_name('rea_reference_analysis.py')), *argv]

    def _launch(self, resume=False):
        self._output = self._errors = b''
        self._stopping = False
        arguments = [self.record['target'], '--state', str(self.state_path),
                     '--lab-config', self.record['profile'], '--engine', self.record['engine']]
        if resume:
            arguments += ['--resume', self.run_id]
        program, arguments = self._command(arguments)
        self.process.setProgram(program)
        self.process.setArguments(arguments)
        self.status_label.setText('Aynı görev ve kaynaklar doğrulanıyor…' if resume else 'Analiz başlatılıyor…')
        self.process.start()
        self.timer.start()
        self._controls()

    def pause(self):
        if self.is_running and not self._stopping:
            self._stopping = True
            self.status_label.setText('Yerel işlem kapanıyor. Windows işlemi tamamlanabilir; devamda receipt uzlaştırılacak.')
            self.process.terminate()
            self._controls()

    def _drain(self):
        self._output = (self._output + bytes(self.process.readAllStandardOutput()))[-2 * 1024**2:]
        self._errors = (self._errors + bytes(self.process.readAllStandardError()))[-65536:]
        self.log_text.setPlainText(self._errors.decode('utf-8', 'replace'))

    def _process_error(self, error):
        if error == QProcess.FailedToStart:
            self.timer.stop()
            self.status_label.setText('İstemci başlatılamadı: ' + self.process.errorString())
            self._controls()

    def _finished(self, code, exit_status):
        self.timer.stop()
        self._drain()
        self._refresh()
        if exit_status == QProcess.CrashExit:
            self.status_label.setText('Yerel istemci kesildi. Kanıtlar korundu; aynı görevden devam edebilirsiniz.')
        elif code not in (0, 2):
            self.status_label.setText('İşlem tamamlanamadı. İşlem günlüğünü inceleyin; mevcut kayıt korundu.')
        else:
            try:
                result = json.loads(self._output)
                if (not isinstance(result, dict) or result.get('schema') != 'rea.reference-analysis/1'
                        or result.get('run_id') != self.run_id or not self.snapshot
                        or result.get('target_sha256') != self.snapshot['target_sha256']):
                    raise ValueError('Result identity mismatch')
                if result.get('status') == 'paused':
                    self.status_label.setText('Durakladı: ' + str(result.get('reason', 'Kaynak uzlaştırması gerekli')))
                elif not self.snapshot or not self.snapshot.get('report'):
                    raise ValueError('Kalıcı doğrulanmış rapor bulunamadı')
                else:
                    if result != dict(self.snapshot['report'], durable_state=self.snapshot['state']):
                        raise ValueError('İstemci yanıtı kalıcı raporla eşleşmiyor')
                    self.status_label.setText('Rapor: ' + self.snapshot['report']['status']
                                              + ' — yalnız raporda belirtilen girdiler ve kapsam.')
            except (ValueError, TypeError):
                self.status_label.setText('İstemci yanıtı doğrulanamadı. Kalıcı kaydı ve işlem günlüğünü inceleyin.')
        self._controls()

    def _render_tasks(self, tasks):
        for row, (key, label) in enumerate(STAGES):
            task = tasks.get(key, {})
            state = task.get('state', 'waiting')
            for column, value in enumerate((label, STATES.get(state, state), str(task.get('attempts', 0)))):
                self.stages.setItem(row, column, QTableWidgetItem(value))
        self.progress.setValue(sum(tasks.get(key, {}).get('state') == 'completed' for key, _ in STAGES))

    def _refresh(self):
        if self.state_path is None:
            return
        try:
            state = read_state(self.state_path, with_report=True)
            if state is None:
                return
            if self.run_id and self.run_id != state['run_id']:
                raise ValueError('RUN_ID değişti; kayıt reddedildi')
            if Path(state['target_path']) != Path(self.record['target']):
                raise ValueError('Kayıt ile SQLite hedefi eşleşmiyor')
            if not self.run_id:
                self.run_id = state['run_id']
                self.record['run_id'] = self.run_id
                self._write_record()
            self.snapshot = state
            self.run_label.setText('RUN_ID: ' + self.run_id + '\nKayıt: ' + str(self.job_dir / 'run.json'))
            self._render_tasks(state['tasks'])
            report = state.get('report')
            if report and report != self._displayed_report:
                self._show_report(report)
            elif self.is_running and not self._stopping:
                self.status_label.setText('Analiz sürüyor — ' + STATES.get(state['state'], state['state']))
            self._controls()
        except (ValueError, OSError) as exc:
            self.status_label.setText('Kayıt doğrulanamadı: ' + str(exc))
            self.snapshot = None
            self.report_text.clear()
            self.evidence_table.setRowCount(0)
            self.evidence_text.clear()
            self._displayed_report = None

    def _show_report(self, report):
        self._displayed_report = report
        self.report_text.setPlainText(json.dumps(report, ensure_ascii=False, indent=2))
        self.status_label.setText('Rapor: ' + report['status'] + ' — yalnız raporda belirtilen girdiler ve kapsam.')
        refs = dict(report.get('evidence_refs', {}))
        refs.update({f'failure/{index + 1}': value['evidence_ref']
                     for index, value in enumerate(report.get('failures', []))})
        if report.get('report_evidence'):
            refs['report'] = report['report_evidence']
        self.evidence_table.setRowCount(len(refs))
        for row, (label, ref) in enumerate(refs.items()):
            evidence = read_evidence(self.state_path, self.run_id, ref)
            for column, value in enumerate((label, str(ref), evidence['kind'])):
                self.evidence_table.setItem(row, column, QTableWidgetItem(value))
        self.evidence_table.resizeColumnsToContents()

    def _show_evidence(self):
        row = self.evidence_table.currentRow()
        item = self.evidence_table.item(row, 1)
        if not item:
            return
        try:
            evidence = read_evidence(self.state_path, self.run_id, int(item.text()))
            self.evidence_text.setPlainText(json.dumps(evidence, ensure_ascii=False, indent=2))
        except (ValueError, OSError) as exc:
            self.evidence_text.setPlainText('Kanıt doğrulanamadı: ' + str(exc))

    def closeEvent(self, event):
        if self.is_running:
            self.pause()
            event.ignore()
        else:
            event.accept()


def install_reference_action(window):
    action = window.menuBar().addMenu('Analiz').addAction('Referans analizi…')
    action.setObjectName('reference_analysis')
    window.reference_dialog = None

    def show():
        if window.reference_dialog is None:
            window.reference_dialog = ReferenceDialog(window, getattr(window, 'target_path', ''),
                                                       window.settings.get('rea_bin', ''))
        window.reference_dialog.show()
        window.reference_dialog.raise_()
        window.reference_dialog.activateWindow()

    action.triggered.connect(show)
    return action
