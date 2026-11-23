"""Manual, independent evaluation dialog. Normal analysis never opens or runs it."""
import json,sys,time,uuid
from pathlib import Path
from PyQt5.QtCore import QProcess,QTimer,Qt
from PyQt5.QtWidgets import QDialog,QVBoxLayout,QFormLayout,QLineEdit,QPushButton,QLabel,QPlainTextEdit,QHBoxLayout,QFileDialog,QTableWidget,QTableWidgetItem
from rea_model_evaluation import evaluation_policy,read_report,recommend,compare_reports
from rea_lab_registry import load_json
from rea_lab_platform import get_platform
from rea_operations import fingerprint
from rehkc_paths import data_dir

class ModelEvaluationDialog(QDialog):
    def __init__(self,parent=None,engine='',*,functional_only=False):
        super().__init__(parent);self.setWindowTitle('REHKC — Bağımsız model değerlendirmesi');self.resize(1000,760)
        self.functional_only=functional_only
        self.work=None;self.run_id=None;self.policy=None;self.output=b''
        layout=QVBoxLayout(self);note=QLabel('Yalnız elle başlatılır. Sabit, zararsız ELF örneğinde Planning / Analysis / Critic ölçülür. Hedef çalıştırılmaz. Model indirilmez veya yüklenmez; önceden yüklü yerel modeller kullanılır. Öneri görev politikasını değiştirmez.');note.setWordWrap(True);layout.addWidget(note)
        form=QFormLayout();self.engine=QLineEdit(engine);self.policy_path=QLineEdit();form.addRow('Geliştirme motoru',self.engine);form.addRow('Yerel model profilleri JSON',self.policy_path);layout.addLayout(form)
        controls=QHBoxLayout()
        for name,text,callback in [('select','Profilleri seç',self.choose),('start','Değerlendir',self.start),('open','Kayıt aç',self.open),('compare','Ölçümleri karşılaştır',self.compare),('resume','Aynı ölçümden devam',self.resume),('new','Yeni ölçüm',self.new),('stop','Yerel istemciyi durdur',self.stop)]:
            b=QPushButton(text);b.clicked.connect(callback);setattr(self,name+'_button',b);controls.addWidget(b)
        layout.addLayout(controls);self.status=QLabel('Değerlendirme normal analiz görevlerinden bağımsızdır.');self.status.setWordWrap(True);self.status.setTextFormat(Qt.PlainText);layout.addWidget(self.status)
        self.table=QTableWidget(0,4);self.table.setHorizontalHeaderLabels(['Model','Rol','Başarılı / toplam','İzlenen yanıt süreleri (sn)']);self.table.horizontalHeader().setStretchLastSection(True);self.table.setEditTriggers(QTableWidget.NoEditTriggers);layout.addWidget(self.table)
        self.details=QPlainTextEdit();self.details.setReadOnly(True);layout.addWidget(self.details)
        self.process=QProcess(self);self.process.readyReadStandardOutput.connect(self.drain);self.process.readyReadStandardError.connect(self.drain);self.process.finished.connect(self.finished);self.process.errorOccurred.connect(self.process_error)
        self.timer=QTimer(self);self.timer.setInterval(300);self.timer.timeout.connect(self.refresh);self.controls()
    def controls(self):
        running=self.process.state()!=QProcess.NotRunning
        for widget in (self.engine,self.policy_path,self.select_button):widget.setEnabled(not running and self.work is None)
        self.start_button.setEnabled(not running and self.work is None);self.resume_button.setEnabled(not running and self.run_id is not None)
        self.compare_button.setEnabled(not running);self.new_button.setEnabled(not running);self.open_button.setEnabled(not running);self.stop_button.setEnabled(running)
    def choose(self):
        path,_=QFileDialog.getOpenFileName(self,'Önceden yüklü yerel model profilleri','','JSON (*.json)')
        if path:self.policy_path.setText(path)
    def new(self):
        if self.process.state()!=QProcess.NotRunning:return
        self.work=self.run_id=self.policy=None;self.output=b'';self.table.setRowCount(0);self.details.clear();self.status.setText('Yeni bağımsız ölçüm');self.controls()
    def start(self):
        try:
            self.policy=evaluation_policy(load_json(Path(self.policy_path.text())))
            engine=Path(self.engine.text()).resolve(strict=True)
            if not engine.is_file():raise ValueError('Motor dosyası gerekli')
            self.engine.setText(str(engine));storage=get_platform().storage
            self.work=storage.private_directory(storage.private_directory(data_dir()/'model-evaluations')/uuid.uuid4().hex)
            self.launch()
        except (ValueError,OSError,TypeError,KeyError) as exc:self.status.setText('Başlatılamadı: '+str(exc))
        self.controls()
    def open(self):
        path,_=QFileDialog.getOpenFileName(self,'Model ölçüm kaydı',str(data_dir()/'model-evaluations'),'Ölçüm (evaluation.sqlite)')
        if path:self.open_record(path)
    def compare(self):
        paths,_=QFileDialog.getOpenFileNames(self,'Aynı corpus üzerinde tamamlanmış ölçümler',str(data_dir()/'model-evaluations'),'Ölçüm (evaluation.sqlite)')
        if not paths:return
        try:
            states=[read_report(p) for p in paths]
            if any(s['state']!='completed' or s['report'] is None for s in states):raise ValueError('Yalnız tamamlanmış ölçümler karşılaştırılabilir')
            report=compare_reports([s['report'] for s in states])
            self.details.setPlainText(json.dumps(report,ensure_ascii=False,indent=2))
            self.status.setText('Bağımsız ölçüm karşılaştırması; yeni test/model çağrısı yok. Çalışan görev politikası değiştirilmedi.')
        except (ValueError,OSError,TypeError,KeyError) as exc:self.status.setText('Karşılaştırma reddedildi: '+str(exc))
    def open_record(self,path):
        try:
            if Path(path).name!='evaluation.sqlite':raise ValueError('evaluation.sqlite seçin')
            state=read_report(Path(path));self.new();self.work=Path(path).resolve().parent
            self.functional_only=state['configuration'].get('purpose')=='functional_validation';self.policy=evaluation_policy(state['configuration']['policy']);self.run_id=state['run_id'];self.engine.setText(state['configuration']['engine']['path'])
            self.policy_path.setText('Kayıtla sabitlenmiş model profilleri');self.refresh();self.controls()
        except (ValueError,OSError,TypeError,KeyError) as exc:self.status.setText('Kayıt reddedildi: '+str(exc))
    def launch(self):
        policy=self.work/'evaluation-policy.json'
        if policy.exists():
            if evaluation_policy(load_json(policy,private=True))!=self.policy:raise ValueError('Sabit politika değiştirilmiş')
        else:
            storage=get_platform().storage;temporary,stream=storage.temporary_file(self.work,'policy-')
            try:
                with stream:stream.write(json.dumps(self.policy).encode());storage.flush_file(stream)
                storage.atomic_replace(temporary,policy);storage.flush_directory(self.work)
            finally:temporary.unlink(missing_ok=True)
        args=['-E','-s','-B',str(Path(__file__).with_name('rea_model_evaluation.py')),'--work',str(self.work),'--engine',self.engine.text(),'--policy',str(policy)]
        if self.functional_only:args+=['--functional-only']
        if self.run_id:args+=['--resume',self.run_id]
        self.output=b'';self.process.setProgram(sys.executable);self.process.setArguments(args);self.process.start();self.timer.start();self.controls()
    def resume(self):
        if self.process.state()!=QProcess.NotRunning or not self.run_id:return
        try:self.launch()
        except (ValueError,OSError) as exc:self.status.setText('Devam reddedildi: '+str(exc))
    def stop(self):self.process.terminate()
    def drain(self):
        self.output+=bytes(self.process.readAllStandardOutput());errors=bytes(self.process.readAllStandardError()).decode(errors='replace')
        if errors:self.details.appendPlainText(errors[-4000:])
    def refresh(self):
        if not self.work or not (self.work/'evaluation.sqlite').exists():return
        try:
            state=read_report(self.work/'evaluation.sqlite',initializing=self.process.state()!=QProcess.NotRunning)
            if state is None:
                self.status.setText('Veritabanı ve görev kaydı hazırlanıyor…');return
            self.run_id=state['run_id'];report=state['report']
            self.status.setText('RUN_ID: '+self.run_id+' — '+state['state']+' — '+str(len(state['results']))+' ölçüm. Sınırlı test; genel model üstünlüğü değildir.')
            if report:
                if report.get('origin')=='functional_validation':self.status.setText('Tek model işlev kontrolü — turnuva puanlarına ve aday önerilerine dahil edilmedi. RUN_ID: '+self.run_id)
                rows=[(m['profile']['model'],role,r['passed'],r['total'],r['elapsed']) for m in report['models'] for role,r in m['roles'].items()];self.table.setRowCount(len(rows))
                for i,row in enumerate(rows):
                    for j,value in enumerate((row[0],row[1],f'{row[2]} / {row[3]}',f'{row[4]:.2f}')):self.table.setItem(i,j,QTableWidgetItem(value))
                self.details.setPlainText(json.dumps(dict(recommendations={r:recommend(report,r) for r in ('planning','analysis','critic')},report=report),ensure_ascii=False,indent=2))
            self.controls()
        except (ValueError,OSError,TypeError,KeyError) as exc:self.status.setText('Kayıt okunamadı: '+str(exc))
    def process_error(self,error):
        if error==QProcess.FailedToStart:
            self.timer.stop();self.status.setText('İstemci başlatılamadı: '+self.process.errorString());self.controls()
    def finished(self,*args):
        self.timer.stop();self.drain();self.refresh();self.controls()
        if self.process.exitCode()!=0:self.status.setText(self.status.text()+' — İstemci durdu; hatayı ve kalıcı kaydı inceleyin.')
    def closeEvent(self,event):
        if self.process.state()!=QProcess.NotRunning:event.ignore();self.status.setText('Önce yerel istemciyi durdurun; kayıt korunur.')
        else:event.accept()
