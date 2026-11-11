"""Goal-oriented static agents in the existing desktop and durable CLI."""
import json
from pathlib import Path
import re
import sys
import uuid
from PyQt5.QtWidgets import QComboBox,QLineEdit,QLabel,QFileDialog,QTableWidgetItem,QPushButton,QPlainTextEdit
from PyQt5.QtCore import Qt,QProcess
from rehkc_reference_ui import ReferenceDialog,STATES
from rehkc_goal_state import read_state,SCHEMA
from rehkc_paths import data_dir
from rea_lab_platform import get_platform
from rea_lab_registry import load_json
from rea_model_adapter import LocalModelAdapter
from rea_decision_routing import decision_policy
from rea_operations import fingerprint


class GoalDialog(ReferenceDialog):
    def __init__(self,parent=None,target='',engine='',settings=None):
        super().__init__(parent,target,engine)
        self.setWindowTitle('REHKC — Amaç odaklı statik analiz')
        self.layout().itemAt(0).widget().setText('PE/ELF dosyanız ve analiz sorunuz için Planning → Analysis → Critic. '
            'Statik araçlar kullanılır. Hedef program çalıştırılmaz. Bulgular ve model yorumları kanıta bağlı gösterilir.')
        form=self.layout().itemAt(1).layout()
        form.labelForField(form.itemAt(3).layout()).setText('Analiz amacı')
        form.itemAt(0).widget().setText('Hedef PE/ELF')
        self.browse_target.clicked.disconnect()
        self.browse_target.clicked.connect(lambda:self._choose(self.target_edit,
            'Analiz hedefi (*.exe *.dll *.elf);;Tüm dosyalar (*)'))
        self.goal_edit=self.profile_edit
        self.goal_edit.setMaxLength(1500)
        self.browse_profile.hide()
        self.provider=QComboBox();self.provider.addItems(['lmstudio','ollama'])
        self.base=QLineEdit((settings or {}).get('server_base','http://127.0.0.1:1234'))
        self.model=QLineEdit((settings or {}).get('model',''))
        self.cloud_model=QLineEdit();self.cloud_model.setPlaceholderText('Boş: bulut kapalı. Dolu: yerel hata sonrası amaç + kanıt ID aktarımına izin.')
        form.addRow('Yerel sağlayıcı',self.provider);form.addRow('Yerel sunucu',self.base)
        form.addRow('Model kimliği',self.model);form.addRow('İzinli ChatGPT modeli (isteğe bağlı)',self.cloud_model)
        if (settings or {}).get('provider')=='ollama':self.provider.setCurrentText('ollama')
        self.provider.currentTextChanged.connect(lambda p:self.base.setText('http://127.0.0.1:'+('1234' if p=='lmstudio' else '11434')))
        self.routing_policy=None
        self.policy_button=QPushButton('Geçiş politikası seç…')
        self.policy_clear=QPushButton('Politikayı kaldır')
        self.policy_summary=QLabel('Model geçişi kapalı');self.policy_summary.setWordWrap(True)
        self.policy_summary.setTextFormat(Qt.PlainText)
        form.addRow('Kontrollü model geçişi',self.policy_button)
        form.addRow('',self.policy_clear);form.addRow('Politika özeti',self.policy_summary)
        self.policy_button.clicked.connect(self._choose_policy)
        self.policy_clear.clicked.connect(lambda:self.set_policy(None))
        self.routing_text=QPlainTextEdit()
        self.routing_text.setReadOnly(True)
        self.report_text.parentWidget().parentWidget().addTab(self.routing_text,'Model geçişleri')
        self.status_label.setText('Hedef, amaç ve yerel model kimliğini girin.')
        self.resize(1100,900)

    def _controls(self):
        super()._controls()
        if hasattr(self,'provider'):
            self.cloud_model.setEnabled(not self.is_running and self.job_dir is None and self.routing_policy is None)
            for widget in (self.provider,self.base,self.model,self.policy_button,self.policy_clear):widget.setEnabled(not self.is_running and self.job_dir is None)

    def new(self):
        super().new()
        self.set_policy(None)
        self.routing_text.clear()
        self.status_label.setText('Yeni görev için hedef, amaç ve model seçin.')

    def _choose_policy(self):
        path,_=QFileDialog.getOpenFileName(self,'Model geçiş politikası','','Politika (*.json)')
        if path:
            try:self.set_policy(load_json(Path(path),private=False))
            except (ValueError,OSError,TypeError,KeyError) as exc:self.status_label.setText('Politika reddedildi: '+str(exc))

    def set_policy(self,value):
        if self.is_running or self.job_dir:return
        policy=decision_policy(value) if value is not None else None
        self.routing_policy=policy
        if policy is None:self.policy_summary.setText('Model geçişi kapalı')
        else:
            lines=[p['provider']+' / '+p['model']+' → '+', '.join(p['tasks'])+'; öncelik '+str(p['priority']) for p in policy['profiles']]
            lines.append('Ortak bütçe: '+json.dumps(policy['limits'],ensure_ascii=False))
            lines.append('Bulut: '+('hedefe özel izin ve OAuth profili yapılandırılmış' if policy['cloud_consent'] and policy['cloud_auth_directory'] else 'izinli değil'))
            self.policy_summary.setText('\n'.join(lines))
        self.cloud_model.setEnabled(policy is None)

    def _choose_record(self):
        path,_=QFileDialog.getOpenFileName(self,'Statik görev kaydı',str(data_dir()/'goal-runs'),'Görev (run.json)')
        if path:self.open_record(path)

    def start(self):
        if self.is_running or self.job_dir:return
        try:
            target=Path(self.target_edit.text().strip()).resolve(strict=True)
            engine=Path(self.engine_edit.text().strip()).resolve(strict=True)
            if not target.is_file() or not engine.is_file():raise ValueError('Hedef ve motor dosyası seçilmeli')
            goal=self.goal_edit.text().strip()
            if not goal or len(goal)>1500 or not self.model.text().strip():raise ValueError('Amaç ve model kimliği gerekli')
            LocalModelAdapter(self.provider.currentText(),self.base.text().strip(),self.model.text().strip())
            if self.routing_policy and self.cloud_model.text().strip():raise ValueError('Geçiş politikası ile eski bulut alanı birlikte kullanılamaz')
            if self.routing_policy and self.routing_policy['cloud_consent']:
                import hashlib
                digest=hashlib.sha256(target.read_bytes()).hexdigest()
                if self.routing_policy['cloud_consent']['target_sha256']!=digest:raise ValueError('Bulut izni farklı hedefe ait')
            storage=get_platform().storage
            root=storage.private_directory(data_dir()/'goal-runs')
            self.job_dir=storage.private_directory(root/uuid.uuid4().hex)
            self.state_path=self.job_dir/'state.sqlite'
            self.record=dict(schema=SCHEMA,target=str(target),engine=str(engine),goal=goal,
                provider=self.provider.currentText(),base=self.base.text().strip(),model=self.model.text().strip(),
                cloud_model=self.cloud_model.text().strip(),run_id=None)
            if self.routing_policy:
                self.record['decision_policy']=self.routing_policy
                self.record['policy_sha256']=fingerprint(self.routing_policy)
                self._write_policy()
            self._write_record();self._launch()
        except (ValueError,OSError) as exc:self.status_label.setText('Başlatılamadı: '+str(exc))
        self._controls()

    def open_record(self,path):
        if self.is_running:return
        try:
            path=Path(path).absolute()
            if path.name!='run.json':raise ValueError('run.json seçin')
            get_platform().storage.private_directory(path.parent)
            record=load_json(path,private=True)
            keys={'schema','target','engine','goal','provider','base','model','cloud_model','run_id'}
            routed=bool(set(record)&{'decision_policy','policy_sha256'})
            if routed:keys|={'decision_policy','policy_sha256'}
            if set(record)!=keys or record['schema']!=SCHEMA:raise ValueError('Statik görev kaydı gerekli')
            if any(not isinstance(record[k],str) for k in keys-{'run_id','decision_policy'}):raise ValueError('Geçersiz kayıt')
            if not all(Path(record[k]).is_absolute() for k in ('target','engine')):raise ValueError('Tam dosya yolu gerekli')
            if record['run_id'] is not None and not re.fullmatch('[a-f0-9]{32}',record['run_id']):raise ValueError('Geçersiz RUN_ID')
            LocalModelAdapter(record['provider'],record['base'],record['model'])
            policy=decision_policy(record['decision_policy']) if routed else None
            if policy is not None:
                if policy!=record['decision_policy'] or fingerprint(policy)!=record['policy_sha256'] or record['cloud_model']:raise ValueError('Politika kimliği geçersiz')
                if load_json(path.parent/'decision-policy.json',private=True)!=policy:raise ValueError('Politika dosyası değişmiş')
            state=read_state(path.parent/'state.sqlite')
            if state and state['configuration'].get('decision_routing')!=policy:raise ValueError('Kalıcı politika eşleşmiyor')
            if state and (record['run_id'] not in (None,state['run_id']) or record['target']!=state['target_path']):raise ValueError('Kayıt kimliği eşleşmiyor')
            self.new();self.set_policy(policy);self.record=record;self.job_dir=path.parent;self.state_path=path.parent/'state.sqlite';self.run_id=record['run_id']
            self.provider.setCurrentText(record['provider'])
            for widget,key in ((self.target_edit,'target'),(self.engine_edit,'engine'),(self.goal_edit,'goal'),(self.base,'base'),(self.model,'model'),(self.cloud_model,'cloud_model')):widget.setText(record[key])
            self._refresh();self._controls()
        except (ValueError,OSError,TypeError) as exc:self.status_label.setText('Kayıt açılamadı: '+str(exc))

    def _write_policy(self):
        storage=get_platform().storage
        temporary,stream=storage.temporary_file(self.job_dir,'policy-')
        try:
            with stream:
                stream.write((json.dumps(self.record['decision_policy'],ensure_ascii=False,indent=2)+'\n').encode())
                storage.flush_file(stream)
            storage.atomic_replace(temporary,self.job_dir/'decision-policy.json');storage.flush_directory(self.job_dir)
        finally:temporary.unlink(missing_ok=True)

    def _command(self,argv):
        return sys.executable,['-E','-s','-B',str(Path(__file__).with_name('rea_goal_analysis.py')),*argv]

    def _launch(self,resume=False):
        self._output=self._errors=b'';self._stopping=False
        r=self.record
        args=[r['target'],'--state',str(self.state_path),'--engine',r['engine'],'--goal',r['goal'],
              '--provider',r['provider'],'--base',r['base'],'--model',r['model'],'--output-tokens','1024','--context','16384']
        args+=['--resume',self.run_id] if resume else ['--durable']
        if 'decision_policy' in r:
            try:
                policy=decision_policy(load_json(self.job_dir/'decision-policy.json',private=True))
                if policy!=r['decision_policy'] or fingerprint(policy)!=r['policy_sha256']:raise ValueError('Politika değişmiş')
            except (ValueError,OSError,KeyError,TypeError) as exc:
                self.status_label.setText('Devam reddedildi: '+str(exc));return
            args+=['--decision-policy',str(self.job_dir/'decision-policy.json')]
        if r['cloud_model']:args+=['--allow-cloud','--cloud-model',r['cloud_model']]
        program,args=self._command(args)
        self.process.setProgram(program);self.process.setArguments(args)
        self.status_label.setText('Ajan görevi başlatılıyor…');self.process.start();self.timer.start();self._controls()

    def _render_tasks(self,tasks):
        self.stages.setRowCount(len(tasks));self.progress.setRange(0,max(1,len(tasks)))
        self.progress.setValue(sum(t['state']=='completed' for t in tasks.values()))
        for row,(name,task) in enumerate(tasks.items()):
            for col,value in enumerate((name,STATES.get(task['state'],task['state']),str(task['attempts']))):self.stages.setItem(row,col,QTableWidgetItem(value))

    def _refresh(self):
        if not self.state_path:return
        try:
            state=read_state(self.state_path)
            if state is None:return
            if self.run_id and self.run_id!=state['run_id']:raise ValueError('RUN_ID değişti')
            if self.record['target']!=state['target_path'] or self.record['goal']!=state['configuration']['goal']:raise ValueError('Hedef/amaç eşleşmiyor')
            if not self.run_id:
                self.run_id=state['run_id'];self.record['run_id']=self.run_id;self._write_record()
            cfg=state['configuration'];identity=cfg['model']
            primary=identity.get('primary',identity)
            if any(primary.get(k)!=self.record[v] for k,v in (('provider','provider'),('origin','base'),('model','model'))):raise ValueError('Model yapılandırması eşleşmiyor')
            if cfg['engine']['path']!=self.record['engine']:raise ValueError('Motor yapılandırması eşleşmiyor')
            if cfg.get('decision_routing')!=self.record.get('decision_policy'):raise ValueError('Politika yapılandırması eşleşmiyor')
            self.snapshot=state
            events=[e for e in state['evidence'] if e['agent']=='model-router' or e['kind'] in ('model_failure','critic_quality_assessment','narrative_audit')]
            self.routing_text.setPlainText(json.dumps(dict(budget=state.get('consumed'),linked_runs=state.get('linked_runs',[]),events=events),ensure_ascii=False,indent=2))
            self.run_label.setText('RUN_ID: '+self.run_id+'\nKayıt: '+str(self.job_dir/'run.json'))
            self._render_tasks(state['tasks'])
            report=state['report']
            if report:
                from rea_narrative import render_report
                self.report_text.setPlainText(render_report(report))
            self.status_label.setText('Görev: '+STATES.get(state['state'],state['state'])+' — model yorumu bağımsız ispat değildir.')
            self.evidence_table.blockSignals(True)
            self.evidence_table.setRowCount(len(state['evidence']))
            for row,e in enumerate(state['evidence']):
                for col,value in enumerate((e['agent'],str(e['id']),e['kind'])):self.evidence_table.setItem(row,col,QTableWidgetItem(value))
            self.evidence_table.blockSignals(False);self._controls()
        except (ValueError,OSError) as exc:
            self.snapshot=None;self.routing_text.clear();self.report_text.clear();self.evidence_table.setRowCount(0);self.evidence_text.clear()
            self.status_label.setText('Kayıt doğrulanamadı: '+str(exc))

    def _show_evidence(self):
        row=self.evidence_table.currentRow();item=self.evidence_table.item(row,1)
        if not item or not self.snapshot:return
        value=next((e for e in self.snapshot['evidence'] if e['id']==int(item.text())),None)
        self.evidence_text.setPlainText(json.dumps(value,ensure_ascii=False,indent=2))

    def _finished(self,code,status):
        self.timer.stop();self._drain();self._refresh()
        if status==QProcess.CrashExit:self.status_label.setText('Yerel istemci kesildi. Aynı görevden devam kaydı korundu.')
        elif code!=0:self.status_label.setText('Görev tamamlanamadı; işlem günlüğünü inceleyin.')
        else:
            try:
                value=json.loads(self._output)
                if not isinstance(value,dict) or not self.snapshot or value.get('run_id')!=self.run_id or value.get('target_sha256')!=self.snapshot['target_sha256']:raise ValueError('Kimlik eşleşmiyor')
            except (ValueError,TypeError):self.status_label.setText('İstemci yanıtı doğrulanamadı; kalıcı kaydı inceleyin.')
        self._controls()


def install_goal_action(window):
    action=window.menuBar().addMenu('Otonom analiz').addAction('Amaç odaklı statik analiz…')
    action.setObjectName('goal_analysis');window.goal_dialog=None
    def show():
        if window.goal_dialog is None:window.goal_dialog=GoalDialog(window,getattr(window,'target_path',''),window.settings.get('rea_bin',''),window.settings)
        window.goal_dialog.show();window.goal_dialog.raise_();window.goal_dialog.activateWindow()
    action.triggered.connect(show)
