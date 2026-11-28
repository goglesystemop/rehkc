"""Qt/SQLite contracts for the goal workflow. No real model in unit tests."""
import json,os,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
os.environ['QT_QPA_PLATFORM']='offscreen'
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app')]
from PyQt5.QtWidgets import QApplication
from rehkc_goal_ui import GoalDialog
from rehkc_goal_state import read_state
from rea_orchestrator import EvidenceStore
from rea_operations import fingerprint
from rea_durable_analysis import registry_for,local_authority
from rea_run_coordinator import RunCoordinator

class GoalTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):cls.app=QApplication.instance() or QApplication([])
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
  self.env=patch.dict(os.environ,REHKC_DATA_DIR=str(self.root/'data'));self.env.start();self.addCleanup(self.env.stop)
  self.d=GoalDialog();self.addCleanup(self.d.close)
 def journal(self, workflow='rea.goal-static/1'):
  target=self.root/'target';target.write_bytes(b'benign input')
  state=self.root/'state.sqlite';store=EvidenceStore(state);reg=registry_for()
  c=RunCoordinator(target,store,reg,local_authority(reg),configuration={'workflow':workflow,'goal':'inspect'})
  return state,store,c
 def test_target_picker_includes_elf_by_default(self):
  with patch('rehkc_reference_ui.QFileDialog.getOpenFileName',return_value=('/tmp/known.elf','')) as picker:
   self.d.browse_target.click()
  self.assertIn('*.elf',picker.call_args.args[3].split(';;')[0])
  self.assertEqual(self.d.target_edit.text(),'/tmp/known.elf')

 def test_widgets_and_opaque_argv(self):
  self.d.goal_edit.setText('a ; $(do-not-run)')
  p,args=self.d._command(['--goal',self.d.goal_edit.text()])
  self.assertIn('rea_goal_analysis.py',args[3]);self.assertEqual(args[-1],'a ; $(do-not-run)')
  self.assertEqual(self.d.provider.currentText(),'lmstudio')
 def test_missing_input_and_nonlocal_endpoint_refused(self):
  self.d.start();self.assertIsNone(self.d.job_dir)
  from rea_model_adapter import LocalModelAdapter
  with self.assertRaises(ValueError):LocalModelAdapter('lmstudio','http://example.com','m')
 def test_record_roundtrip_and_same_resume_id(self):
  target=self.root/'a file.elf';target.write_bytes(b'inert')
  engine=self.root/'engine';engine.write_bytes(b'not executed')
  self.d.target_edit.setText(str(target));self.d.engine_edit.setText(str(engine));self.d.goal_edit.setText('inspect');self.d.model.setText('chosen-model')
  with patch.object(self.d,'_launch'):self.d.start()
  record=self.d.job_dir/'run.json';r=json.loads(record.read_text());r['run_id']='a'*32;record.write_text(json.dumps(r))
  self.d.new();self.d.open_record(record)
  self.assertEqual(self.d.run_id,'a'*32)
  with patch.object(self.d,'_launch') as launch:self.d.resume();launch.assert_called_once_with(resume=True)
 def test_distinct_workflow_refused(self):
  state,store,c=self.journal('reference')
  try:
   with self.assertRaises(ValueError):read_state(state)
  finally:c.close();store.close()
 def test_report_integrity_and_evidence_links(self):
  state,store,c=self.journal()
  try:
   value={'run_id':c.run_id,'target_sha256':c.master.digest,'status':'partial','goal_verified':False}
   store.append(c.run_id,c.master.digest,'master','llm_run_finished',value)
   c.journal.checkpoint(c.run_id,'llm-final',value,c.owner,c.fence)
   self.assertEqual(read_state(state)['report'],value)
   store.db.execute("UPDATE evidence SET payload='{}'");store.db.commit()
   with self.assertRaises(ValueError):read_state(state)
  finally:c.close();store.close()
 def test_foreign_record_refused(self):
  path=self.root/'run.json';path.write_text(json.dumps({'schema':'rea.reference-ui/1'}));path.chmod(0o600)
  self.d.open_record(path);self.assertIsNone(self.d.job_dir)

 def test_changed_ida_configuration_rejected_before_launch(self):
  b=dict(lab_id='1'*32,enrollment_sha256='2'*64)
  profile=dict(schema='rea.lab-ida-profile/1',**b,endpoint='http://127.0.0.1:18737/mcp',
      unit='fixture.service',remote_port=8737,operations=['analysis.ida_pseudocode'],
      targets={'3'*64:dict(database=r'C:\copy\fixture.i64',input_path=r'C:\source\fixture.exe',isolated_copy=True)})
  spec=dict(profile=profile,allow_isolated_open=False)
  record=dict(lab_selection={'binding':b},lab_ida=spec,lab_ida_sha256=fingerprint(spec),ida_procedure='0x1234')
  path=self.root/'lab-ida-config.json'
  path.write_text(json.dumps(spec));path.chmod(0o600)
  self.assertEqual(self.d._saved_ida(record,self.root),path)
  path.write_text(json.dumps(dict(spec,allow_isolated_open=True)))
  with self.assertRaisesRegex(ValueError,'değişmiş'):self.d._saved_ida(record,self.root)
  good_sidecar=dict(endpoint=profile['endpoint'],route=dict(unit='fixture.service',forward='127.0.0.1:18737:127.0.0.1:8737'),
      databases={'3'*64:r'C:\copy\fixture.i64'},inputs={'3'*64:r'C:\source\fixture.exe'},instances={'3'*64:'inst1'})
  self.d._check_ida_state(record,{'lab_ida':spec,'procedure':'0x1234','lab_worker':{'ida_sidecar':good_sidecar}},'3'*64)
  with self.assertRaisesRegex(ValueError,'SQLite'):self.d._check_ida_state(record,{'lab_ida':spec,'procedure':'wrong','lab_worker':{'ida_sidecar':good_sidecar}},'3'*64)
  bad_sidecar=dict(good_sidecar,endpoint='http://127.0.0.1:9999/mcp')
  with self.assertRaisesRegex(ValueError,'sidecar'):self.d._check_ida_state(record,{'lab_ida':spec,'procedure':'0x1234','lab_worker':{'ida_sidecar':bad_sidecar}},'3'*64)
  bad_db=dict(good_sidecar,databases={'3'*64:r'C:\other\wrong.i64'})
  with self.assertRaisesRegex(ValueError,'hedef veya instance'):self.d._check_ida_state(record,{'lab_ida':spec,'procedure':'0x1234','lab_worker':{'ida_sidecar':bad_db}},'3'*64)

 def test_ida_report_rendering_and_offline_completed_reopen_starts_no_qprocess(self):
  sha='3'*64
  b=dict(lab_id='1'*32,enrollment_sha256='2'*64,worker={'os':'Windows','worker_id':'4'*32,'machine_id':'5'*32})
  profile=dict(schema='rea.lab-ida-profile/1',lab_id='1'*32,enrollment_sha256='2'*64,
      endpoint='http://127.0.0.1:18737/mcp',unit='rea-ida.service',remote_port=8737,
      operations=['analysis.ida_pseudocode'],
      targets={sha:dict(database=r'C:\copy\notepad.exe.i64',input_path=r'C:\source\notepad.exe',isolated_copy=True)})
  spec=dict(profile=profile,allow_isolated_open=True)
  sidecar=dict(endpoint=profile['endpoint'],route=dict(unit='rea-ida.service',forward='127.0.0.1:18737:127.0.0.1:8737'),
      databases={sha:r'C:\copy\notepad.exe.i64'},inputs={sha:r'C:\source\notepad.exe'},instances={sha:'inst42'})
  run_id='a'*32
  self.d.job_dir=self.root;self.d.state_path=self.root/'state.sqlite';self.d.run_id=run_id
  self.d.record={'schema':'rea.goal-static/1','model':'','provider':'lmstudio','base':'http://127.0.0.1:1234','engine':'',
                 'target':'/fixture/notepad.exe','goal':'IDA pseudocode · 0x14000ad5c','cloud_model':'','run_id':run_id,
                 'lab_selection':{'profile':'/fixture/enroll.json','binding':b},
                 'lab_ida':spec,'lab_ida_sha256':fingerprint(spec),'ida_procedure':'0x14000ad5c'}
  report={'run_id':run_id,'target_sha256':sha,'status':'partial','goal_verified':False,'mode':'lab-ida-static',
      'result':{'engine':'ida','operation':'ida_pseudocode','address':'0x14000ad5c','evidence_ref':2,
          'result':{'name':'WinMain','address':'0x14000ad5c','text':'int __stdcall WinMain() { return 0; }'},
          'provenance':{'source':'official Hex-Rays IDA MCP','server':{'name':'ida','version':'20261028.0.3'},
              'endpoint':'http://127.0.0.1:18737/mcp','transport':'streamable-http','protocol':'2025-03-26',
              'template_version':'rea.ida-read/1','domain_reference_version':'0.6.0'},
          'lab_operation':{'operation_id':'9'*64,'identity':{'run_id':run_id,'task_id':'lab-ida-pseudocode',
              'target_sha256':sha,'operation':'analysis.ida_pseudocode','procedure':'0x14000ad5c',
              'lab':{'lab_id':'1'*32,'worker_id':'4'*32,'machine_id':'5'*32},
              'database':{'path':r'C:\copy\notepad.exe.i64','instance':'inst42','input_path':r'C:\source\notepad.exe'},
              'route':{'unit':'rea-ida.service','forward':'127.0.0.1:18737:127.0.0.1:8737'}}}}}
  state={'run_id':run_id,'target_path':'/fixture/notepad.exe','target_sha256':sha,
      'configuration':{'goal':'IDA pseudocode · 0x14000ad5c','mode':'lab-ida-static','lab_selection':b,
          'lab_ida':spec,'procedure':'0x14000ad5c','lab_worker':{'ida_sidecar':sidecar}},
      'tasks':{'lab-ida-pseudocode':{'state':'completed','attempts':1,'receipt':4,'error':None}},
      'report':report,'state':'completed',
      'evidence':[{'id':1,'agent':'lab','kind':'lab_ida_completion','payload':{}},
                  {'id':2,'agent':'lab','kind':'static_provider_observation','payload':{}},
                  {'id':3,'agent':'lab','kind':'tool_result','payload':{}},
                  {'id':4,'agent':'coordinator','kind':'operation_receipt','payload':{}},
                  {'id':5,'agent':'lab','kind':'lab_ida_finished','payload':report}]}
  with patch('rehkc_goal_ui.read_state',return_value=state):
   self.d._refresh()
   text=self.d.report_text.toPlainText()
   for expected in ('WinMain','0x14000ad5c',sha,'1'*32,'4'*32,'inst42','official Hex-Rays IDA MCP',
                    '20261028.0.3','operation_receipt #4','functional_equivalence_verified=false',
                    'int __stdcall WinMain() { return 0; }'):
    self.assertIn(expected,text)
   with patch.object(self.d,'_launch',side_effect=AssertionError('offline completed must not launch QProcess')):
    self.d.resume()

 def test_goal_dialog_rejects_incompatible_task_contract_for_ida(self):
  import hashlib
  target=self.root/'pe.exe';target.write_bytes(b'MZ'+b'\x00'*32)
  sha=hashlib.sha256(target.read_bytes()).hexdigest()
  enroll=self.root/'enroll.json';enroll.write_text(json.dumps(dict(
      endpoint='https://lab.example.invalid/rpc',expected_worker_id='1'*32,token_file=str(self.root/'k'),client_id='t')))
  enroll.chmod(0o600)
  from rea_lab_selection import enrollment
  b=dict(lab_id='1'*32,enrollment_sha256=enrollment(enroll)[2],worker={'os':'Windows'})
  profile=dict(schema='rea.lab-ida-profile/1',lab_id='1'*32,enrollment_sha256=b['enrollment_sha256'],
      endpoint='http://127.0.0.1:18737/mcp',unit='ida.service',remote_port=8737,
      operations=['analysis.ida_pseudocode'],
      targets={sha:dict(database=r'C:\iso\pe.i64',input_path=r'C:\src\pe.exe',isolated_copy=True)})
  self.d.target_edit.setText(str(target))
  self.d._set_lab(dict(profile=str(enroll),binding=b),profile)
  self.d.ida_procedure.setText('WinMain')
  self.d.task_form.engine.setCurrentIndex(self.d.task_form.engine.findData('ghidra'))
  with patch.object(self.d,'_launch',side_effect=AssertionError('must not launch')):
   self.d.start()
  self.assertIsNone(self.d.job_dir)
  self.assertIn('uyuşmuyor',self.d.status_label.text())

 def test_grounded_summary_precedes_explicitly_unverified_raw_model(self):
  self.d.job_dir=self.root;self.d.state_path=self.root/'state.sqlite';self.d.run_id='a'*32
  self.d.record={'model':'test','provider':'lmstudio','base':'http://127.0.0.1:1234','engine':'/fixture/engine',
                 'target':'/fixture/target','goal':'inspect'}
  report={'narrative':{'text':'checksum(3): sınırlı bağımsız statik sonuç 18.'},
          'critic_assessment':{'rationale':'Ghidra has a bug and returns 15.'}}
  state={'run_id':'a'*32,'target_path':'/fixture/target','configuration':{'goal':'inspect','model':{'provider':'lmstudio','origin':'http://127.0.0.1:1234','model':'test'},
      'engine':{'path':'/fixture/engine'}},'tasks':{},'report':report,'state':'completed','evidence':[]}
  with patch('rehkc_goal_ui.read_state',return_value=state):self.d._refresh()
  primary,raw=self.d.report_text.toPlainText().split('HAM MODEL KAYITLARI',1)
  self.assertIn('sonuç 18',primary);self.assertNotIn('Ghidra has a bug',primary);self.assertIn('Ghidra has a bug',raw)

if __name__=='__main__':unittest.main()
