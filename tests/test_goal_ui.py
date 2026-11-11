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
