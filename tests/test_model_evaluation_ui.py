"""Offscreen UI separation, no model or tool requests."""
import json,os,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
os.environ['QT_QPA_PLATFORM']='offscreen'
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
from PyQt5.QtWidgets import QApplication
from PyQt5.QtCore import QProcess
from rehkc_model_evaluation_ui import ModelEvaluationDialog
import test_model_evaluation as fixtures

class UI(unittest.TestCase):
 @classmethod
 def setUpClass(cls):cls.app=QApplication.instance() or QApplication([])
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);self.root=Path(self.t.name)
  p=patch.dict(os.environ,REHKC_DATA_DIR=str(self.root/'private'));p.start();self.addCleanup(p.stop)
  self.d=ModelEvaluationDialog();self.addCleanup(self.d.close)
 def test_constructor_no_evaluation_and_no_model_probe(self):
  self.assertIsNone(self.d.work);self.assertEqual(self.d.process.processId(),0);self.assertFalse(self.d.resume_button.isEnabled())
 def test_missing_policy_never_launches(self):
  with patch.object(self.d.process,'start') as start:self.d.start();start.assert_not_called()
  self.assertIn('Başlatılamadı',self.d.status.text())
 def test_manual_eval_uses_own_directory_and_pinned_policy(self):
  f=fixtures.EvalTests();f.setUp();self.addCleanup(f.doCleanups);policy=self.root/'profiles.json';policy.write_text(json.dumps(f.policy()))
  self.d.engine.setText(str(f.engine));self.d.policy_path.setText(str(policy))
  with patch.object(self.d.process,'start') as start:self.d.start();start.assert_called_once()
  self.assertIn('model-evaluations',str(self.d.work));args=self.d.process.arguments();self.assertIn('rea_model_evaluation.py',args[3]);self.assertNotIn('rea_goal_analysis.py',' '.join(args))
  self.assertEqual((self.d.work/'evaluation-policy.json').stat().st_mode&0o777,0o600)
 def test_readonly_open_report_and_suggestions_no_worker(self):
  f=fixtures.EvalTests();f.setUp();self.addCleanup(f.doCleanups);r=f.run_eval()
  with patch.object(self.d.process,'start') as start:(f.root/'evaluation.sqlite').write_bytes((f.root/'state.sqlite').read_bytes());(f.root/'evaluation.sqlite').chmod(0o600);self.d.open_record(f.root/'evaluation.sqlite');start.assert_not_called()
  self.assertEqual(self.d.run_id,r['run_id']);self.assertEqual(self.d.table.rowCount(),6);self.assertIn('policy_applied',self.d.details.toPlainText())
 def test_changed_policy_cannot_resume(self):
  f=fixtures.EvalTests();f.setUp();self.addCleanup(f.doCleanups);r=f.run_eval();(f.root/'evaluation.sqlite').write_bytes((f.root/'state.sqlite').read_bytes());(f.root/'evaluation.sqlite').chmod(0o600);self.d.open_record(f.root/'evaluation.sqlite')
  (self.d.work/'evaluation-policy.json').write_text('{}');(self.d.work/'evaluation-policy.json').chmod(0o600)
  with patch.object(self.d.process,'start') as start:self.d.resume();start.assert_not_called()
  self.assertIn('Devam reddedildi',self.d.status.text())
 def test_failed_start_recovers_controls(self):
  self.d.timer.start();self.d.process_error(QProcess.FailedToStart)
  self.assertFalse(self.d.timer.isActive());self.assertTrue(self.d.new_button.isEnabled());self.assertIn('başlatılamadı',self.d.status.text())
if __name__=='__main__':unittest.main()
