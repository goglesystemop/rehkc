"""GUI policy identity and read-only linked-run contracts; scripted models only."""
import copy,json,os,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
os.environ['QT_QPA_PLATFORM']='offscreen'
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
from test_goal_ui import GoalTests
from test_critic_routing import setup,SOURCE
from rehkc_goal_ui import GoalDialog
from rehkc_goal_state import read_state,SCHEMA
from rea_durable_analysis import configuration_for
import subprocess

class RoutingUI(unittest.TestCase):
 setUpClass=GoalTests.__dict__['setUpClass'];setUp=GoalTests.setUp
 def policy(self):
  from test_quality_routing import profile
  p=profile('alternate');p['tasks']=['planning','analysis','critic']
  return dict(schema='rea.decision-routing/1',profiles=[p],limits=dict(models=3,model_calls=24,tokens=1048576,seconds=180,cost_micros=0),resource_directory=str(self.root/'resources'),cloud_consent=None,cloud_auth_directory=None)
 def start(self):
  for edit,name in ((self.d.target_edit,'target'),(self.d.engine_edit,'engine')):
   path=self.root/name;path.write_bytes(b'inert');edit.setText(str(path))
  self.d.model.setText('primary');self.d.goal_edit.setText('inspect')
  self.d.set_policy(self.policy())
  with patch.object(self.d,'_launch'):self.d.start()
 def test_selection_summary_and_cloud_disabled(self):
  self.d.set_policy(self.policy());self.assertIn('critic',self.d.policy_summary.text());self.assertFalse(self.d.cloud_model.isEnabled())
  self.d.set_policy(None);self.assertTrue(self.d.cloud_model.isEnabled())
 def test_invalid_policy_preserves_previous(self):
  self.d.set_policy(self.policy());before=copy.deepcopy(self.d.routing_policy)
  with self.assertRaises(ValueError):self.d.set_policy({'schema':'wrong'})
  self.assertEqual(before,self.d.routing_policy)
 def test_policy_snapshot_private_and_argv(self):
  self.start();p=self.d.job_dir/'decision-policy.json'
  self.assertEqual(p.stat().st_mode&0o777,0o600)
  with patch.object(self.d.process,'start'):
   self.d._launch();args=self.d.process.arguments()
  self.assertIn('--decision-policy',args);self.assertNotIn('--allow-cloud',args)
 def test_changed_policy_blocks_launch(self):
  self.start();(self.d.job_dir/'decision-policy.json').write_text('{}')
  with patch.object(self.d.process,'start') as start:self.d._launch();start.assert_not_called()
  self.assertIn('reddedildi',self.d.status_label.text())
 def test_record_reopen_and_tamper(self):
  self.start();record=self.d.job_dir/'run.json';d=GoalDialog();self.addCleanup(d.close);d.open_record(record)
  self.assertEqual(d.record,self.d.record)
  (self.d.job_dir/'decision-policy.json').write_text('{}');d.new();d.open_record(record);self.assertIsNone(d.job_dir)
 def test_legacy_cloud_conflict(self):
  self.d.set_policy(self.policy());self.d.cloud_model.setText('cloud');self.start();self.assertIsNone(self.d.job_dir)
 def linked(self):
  target=self.root/'sample.elf';src=self.root/'sample.c';src.write_text(SOURCE)
  subprocess.run(['cc','-O0','-no-pie','-o',str(target),str(src)],check=True)
  def cfg(*a,**kw):return dict(configuration_for(*a,**kw),workflow=SCHEMA)
  with patch('test_critic_routing.configuration_for',cfg):c,store,loop,_,_,_=setup(target,self.root,primary_mode='bad')
  self.addCleanup(store.close);self.addCleanup(c.close)
  loop.decide('critic','Review checksum(3).',allowed_actions=[])
  return c,store
 def test_linked_children_visible_and_readonly(self):
  c,store=self.linked();before=store.db.total_changes;s=read_state(self.root/'state.sqlite')
  self.assertEqual(s['run_id'],c.run_id);self.assertTrue(s['linked_runs']);self.assertTrue(any('child/' in k for k in s['tasks']))
  self.assertEqual(store.db.total_changes,before)
 def test_foreign_child_rejected(self):
  c,store=self.linked();store.db.execute("UPDATE durable_runs SET target=? WHERE id!=?",('0'*64,c.run_id));store.db.commit()
  with self.assertRaises(ValueError):read_state(self.root/'state.sqlite')
 def test_missing_assignment_rejected(self):
  c,store=self.linked();store.db.execute("DELETE FROM durable_checkpoints WHERE key LIKE 'stage/assignment/%'");store.db.commit()
  with self.assertRaises(ValueError):read_state(self.root/'state.sqlite')
del GoalTests
if __name__=='__main__':unittest.main()
