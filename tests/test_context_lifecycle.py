"""Lifecycle candidates: real SQLite/coordinator, scripted providers only."""
import copy,json,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from test_dynamic_context import setup,tool,fake,manifest
from rea_context import POLICY,LEGACY_POLICY,build,verify
from rea_operations import fingerprint

class Tests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
  self.store,self.model,self.c,self.loop=setup(self.root)
  self.addCleanup(self.store.close);self.addCleanup(self.c.close)
 def event(self,kind,payload=None,parents=()):return self.c.master.record('fixture',kind,payload or {'state':'completed'},parents)
 def choose(self,required=()):
  return build(self.loop,'planner','fixture',dict(role='planner',target_sha256=self.c.master.digest,goal='fixture',instruction='inspect',evidence=[],
   task_contract=dict(document=self.loop.contract.document,sha256=self.loop.contract.digest,evidence_ref=self.loop.contract_ref)),self.loop.schema,[self.loop.contract_ref,*required])
 def test_unlinked_lifecycle_excluded_not_deleted(self):
  ids=[self.event(k) for k in ('plan','task_completed','run_finished')];analytic=tool(self.c)
  f=self.choose();selected={e['id'] for e in f['inputs']['evidence']}
  self.assertFalse(set(ids)&selected);self.assertIn(analytic,selected)
  self.assertTrue(set(ids)<={e['id'] for e in self.store.read(self.c.run_id,self.c.master.digest)})
  self.assertEqual({r['id'] for r in f['context_manifest']['candidate_filter']['records'] if not r['kept']},set(ids))
 def test_required_and_parent_closure_preserved(self):
  parent=self.event('plan');child=self.event('task_completed',parents=[parent]);f=self.choose([child])
  self.assertTrue({parent,child}<={e['id'] for e in f['inputs']['evidence']})
 def test_optional_analytic_parent_and_receipt_child_preserved(self):
  parent=self.event('plan');a=tool(self.c,parents=[parent]);child=self.event('run_finished',{'evidence_refs':[a]})
  f=self.choose();self.assertTrue({a,parent,child}<={e['id'] for e in f['inputs']['evidence']})
 def test_name_alone_does_not_discard_semantic_or_negative_data(self):
  ids=[self.event('plan',{'procedure':'transform','arguments':[4]}),self.event('task_completed',{'state':'unknown'}),
       self.event('run_finished',{'outcome':{'ok':False,'error':'failure'}})]
  self.assertTrue(set(ids)<={e['id'] for e in self.choose()['inputs']['evidence']})
 def test_failure_kinds_and_exit_codes_never_filtered(self):
  ids=[self.event('task_failed'),self.event('run_aborted'),self.event('run_finished',{'exit_code':1}),self.event('task_completed',{'phase':'unknown'})]
  self.assertTrue(set(ids)<={e['id'] for e in self.choose()['inputs']['evidence']})
 def test_negative_terminal_remains_understandable(self):
  i=self.event('inference_outcome_v2',{'outcome':{'status':'terminal_rejected','decision_accepted':False}})
  self.assertIn(i,{e['id'] for e in self.choose()['inputs']['evidence']})
 def test_old_analytics_survive_thousand_noise(self):
  a=tool(self.c);b=self.event('tool_failure',{'procedure':'transform','reason':'failed method'})
  v=self.event('validation',{'procedure':'transform','status':'contradicted'},[a])
  for _ in range(1000):self.event('task_completed')
  f=self.choose();self.assertTrue({a,b,v}<={e['id'] for e in f['inputs']['evidence']})
  self.assertEqual(len([x for x in f['context_manifest']['candidate_filter']['records'] if not x['kept']]),1000)
 def test_completed_tasks_still_in_working_state(self):
  with patch.object(self.model,'complete',side_effect=fake(self.model)):self.loop.decide('planner','inspect',allowed_actions=[])
  f=self.choose();self.assertTrue(f['context_manifest']['working_state']['completed'])
 def test_deterministic_filter_manifest_and_projection(self):
  tool(self.c);self.event('plan');self.assertEqual(self.choose(),self.choose())
 def test_old_manifest_version_can_be_built_and_verified_without_filter(self):
  self.event('plan');self.loop.context_policy=copy.deepcopy(LEGACY_POLICY)
  f=self.choose();self.assertEqual(f['context_manifest']['schema'],'rea.context-manifest/1');self.assertNotIn('candidate_filter',f['context_manifest'])
  with patch('rea_context.rank',side_effect=AssertionError('No reranking')):verify(self.loop,'planner','fixture',f)
 def test_version_mismatch_rejected(self):
  from rea_task_store import RecoveryRequired
  f=self.choose();self.loop.context_policy=copy.deepcopy(LEGACY_POLICY)
  with self.assertRaises(RecoveryRequired):verify(self.loop,'planner','fixture',f)

if __name__=='__main__':unittest.main()
