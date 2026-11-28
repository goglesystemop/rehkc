"""Scripted fixtures only: functional results must never enter model rankings."""
import json,os,sys,unittest
from pathlib import Path
from unittest.mock import patch
os.environ['QT_QPA_PLATFORM']='offscreen'
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
import test_model_evaluation as fixtures
from rea_model_evaluation import evaluate,read_report,recommend,compare_reports
from rea_orchestrator import EvidenceStore
from rea_model_outcomes import capture

class Isolation(unittest.TestCase):
 setUp=fixtures.EvalTests.setUp
 def functional(self,count=1):
  policy=fixtures.EvalTests.policy(self,count)
  with patch('rea_analysis.engine_identity',return_value=dict(fixture=True)):
   return evaluate(self.target,self.corpus,self.store,self.tools,policy,factory=lambda p:fixtures.Model(p),observe=lambda a,p:dict(identity=a.identity),functional_only=True)
 def test_functional_run_writes_no_tournament_scores_or_candidates(self):
  r=self.functional();self.assertEqual(r['origin'],'functional_validation')
  rows=self.store.read(r['run_id'],r['target_sha256'])
  self.assertEqual(sum(e['kind']=='model_function_check' for e in rows),7)
  self.assertFalse(any(e['kind'] in ('model_evaluation_result','model_evaluation_finished') for e in rows))
  for role in ('planning','analysis','critic'):self.assertEqual(recommend(r,role)['candidates'],[])
  with self.assertRaises(ValueError):compare_reports([r])
  self.assertEqual(read_report(self.root/'state.sqlite')['report'],r)
 def test_functional_rejects_alternatives_before_model_or_tools(self):
  with self.assertRaises(ValueError):self.functional(count=2)
  self.assertEqual(self.tools.calls,0)
 def test_normal_task_cli_functional_mode_forbids_switching(self):
  from rea_llm_orchestration import main
  with self.assertRaises(SystemExit),patch('rea_llm_orchestration.LocalModelAdapter',side_effect=AssertionError('No model initialization')):
   main([str(self.target),'--state',str(self.root/'forbidden.sqlite'),'--goal','inspect','--model','m','--functional-only','--decision-policy','/not/read'])
 def test_evidence_only_to_ready_transition_is_readonly(self):
  from rea_task_store import TaskStore
  path=self.root/'transition.sqlite';store=EvidenceStore(path)
  try:
   self.assertIsNone(read_report(path,initializing=True));TaskStore(store)
   self.assertIsNone(read_report(path,initializing=True))
   with self.assertRaises(ValueError):read_report(path)
  finally:store.close()
if __name__=='__main__':unittest.main()
