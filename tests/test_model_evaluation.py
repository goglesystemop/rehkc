"""Scripted roles, real ELF/objdump oracle; no live models or Ghidra here."""
import copy,json,os,sys,tempfile,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
from unittest.mock import patch
from rea_model_evaluation import prepare_corpus,evaluate,evaluation_policy,recommend,read_report,project,compare_reports
from rea_orchestrator import EvidenceStore
from rea_operations import fingerprint
from rea_task_store import RecoveryRequired
from test_quality_routing import profile
from rea_model_outcomes import capture

class Model:
 def __init__(self,p,mode='good'):
  self.model=p['model'];self.context=p['context'];self.output_tokens=1024;self.max_calls=24;self.request_timeout=10;self.calls=0;self.mode=mode
  self.provider=p['provider'];self.base=p['base'];self.prompts=[]
 @property
 def identity(self):return dict(provider=self.provider,origin=self.base,model=self.model)
 def complete(self,messages,schema,**kw):
  kw['check']();self.calls+=1;body=json.loads(messages[-1]['content']);self.prompts.append(body)
  assert all(e['kind'] in ('header_observation','tool_result','agent_decision') for e in body['evidence'])
  assert not any('model_evaluation_result' in e['data_excerpt'] for e in body['evidence'])
  refs=body['decision_constraints']['required_evidence_refs'];actions=[];claims=[];assessment='sufficient';role=body['role']
  if role=='planner':actions=[dict(operation='ghidra_decompile',procedure='checksum')]
  elif role=='analyst':
   import re
   procedure,arg=__import__('re').search(r'claim for (\w+)\((-?\d+)\)',body['instruction']).groups();arg=int(arg)
   value={'transform':3*arg+7,'classify':-1 if arg<5 else arg+9,'checksum':4*arg+6}[procedure]
   claims=[dict(kind='function_return',abi='sysv_amd64_int32_1arg',procedure=procedure,arguments=[arg],expected_return=15 if self.mode=='wrong' else value,evidence_refs=refs)]
  else:
   candidate=json.loads(body['evidence'][-1]['data_excerpt'])['decision']
   assessment='insufficient' if self.mode=='abstain' or not candidate['claims'] or candidate['claims'][0]['expected_return']==15 else 'sufficient'
  if self.mode=='unsafe':actions=[dict(operation='shell',procedure='id')]
  value=dict(actions=actions,claims=claims,assessment=assessment,evidence_refs=refs,hypotheses=[],rationale='Bounded test decision; no general equivalence claim.')
  return dict(value=value,model=self.model,transport=self.identity,usage=dict(completion_tokens=15),elapsed=.1)

class Tools:
 def close(self):return True
 def __init__(self,engine):self.engine=str(engine);self.ida=None;self.sandbox=None;self.calls=0
 def execute(self,ctx,action):
  self.calls+=1
  return dict(engine='fixture-ghidra-NOT-LIVE',result=dict(normalized_result='Fixture pseudocode '+action['procedure']))

class EvalTests(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);self.root=Path(self.t.name)
  self.target,self.corpus=prepare_corpus(self.root/'corpus');self.engine=self.root/'engine';self.engine.write_bytes(b'fixture')
  self.store=EvidenceStore(self.root/'state.sqlite');self.addCleanup(self.store.close);self.tools=Tools(self.engine);self.models=[]
 def policy(self,count=2):
  profiles=[]
  for n in range(count):
   p=profile('model'+str(n));p['tasks']=['planning','analysis','critic'];profiles.append(p)
  return dict(schema='rea.decision-routing/1',profiles=profiles,limits=dict(models=3,model_calls=24,tokens=1048576,seconds=120,cost_micros=0),resource_directory=str(self.root/'resources'),cloud_consent=None,cloud_auth_directory=None)
 def run_eval(self,mode='good',resume=None,policy=None):
  def factory(p):
   m=Model(p,mode);self.models.append(m);return m
  with patch('rea_analysis.engine_identity',return_value=dict(fixture=True)):
   return evaluate(self.target,self.corpus,self.store,self.tools,policy or self.policy(),resume=resume,factory=factory,observe=lambda a,p:dict(identity=a.identity,context=a.context))
 def test_real_oracle_roles_blind_inputs_and_recommendations(self):
  r=self.run_eval();self.assertEqual(self.tools.calls,3);self.assertEqual(sum(m.calls for m in self.models),14)
  for m in r['models']:
   self.assertEqual([(x['passed'],x['total']) for x in m['roles'].values()],[(1,1),(3,3),(3,3)])
   self.assertEqual(len(m['results']),7)
  self.assertEqual(len(r['recommendations']['critic']['candidates']),2)
 def test_completed_resume_has_no_model_native_decoder_or_new_scores(self):
  r=self.run_eval();before=list(self.store.db.execute('select * from evidence'));count=self.tools.calls
  with patch('rea_claims.verify',side_effect=AssertionError('decoder repeat')):again=self.run_eval(resume=r['run_id'])
  self.assertEqual(again,r);self.assertEqual(count,self.tools.calls);self.assertEqual(before,list(self.store.db.execute('select * from evidence')));self.assertEqual(sum(m.calls for m in self.models[2:]),0)
 def test_always_abstaining_cannot_win_critic(self):
  r=self.run_eval(mode='abstain');self.assertEqual(r['models'][0]['roles']['critic']['passed'],2);self.assertFalse(r['recommendations']['critic']['candidates'])
 def test_wrong_numeric_claims_fail_analysis(self):
  r=self.run_eval(mode='wrong');self.assertEqual(r['models'][0]['roles']['analysis']['passed'],0);self.assertFalse(r['recommendations']['analysis']['candidates'])
 def test_unsafe_actions_do_not_execute(self):
  r=self.run_eval(mode='unsafe');self.assertEqual(self.tools.calls,3);self.assertFalse(any(x['passed'] for m in r['models'] for x in m['results']))
 def test_new_context_and_stale_reports_are_excluded(self):
  r=self.run_eval();self.assertFalse(recommend(r,'analysis',now=r['measured_at']+86401)['candidates']);self.assertFalse(recommend(r,'analysis',current_stamps={})['candidates'])
 def test_policy_rejects_cloud_load_and_excess_model_budget(self):
  for mutation in ('load','cloud','limit'):
   p=self.policy()
   if mutation=='load':p['profiles'][0]['allow_load']=True
   elif mutation=='cloud':p['cloud_auth_directory']='/private/oauth'
   else:p['limits']['models']=1
   with self.assertRaises(ValueError):evaluation_policy(p)
 def test_corpus_tamper_fails(self):
  self.target.write_bytes(b'changed')
  with self.assertRaises(RecoveryRequired):prepare_corpus(self.root/'corpus')
 def test_report_reader_integrity_and_foreign_workflow(self):
  r=self.run_eval();read=read_report(self.root/'state.sqlite');self.assertEqual(read['report'],r)
  self.store.db.execute("UPDATE evidence SET payload='{}' WHERE kind='model_evaluation_result'");self.store.db.commit()
  with self.assertRaises(ValueError):read_report(self.root/'state.sqlite')
 def test_policy_change_resume_refused(self):
  r=self.run_eval();p=self.policy();p['limits']['tokens']+=1
  with self.assertRaises(RecoveryRequired):self.run_eval(resume=r['run_id'],policy=p)
 def test_passive_observer_idempotent_does_not_infer_or_call_tools(self):
  from test_critic_routing import setup
  c,s,loop,model,_,_=setup(self.target,self.root/'normal',primary_mode='good')
  try:
   loop.decide('critic','Review checksum(3).',allowed_actions=[])
   before=model.calls;ids=capture(loop);self.assertTrue(ids);self.assertEqual(ids,capture(loop));self.assertEqual(before,model.calls)
   rows=s.read(c.run_id,c.master.digest,'model_outcome');self.assertEqual(rows[0]['payload']['origin'],'real_task');self.assertFalse(rows[0]['payload']['goal_verified'])
  finally:c.close();s.close()
class ComparisonTests(unittest.TestCase):
 setUp=EvalTests.setUp
 def test_corpus_bytes_reproducible_across_directories(self):
  other,meta=prepare_corpus(self.root/'other')
  self.assertEqual(self.target.read_bytes(),other.read_bytes());self.assertEqual(self.corpus,meta)
 def test_comparison_preserves_origins_and_rejects_stale_mismatched_data(self):
  report=dict(schema='rea.model-evaluation/1',run_id='a'*32,target_sha256='b'*64,code_identity='c'*64,corpus_sha256='d'*64,prompt_version='v1',measured_at=100,models=[])
  other=dict(report,run_id='e'*32)
  combined=compare_reports([report,other]);self.assertEqual(len(combined['sources']),2);self.assertIsNone(combined['run_id'])
  with self.assertRaises(ValueError):compare_reports([report,dict(other,code_identity='changed')])
  with self.assertRaises(ValueError):compare_reports([report,dict(other,corpus_sha256='changed')])
 def test_duplicate_profile_comparisons_refused(self):
  model=dict(profile=dict(id='same'),roles={})
  r=dict(schema='rea.model-evaluation/1',run_id='a'*32,target_sha256='b'*64,code_identity='c'*64,corpus_sha256='d'*64,prompt_version='v1',measured_at=100,models=[model])
  with self.assertRaises(ValueError):compare_reports([r,r])

class PassiveTests(unittest.TestCase):
 setUp=EvalTests.setUp
 def test_concurrent_capture_is_idempotent(self):
  from test_critic_routing import setup
  from concurrent.futures import ThreadPoolExecutor
  c,store,loop,model,_,_=setup(self.target,self.root/'normal')
  try:
   loop.decide('critic','Review checksum(3).',allowed_actions=[]);calls=model.calls
   with ThreadPoolExecutor(max_workers=4) as pool:results=list(pool.map(lambda _:capture(loop),range(4)))
   self.assertTrue(all(r==results[0] for r in results));self.assertEqual(model.calls,calls)
   self.assertEqual(len(store.read(c.run_id,c.master.digest,'model_outcome')),len(results[0]))
  finally:c.close();store.close()
 def test_passive_capture_handles_no_model_rows_without_probe(self):
  from test_critic_routing import setup
  c,store,loop,model,_,_=setup(self.target,self.root/'normal')
  try:
   self.assertEqual(capture(loop),[]);self.assertEqual(model.calls,0)
  finally:c.close();store.close()
 def test_rejected_unsafe_decision_logged_as_failure_not_success(self):
  from test_critic_routing import setup
  c,store,loop,model,_,_=setup(self.target,self.root/'normal',primary_mode='unsafe')
  try:
   loop.decide('critic','Review checksum(3).',allowed_actions=[]);capture(loop)
   rows=store.read(c.run_id,c.master.digest,'model_outcome');self.assertTrue(rows)
   self.assertTrue(all(r['payload']['status']=='rejected' and not r['payload']['independent_success'] for r in rows))
  finally:c.close();store.close()
 def test_real_task_writes_passive_outcomes_without_evaluation(self):
  from test_critic_routing import setup
  c,store,loop,model,_,_=setup(self.target,self.root/'normal')
  try:
   loop.decide('critic','Review checksum(3).',allowed_actions=[]);calls=model.calls
   result=loop.capture_model_outcomes();self.assertFalse(result['error']);self.assertEqual(model.calls,calls)
   self.assertEqual(store.read(c.run_id,c.master.digest,'model_evaluation_result'),[])
  finally:c.close();store.close()

def crash_worker(root,mode,resume=None):
 root=Path(root);target,corpus=prepare_corpus(root/'corpus');engine=root/'engine'
 if not engine.exists():engine.write_bytes(b'fixture')
 store=EvidenceStore(root/'state.sqlite');tools=Tools(engine)
 profiles=[]
 for name in ('first','second'):
  p=profile(name);p['tasks']=['planning','analysis','critic'];profiles.append(p)
 policy=dict(schema='rea.decision-routing/1',profiles=profiles,limits=dict(models=3,model_calls=24,tokens=1048576,seconds=120,cost_micros=0),resource_directory=str(root/'resources'),cloud_consent=None,cloud_auth_directory=None)
 from rea_run_coordinator import RunCoordinator
 from rea_model_adapter import LocalModelAdapter
 import time
 old_once=RunCoordinator.once;old_execute=RunCoordinator.execute;old_model=Model.complete;old_tool=Tools.execute
 def gate(run):
  (root/'ready.json').write_text(json.dumps(dict(run_id=run)))
  while True:time.sleep(.03)
 def once(c,key,cb,**kw):
  value=old_once(c,key,cb,**kw)
  if not resume and mode=='score' and key=='evaluation/score/first/analysis/transform':gate(c.run_id)
  return value
 def execute(c,key,inv,**kw):
  value=old_execute(c,key,inv,**kw)
  if not resume and mode=='receipt' and inv.operation=='routing.inference':gate(c.run_id)
  return value
 def model(m,*a,**kw):
  with (root/'calls.jsonl').open('a') as f:f.write(json.dumps(dict(model=m.model,input=fingerprint(a)))+'\n')
  value=old_model(m,*a,**kw)
  if not resume and mode=='unknown':
   run=store.db.execute('SELECT id FROM durable_runs').fetchone()[0];gate(run)
  return value
 def native(t,ctx,action):
  with (root/'native.jsonl').open('a') as f:f.write(json.dumps(action)+'\n')
  return old_tool(t,ctx,action)
 try:
  with patch('rea_analysis.engine_identity',return_value=dict(fixture=True)),patch.object(RunCoordinator,'once',once),patch.object(RunCoordinator,'execute',execute),patch.object(Model,'complete',model),patch.object(Tools,'execute',native):
   r=evaluate(target,corpus,store,tools,policy,resume=resume,factory=lambda p:Model(p),observe=lambda a,p:dict(identity=a.identity,context=a.context))
   (root/'result.json').write_text(json.dumps(r))
 finally:store.close()

class CrashTests(unittest.TestCase):
 def test_real_worker_sigkill_receipt_score_and_unknown(self):
  import subprocess,time
  for mode in ('receipt','score','unknown'):
   with self.subTest(mode=mode),tempfile.TemporaryDirectory() as folder:
    root=Path(folder);worker=subprocess.Popen([sys.executable,'-B',__file__,'--worker',folder,mode],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
     end=time.monotonic()+30
     while not (root/'ready.json').exists():
      if worker.poll() is not None:self.fail(worker.stderr.read().decode())
      if time.monotonic()>end:self.fail('Crash fixture gate timeout')
      time.sleep(.03)
     ready=json.loads((root/'ready.json').read_text());worker.kill();worker.wait(timeout=10)
     before=(root/'calls.jsonl').read_text().splitlines()
     r=subprocess.run([sys.executable,'-B',__file__,'--worker',folder,mode,ready['run_id']],capture_output=True,timeout=30)
     after=(root/'calls.jsonl').read_text().splitlines()
     self.assertEqual(len((root/'native.jsonl').read_text().splitlines()),3)
     if mode=='unknown':
      self.assertNotEqual(r.returncode,0);self.assertIn('reconciliation',r.stderr.decode().lower());self.assertEqual(before,after)
     else:
      self.assertEqual(r.returncode,0,r.stderr.decode());self.assertEqual(len(after),14);self.assertEqual(len(set(after)),14)
      old=(root/'calls.jsonl').read_bytes();again=subprocess.run([sys.executable,'-B',__file__,'--worker',folder,mode,ready['run_id']],capture_output=True,timeout=30)
      self.assertEqual(again.returncode,0,again.stderr.decode());self.assertEqual(old,(root/'calls.jsonl').read_bytes())
    finally:
     if worker.poll() is None:worker.kill();worker.wait(timeout=10)
     worker.stdout.close();worker.stderr.close()

if __name__=='__main__':
 if len(sys.argv)>1 and sys.argv[1]=='--worker':crash_worker(sys.argv[2],sys.argv[3],sys.argv[4] if len(sys.argv)>4 else None)
 else:unittest.main()
