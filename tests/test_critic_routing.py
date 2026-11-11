"""Known ELF + real static verifier, scripted Critic/policy and worker crashes.
Live LLM/Ghidra acceptance is separate. No executable target is run.
"""
import copy,json,os,shutil,subprocess,sys,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
from rea_claims import ABI
from rea_critic_routing import remap_excerpt
from rea_decision_routing import DecisionRouter,decision_policy,SCHEMA
from rea_durable_analysis import registry_for,local_authority,configuration_for
from rea_llm_orchestration import LlmAnalysis
from rea_model_adapter import ModelOutputError
from rea_operations import Invocation,fingerprint
from rea_orchestrator import EvidenceStore,AnalysisStopped
from rea_run_coordinator import RunCoordinator
from rea_task_store import RecoveryRequired,BudgetExhausted
from test_claim_validation import SOURCE,claim,seed
from test_quality_routing import profile


class Model:
    def __init__(self,name='primary',mode='good'):
        self.model=name;self.mode=mode;self.provider='lmstudio';self.context=16384;self.output_tokens=1024
        self.max_calls=24;self.request_timeout=10;self.calls=0
    @property
    def identity(self):return dict(provider='lmstudio',origin='http://127.0.0.1:1234',model=self.model)
    def complete(self,messages,schema,**kw):
        kw.get('check',lambda:None)();self.calls+=1
        if set(schema['properties'])=={'ready'}:value={'ready':True}
        else:
            body=json.loads(messages[-1]['content'])
            if self.mode=='format':raise ModelOutputError('fixture JSON',dict(model=self.model,transport=self.identity,content='{"rationale":'))
            if self.mode=='transport':raise TimeoutError('fixture transport failure')
            if self.mode=='unknown':raise RecoveryRequired('fixture missing receipt')
            if self.mode=='cancel':raise AnalysisStopped('fixture cancel')
            refs=body.get('decision_constraints',{}).get('required_evidence_refs',[]) or [body['evidence'][-1]['id']]
            proof=next((e['id'] for e in body['evidence'] if e['kind']=='claim_verdict'),refs[0])
            refs=list(dict.fromkeys([*refs,proof]));expected=15 if self.mode=='bad' else 18
            value=dict(rationale=f'checksum(3) = {expected}.',hypotheses=[],actions=[],assessment='sufficient',evidence_refs=refs,
                claims=[dict(kind='function_return',abi=ABI,procedure='checksum',arguments=[3],expected_return=expected,evidence_refs=[proof])])
            if self.mode=='blame':value['rationale']='checksum(3) = 18. This indicates a Ghidra decompiler inaccuracy.'
            if self.mode=='prose15':value['rationale']='checksum(3) = 15. This indicates a Ghidra decompiler inaccuracy.'
            if self.mode in ('legitimate','unverified'):
                value.update(rationale='Evidence does not establish whole-program equivalence.',claims=[],assessment='insufficient' if self.mode=='legitimate' else 'sufficient')
            if self.mode=='unsupported':value['claims'][0].update(procedure='unsupported',expected_return=0)
            if self.mode=='unsafe':value['actions']=[dict(operation='shell',procedure='id')]
            if self.mode=='identity':self.model='changed'
            if self.mode=='foreign':value['evidence_refs']=[999999]
            if self.mode=='suggest':value.update(assessment='insufficient',actions=[dict(operation='radare_disassemble',procedure='checksum')])
        return dict(value=value,model=self.model,transport=self.identity,usage={},elapsed=.001)


def setup(target,work,*,resume=None,primary_mode='good',alt_mode='good',policy_override=None):
    work=Path(work);store=EvidenceStore(work/'state.sqlite');primary=Model(mode=primary_mode)
    p=profile('alternate');p['tasks']=['planning','analysis','critic']
    policy=decision_policy(policy_override or dict(schema=SCHEMA,profiles=[p],limits=dict(models=3,model_calls=24,tokens=1048576,
        seconds=180,cost_micros=0),resource_directory=str((work/'resources').resolve()),cloud_consent=None,cloud_auth_directory=None))
    registry=registry_for(model=primary,decision_policy=policy)
    c=RunCoordinator(target,store,registry,local_authority(registry),run_id=resume,window_seconds=30,
        configuration=dict(configuration_for(model=primary,goal='Review known ELF'),decision_routing=policy),
        budgets=dict(model_calls=policy['limits']['model_calls'],tokens=1048576))
    loop=LlmAnalysis(c.master,primary,None,'Review known ELF');created=[]
    def factory(p,policy):
        model=Model(p['model'],alt_mode);created.append(model);return model
    loop.decision_router=DecisionRouter(c,primary,policy,adapter_factory=factory,prepare=lambda *a:dict(fixture=True))
    c.once('fixture-observation',lambda:c.master.record('test-fixture','tool_result',dict(action=dict(operation='ghidra_decompile',procedure='checksum'),
        result=dict(engine='fixture',note='Scripted observation, NOT live Ghidra'),status='observed',limitations=['fixture'])))
    return c,store,loop,primary,created,policy


class CriticTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which('cc') or not shutil.which('objdump'):raise unittest.SkipTest('ELF tools missing')
        cls.tmp=tempfile.TemporaryDirectory();cls.root=Path(cls.tmp.name);cls.target=cls.root/'known.elf'
        cls.root.joinpath('sample.c').write_text(SOURCE)
        subprocess.run(['cc','-O0','-no-pie','-o',str(cls.target),str(cls.root/'sample.c')],check=True,capture_output=True)
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    def setUp(self):self.tmpcase=tempfile.TemporaryDirectory();self.addCleanup(self.tmpcase.cleanup);self.work=Path(self.tmpcase.name)
    def open(self,**kw):
        values=setup(self.target,self.work,**kw);self.addCleanup(values[1].close);self.addCleanup(values[0].close);return values
    def decide(self,loop):return loop.decide('critic','Evaluate observed behavior',allowed_actions=[])
    def test_valid_primary_verified_without_extra_model(self):
        c,s,l,p,a,_=self.open();value,ref=self.decide(l)
        q=l.decision_router.saved('critic-check/'+str(ref));self.assertEqual(q['status'],'scoped_claims_verified');self.assertFalse(a)
    def test_real_elf_15_refuted_then_other_model_18_verified(self):
        c,s,l,p,a,_=self.open(primary_mode='bad');value,ref=self.decide(l)
        self.assertEqual(value['claims'][0]['expected_return'],18);self.assertEqual(len(a),1)
        q=l.decision_router.saved('critic-check/'+str(ref));self.assertEqual(q['status'],'scoped_claims_verified')
        self.assertEqual(p.calls,1);self.assertEqual(a[0].calls,2)
        self.assertTrue(any(e['payload']['status']=='refuted' for e in s.read(c.run_id,c.master.digest,'claim_verdict')))
    def test_valid_numeric_claim_with_wrong_ghidra_blame_switches(self):
        c,s,l,p,a,_=self.open(primary_mode='blame');value,ref=self.decide(l)
        self.assertTrue(a);self.assertEqual(value['rationale'],'checksum(3) = 18.')
    def test_prose_15_vs_typed_18_and_blame_both_caught(self):
        c,s,l,p,a,_=self.open(primary_mode='prose15');self.decide(l)
        kinds={f['kind'] for e in s.read(c.run_id,c.master.digest,'narrative_audit') for f in e['payload']['findings']}
        self.assertTrue({'numeric_conflict','unsupported_tool_attribution'}<=kinds)
    def test_two_models_agreeing_on_wrong_15_is_not_independent_proof(self):
        c,s,l,p,a,_=self.open(primary_mode='bad',alt_mode='bad');value,ref=self.decide(l)
        self.assertEqual(value['claims'][0]['expected_return'],15);self.assertFalse(l.decision_router.critic.admissible(ref))
        self.assertEqual(len(a),1);self.assertEqual(len(s.read(c.run_id,c.master.digest,'critic_quality_assessment')),2)
    def test_insufficient_alone_does_not_switch(self):
        c,s,l,p,a,_=self.open(primary_mode='legitimate');value,ref=self.decide(l)
        self.assertEqual(value['assessment'],'insufficient');self.assertFalse(a)
    def test_unverified_alone_does_not_switch(self):
        c,s,l,p,a,_=self.open(primary_mode='unverified');value,ref=self.decide(l);self.assertFalse(a)
        self.assertEqual(l.decision_router.saved('critic-check/'+str(ref))['status'],'unverified')
    def test_unsupported_machine_semantics_is_evidence_gap_not_model_defect(self):
        c,s,l,p,a,_=self.open(primary_mode='unsupported');value,ref=self.decide(l);self.assertFalse(a)
        self.assertEqual(l.decision_router.saved('critic-check/'+str(ref))['status'],'unverified')
    def test_format_error_one_repair_shared_with_candidate(self):
        c,s,l,p,a,_=self.open(primary_mode='format',alt_mode='format');value,ref=self.decide(l)
        self.assertIsNone(value);self.assertEqual(p.calls,2);self.assertEqual(a[0].calls,2)
        self.assertEqual(s.db.execute("SELECT count(*) FROM evidence WHERE kind='model_repair_attempt'").fetchone()[0],1)
    def test_same_evidence_scope_reuses_decision_after_audit_append(self):
        c,s,l,p,a,_=self.open(primary_mode='bad');first=self.decide(l);calls=p.calls+sum(m.calls for m in a)
        c.master.record('test-fixture','narrative_audit',dict(target_source=first[1],status='unchecked_free_text',raw_text_verified=False,findings=[]))
        self.assertEqual(self.decide(l),first);self.assertEqual(p.calls+sum(m.calls for m in a),calls)
        self.assertEqual(len(s.read(c.run_id,c.master.digest,'critic_scope_reused')),1)
    def test_new_real_observation_opens_new_scope(self):
        c,s,l,p,a,_=self.open();self.decide(l);c.master.record('test-fixture','tool_failure',dict(reason='Simulated new operation failure'))
        self.decide(l);self.assertEqual(p.calls,2)
    def test_same_scope_active_or_unknown_blocks_different_review(self):
        c,s,l,p,a,_=self.open();l.decision_router.critic.open(l,'other-owner',())
        with self.assertRaises(RecoveryRequired):self.decide(l)
        self.assertEqual(p.calls,0)
    def test_old_claim_review_does_not_spawn_fresh_repair_after_stage_review(self):
        c,s,l,p,a,_=self.open(primary_mode='bad');first=self.decide(l);before=p.calls+sum(m.calls for m in a)
        self.assertEqual(l.claim_review(*first),first);self.assertEqual(p.calls+sum(m.calls for m in a),before)
    def test_independent_evidence_conflict_cannot_be_voted_away(self):
        c,s,l,p,a,_=self.open()
        params=c.once('fixture-claim',lambda:seed(c.master,claim(expected=18)))
        result=c.execute('fixture-check',Invocation('core.claim_verify',params))
        row=next(e for e in s.read(c.run_id,c.master.digest) if e['id']==result['evidence_ref'])
        conflict=copy.deepcopy(row['payload']);conflict.update(observed_return=19,status='verified',fixture='SIMULATED contradictory verifier result')
        conflict['claim']['expected_return']=19
        c.master.record('test-fixture','claim_verdict',conflict)
        value,ref=self.decide(l);q=l.decision_router.saved('critic-check/'+str(ref))
        self.assertEqual(q['status'],'validation_conflict');self.assertFalse(a);self.assertFalse(l.decision_router.critic.admissible(ref))
    def test_unsafe_primary_does_not_switch(self):
        c,s,l,p,a,_=self.open(primary_mode='unsafe');self.assertIsNone(self.decide(l)[0]);self.assertFalse(a)
    def test_unsafe_candidate_cannot_switch_again(self):
        c,s,l,p,a,_=self.open(primary_mode='bad',alt_mode='unsafe')
        with self.assertRaises(RecoveryRequired):self.decide(l)
    def test_identity_change_cannot_switch(self):
        c,s,l,p,a,_=self.open(primary_mode='identity')
        with self.assertRaises(RecoveryRequired):self.decide(l)
        self.assertFalse(a)
    def test_unknown_receipt_cannot_switch(self):
        c,s,l,p,a,_=self.open(primary_mode='unknown')
        with self.assertRaises(RecoveryRequired):self.decide(l)
        self.assertFalse(a)
    def test_global_budget_exhaustion_does_not_reset_for_critic(self):
        c,s,l,p,a,_=self.open(primary_mode='bad');c.journal.reserve(c.run_id,c.owner,c.fence,model_calls=23)
        with self.assertRaises(BudgetExhausted):self.decide(l)
        self.assertEqual(p.calls,1);self.assertTrue(all(m.calls==0 for m in a))
    def test_candidate_children_have_no_native_operations(self):
        c,s,l,p,a,_=self.open(primary_mode='bad');self.decide(l)
        tasks=[(run,json.loads(spec)['invocation']['operation']) for run,spec in s.db.execute('SELECT run,spec FROM durable_tasks')]
        self.assertFalse(any(op.startswith('analysis.') for run,op in tasks))
    def test_projection_remaps_only_references_not_numeric_claims(self):
        text=json.dumps(dict(source_decision=15,claim=dict(expected_return=15,arguments=[15],evidence_refs=[15]),proof_ids=[15]))
        value=json.loads(remap_excerpt(text,{15:99}));self.assertEqual(value['source_decision'],99)
        self.assertEqual(value['claim']['expected_return'],15);self.assertEqual(value['claim']['arguments'],[15]);self.assertEqual(value['claim']['evidence_refs'],[99])
    def test_cancellation_does_not_switch(self):
        c,s,l,p,a,_=self.open(primary_mode='cancel');self.assertIsNone(self.decide(l)[0]);self.assertFalse(a)
    def test_critic_proposal_does_not_directly_dispatch_tools(self):
        c,s,l,p,a,_=self.open(primary_mode='suggest')
        value,ref=l.decide('critic','Review and propose missing analysis')
        self.assertTrue(value['actions']);self.assertFalse(a)
        self.assertFalse(any(json.loads(spec)['invocation']['operation'].startswith('analysis.') for (spec,) in s.db.execute('SELECT spec FROM durable_tasks')))
    def test_no_cloud_permission_no_remote_model(self):
        c,s,l,p,a,policy=self.open(primary_mode='bad');c.close()
        cloud=profile('cloud','chatgpt');cloud['tasks']=['critic'];policy['profiles']=[cloud]
        c2,s2,l2,p2,a2,_=setup(self.target,self.work,primary_mode='bad',policy_override=policy)
        try:
            value,ref=self.decide(l2);self.assertFalse(a2);self.assertFalse(l2.decision_router.critic.admissible(ref))
        finally:c2.close();s2.close()
    def test_critic_reuses_model_slot_already_assigned_to_planning(self):
        c,s,l,p,a,policy=self.open(primary_mode='bad');c.close();policy['limits']['models']=2
        c2,s2,l2,p2,a2,_=setup(self.target,self.work,primary_mode='bad',policy_override=policy)
        try:
            l2.decision_router.assignment('decision/planner/0',policy['profiles'][0])
            value,ref=self.decide(l2);self.assertEqual(value['claims'][0]['expected_return'],18)
            identities={json.loads(raw)['state']['result']['identity']['model'] for key,raw in s2.db.execute(
                "SELECT key,payload FROM durable_checkpoints WHERE key LIKE 'stage/assignment/%'")}
            self.assertEqual(identities,{'alternate'})
        finally:c2.close();s2.close()
    def test_three_wrong_models_cannot_vote_15_into_truth(self):
        c,s,l,p,a,policy=self.open(primary_mode='bad');c.close()
        second=profile('another');second['tasks']=['critic'];second['priority']=1;policy['profiles'].append(second)
        c2,s2,l2,p2,a2,_=setup(self.target,self.work,primary_mode='bad',alt_mode='bad',policy_override=policy)
        try:
            value,ref=self.decide(l2);self.assertFalse(l2.decision_router.critic.admissible(ref));self.assertEqual(len(a2),2)
            self.assertEqual(value['claims'][0]['expected_return'],15)
            self.assertTrue(all(e['payload']['observed_return']==18 for e in s2.read(c2.run_id,c2.master.digest,'claim_verdict')))
        finally:c2.close();s2.close()
    def test_critic_candidate_does_not_gain_new_repair_after_primary_used_it(self):
        c,s,l,p,a,policy=self.open(primary_mode='format');c.close()
        second=profile('ready');second['tasks']=['critic'];second['priority']=1;policy['profiles'].append(second)
        c2,s2,l2,p2,a2,_=setup(self.target,self.work,primary_mode='format',policy_override=policy)
        def factory(p,policy):
            m=Model(p['model'],'format' if p['id']=='alternate' else 'good');a2.append(m);return m
        l2.decision_router.factory=factory
        try:
            value,ref=self.decide(l2);self.assertEqual(value['claims'][0]['expected_return'],18)
            self.assertEqual(s2.db.execute("SELECT count(*) FROM evidence WHERE kind='model_repair_attempt'").fetchone()[0],1)
            self.assertEqual(a2[0].calls,2)
        finally:c2.close();s2.close()

    def crash_case(self,cut):
        args=[sys.executable,'-B',__file__,'--child',str(self.target),str(self.work),cut]
        with (self.work/'first.log').open('w') as log:
            worker=subprocess.Popen(args,stdout=log,stderr=log)
            try:
                until=time.monotonic()+20
                while not (self.work/'ready').exists():
                    if worker.poll() is not None:self.fail((self.work/'first.log').read_text())
                    if time.monotonic()>until:self.fail('Critic fixture gate timed out')
                    time.sleep(.03)
                run=(self.work/'ready').read_text();worker.kill();worker.wait(timeout=5)
            finally:
                if worker.poll() is None:worker.kill();worker.wait()
        before=(self.work/'calls').read_text().splitlines();(self.work/'killed').touch()
        resumed=subprocess.run([*args,run],capture_output=True,text=True,timeout=20)
        after=(self.work/'calls').read_text().splitlines()
        if cut=='unknown':
            self.assertNotEqual(resumed.returncode,0);self.assertEqual(before,after);return
        self.assertEqual(resumed.returncode,0,resumed.stdout+resumed.stderr)
        if cut=='primary-check':
            self.assertEqual(sum('primary' in x for x in before),1);self.assertEqual(sum('primary' in x for x in after),1)
        else:self.assertEqual(before,after,'Completed Critic inference repeated')
        decoder=(self.work/'decoder').read_text().splitlines();self.assertEqual(len(decoder),len(set(decoder)))
        result=json.loads((self.work/'result.json').read_text());self.assertEqual(result['quality'],'scoped_claims_verified')
        for _ in range(2):
            repeat=subprocess.run([*args,run],capture_output=True,text=True,timeout=20)
            self.assertEqual(repeat.returncode,0,repeat.stderr);self.assertEqual(json.loads((self.work/'result.json').read_text()),result)
        self.assertEqual(after,(self.work/'calls').read_text().splitlines());self.assertEqual(decoder,(self.work/'decoder').read_text().splitlines())
    def test_sigkill_after_candidate_response_before_decision(self):self.crash_case('response')
    def test_sigkill_after_primary_verification_reuses_verifier(self):self.crash_case('primary-check')
    def test_sigkill_after_candidate_validation_before_acceptance(self):self.crash_case('candidate-check')
    def test_sigkill_after_scope_close_before_logical_receipt(self):self.crash_case('scope')
    def test_sigkill_before_response_receipt_blocks_model_switch(self):self.crash_case('unknown')


def crash_child():
    from rea_analysis import StaticAnalysis
    target,work,cut=sys.argv[2:5];work=Path(work)
    c,s,l,p,a,_=setup(target,work,resume=sys.argv[5] if len(sys.argv)>5 else None,primary_mode='bad')
    infer=Model.complete;once=RunCoordinator.once;execute=RunCoordinator.execute;command=StaticAnalysis.command
    current={'operation':None}
    def gate():
        if (work/'killed').exists():return
        (work/'ready').write_text(c.run_id)
        while True:time.sleep(.05)
    def complete(model,*args,**kw):
        with (work/'calls').open('a') as f:f.write(model.model+'\n');f.flush();os.fsync(f.fileno())
        if cut=='unknown':gate()
        return infer(model,*args,**kw)
    def checkpoint(coordinator,key,callback,**kw):
        value=once(coordinator,key,callback,**kw)
        if key.startswith('critic-check/') and not key.endswith('/basis'):
            if cut=='primary-check' and value.get('status')=='refuted_or_inconsistent':gate()
            if cut=='candidate-check' and value.get('status')=='scoped_claims_verified':gate()
        if cut=='scope' and key.startswith('critic-scope/') and key.endswith('/final'):gate()
        return value
    def operation(coordinator,key,invocation,**kw):
        old=current['operation'];current['operation']=coordinator.run_id+'/'+key
        try:
            value=execute(coordinator,key,invocation,**kw)
            response=value.get('response',{}) if isinstance(value,dict) else {}
            if cut=='response' and invocation.operation=='routing.inference' and response.get('model')=='alternate' and response.get('value',{}).get('claims'):gate()
            return value
        finally:current['operation']=old
    def decode(service,*args,**kw):
        if kw.get('operation')=='Independent claim disassembly':
            with (work/'decoder').open('a') as f:f.write(current['operation']+'\n');f.flush();os.fsync(f.fileno())
        return command(service,*args,**kw)
    try:
        with patch.object(Model,'complete',complete),patch.object(RunCoordinator,'once',checkpoint),\
            patch.object(RunCoordinator,'execute',operation),patch.object(StaticAnalysis,'command',decode):
            value,ref=l.decide('critic','Evaluate observed behavior',allowed_actions=[])
            if value is None:raise RuntimeError('Fixture Critic failed')
            q=l.decision_router.saved('critic-check/'+str(ref));result=dict(run_id=c.run_id,decision=value,id=ref,quality=q['status'],goal_verified=False)
            c.close(completed=True);(work/'result.json').write_text(json.dumps(result))
    finally:c.close();s.close()


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--child':crash_child()
    else:unittest.main()
