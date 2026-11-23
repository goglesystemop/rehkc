"""Scripted models + known ELF; actual LM Studio/Ghidra is a separate acceptance."""
import copy,json,os,shutil,subprocess,sys,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
from rea_decision_routing import DecisionRouter,decision_policy,SCHEMA
from rea_durable_analysis import registry_for,local_authority
from rea_llm_orchestration import LlmAnalysis
from rea_model_adapter import ModelOutputError,object_schema
from rea_operations import Operation,Invocation,fingerprint
from rea_orchestrator import EvidenceStore,AnalysisStopped
from rea_run_coordinator import RunCoordinator,local_discovery
from rea_task_store import RecoveryRequired,BudgetExhausted
from test_claim_validation import SOURCE
from test_quality_routing import profile

ACTION=dict(operation='ghidra_decompile',procedure='checksum')


class Scripted:
    def __init__(self,name='primary',modes=None):
        self.model=name;self.provider='lmstudio';self.context=16384;self.output_tokens=1024
        self.max_calls=24;self.request_timeout=10;self.calls=0;self.modes=modes or {}
    @property
    def identity(self):return dict(provider='lmstudio',origin='http://127.0.0.1:1234',model=self.model)
    def complete(self,messages,schema,**kw):
        kw.get('check',lambda:None)();self.calls+=1
        if set(schema['properties'])=={'ready'}:value={'ready':True}
        else:
            body=json.loads(messages[-1]['content']);mode=self.modes.get(body['role'],'good')
            if mode=='format':raise ModelOutputError('fixture JSON error',dict(model=self.model,transport=self.identity,content='{"rationale":'))
            if mode=='cancel':raise AnalysisStopped('fixture cancellation')
            if mode=='unknown':raise RecoveryRequired('Fixture lost response receipt')
            if mode=='ambiguous':raise TimeoutError('fixture cannot prove whether inference started')
            if mode=='transport':
                from rea_inference import InferenceNotSent
                raise InferenceNotSent('fixture proves failure before inference dispatch')
            refs=body.get('decision_constraints',{}).get('required_evidence_refs',[]) or [body['evidence'][-1]['id']]
            value=dict(rationale='Fixture proposal, not a verified binary claim',hypotheses=[],evidence_refs=refs,
                actions=[copy.deepcopy(ACTION)],assessment='sufficient',claims=[])
            if body['role']=='critic':value['actions']=[]
            if mode=='unsafe':value['actions']=[dict(operation='shell',procedure='id')]
            if mode=='foreign':value['evidence_refs']=[999999]
            if mode=='identity':self.model='changed'
            if mode=='repeat':value['assessment']='insufficient'
            if mode=='empty':value['actions']=[];value['assessment']='insufficient'
        return dict(model=self.model,transport=self.identity,value=value,usage={},elapsed=.001)


def setup(target,work,*,resume=None,primary_modes=None,alternative_modes=None,policy_override=None):
    work=Path(work);store=EvidenceStore(work/'state.sqlite')
    p=profile('alternate');p['tasks']=['planning','analysis']
    policy=dict(schema=SCHEMA,profiles=[p],limits=dict(models=3,model_calls=24,tokens=1048576,seconds=120,cost_micros=0),
        resource_directory=str((work/'resources').resolve()),cloud_consent=None,cloud_auth_directory=None)
    if policy_override:policy=policy_override
    policy=decision_policy(policy);primary=Scripted(modes=primary_modes)
    registry=registry_for(model=primary,decision_policy=policy)
    def native(ctx,params):
        with (work/'native-calls').open('a') as f:f.write('fixture native dispatch\n');f.flush();os.fsync(f.fileno())
        return ctx.publish('tool_result',dict(action=ACTION,result=dict(engine='fixture'),status='observed',limitations=['fixture']))
    registry.register(Operation('analysis.ghidra_decompile','1',object_schema(dict(procedure={'type':'string','maxLength':256})),
        native,effect='temporary',discover=local_discovery))
    c=RunCoordinator(target,store,registry,local_authority(registry),run_id=resume,window_seconds=30,
        configuration=dict(decision_routing=policy),budgets=dict(model_calls=policy['limits']['model_calls'],tokens=1048576))
    loop=LlmAnalysis(c.master,primary,None,'Fixture static goal')
    created=[]
    def factory(profile,policy):
        model=Scripted(profile['model'],alternative_modes);created.append(model);return model
    loop.decision_router=DecisionRouter(c,primary,policy,adapter_factory=factory,prepare=lambda *a:dict(fixture=True))
    c.once('seed',lambda:c.master.record('fixture','header_observation',dict(format='ELF')))
    return c,store,loop,primary,created,policy


class StageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which('cc'):raise unittest.SkipTest('Compiler missing')
        cls.tmp=tempfile.TemporaryDirectory();cls.root=Path(cls.tmp.name);cls.target=cls.root/'sample.elf'
        cls.root.joinpath('sample.c').write_text(SOURCE)
        subprocess.run(['cc','-O0','-no-pie','-o',str(cls.target),str(cls.root/'sample.c')],check=True,capture_output=True)
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    def setUp(self):self.tmpcase=tempfile.TemporaryDirectory();self.addCleanup(self.tmpcase.cleanup);self.work=Path(self.tmpcase.name)
    def open(self,**kw):
        values=setup(self.target,self.work,**kw);self.addCleanup(values[1].close);self.addCleanup(values[0].close);return values
    def test_planning_failure_repaired_once_then_other_model_imported(self):
        c,s,loop,p,alts,_=self.open(primary_modes={'planner':'format'})
        value,ident=loop.decide('planner','Plan',allowed_actions=[ACTION])
        self.assertEqual(value['actions'],[ACTION]);self.assertEqual(p.calls,2);self.assertEqual(alts[0].calls,2)
        row=next(e for e in s.read(c.run_id,c.master.digest) if e['id']==ident)
        self.assertEqual(row['payload']['model'],'alternate');self.assertTrue(row['payload']['source_child_run'])
        self.assertFalse((self.work/'native-calls').exists())
    def test_analysis_handoff_preserves_parent_planner_reference(self):
        c,s,loop,p,alts,_=self.open(primary_modes={'analyst':'format'})
        plan,ref=loop.decide('planner','Plan',allowed_actions=[ACTION])
        choice,ident=loop.decide('analyst','Select',allowed_actions=[ACTION],required_refs=(ref,))
        self.assertIn(ref,choice['evidence_refs'])
        self.assertTrue(s.read(c.run_id,c.master.digest,'agent_decision')[-1]['payload']['source_child_decision'])
    def test_one_repair_across_all_models_for_one_logical_decision(self):
        c,s,loop,p,alts,policy=self.open(primary_modes={'planner':'format'},alternative_modes={'planner':'format'})
        value,ident=loop.decide('planner','Plan',allowed_actions=[ACTION])
        self.assertIsNone(value);self.assertEqual(alts[0].calls,2)
        self.assertEqual(s.db.execute("SELECT count(*) FROM evidence WHERE kind='model_repair_attempt'").fetchone()[0],1)
    def test_unsafe_primary_never_switches_or_executes(self):
        c,s,loop,p,alts,_=self.open(primary_modes={'planner':'unsafe'})
        self.assertIsNone(loop.decide('planner','Plan',allowed_actions=[ACTION])[0]);self.assertFalse(alts)
        self.assertFalse((self.work/'native-calls').exists())
    def test_cancel_never_switches(self):
        c,s,loop,p,alts,_=self.open(primary_modes={'planner':'cancel'})
        self.assertIsNone(loop.decide('planner','Plan',allowed_actions=[ACTION])[0]);self.assertFalse(alts)
    def test_unknown_receipt_cannot_be_bypassed(self):
        c,s,loop,p,alts,_=self.open(primary_modes={'planner':'unknown'})
        with self.assertRaises(RecoveryRequired):loop.decide('planner','Plan',allowed_actions=[ACTION])
        self.assertFalse(alts)
    def test_primary_identity_change_stops_without_switch(self):
        c,s,loop,p,alts,_=self.open(primary_modes={'planner':'identity'})
        with self.assertRaises(RecoveryRequired):loop.decide('planner','Plan',allowed_actions=[ACTION])
        self.assertFalse(alts)
    def test_candidate_unsafe_cannot_switch_again(self):
        c,s,loop,p,alts,_=self.open(primary_modes={'planner':'format'},alternative_modes={'planner':'unsafe'})
        with self.assertRaises(RecoveryRequired):loop.decide('planner','Plan',allowed_actions=[ACTION])
        self.assertEqual(len(alts),1)
    def test_no_switch_for_valid_primary(self):
        c,s,loop,p,alts,_=self.open();self.assertIsNotNone(loop.decide('planner','Plan',allowed_actions=[ACTION])[0]);self.assertFalse(alts)
    def test_insufficient_empty_actions_does_not_prove_model_failure(self):
        c,s,loop,p,alts,_=self.open(primary_modes={'planner':'empty'})
        self.assertFalse(loop.decide('planner','Plan',allowed_actions=[ACTION])[0]['actions']);self.assertFalse(alts)
    def test_native_dispatch_owned_by_original_run_only(self):
        c,s,loop,p,alts,_=self.open(primary_modes={'planner':'format'})
        value,ident=loop.decide('planner','Plan',allowed_actions=[ACTION])
        c.execute('native',Invocation('analysis.ghidra_decompile',dict(procedure='checksum'),evidence_refs=(ident,)))
        rows=s.db.execute("SELECT run,spec FROM durable_tasks WHERE spec LIKE '%analysis.ghidra_decompile%'").fetchall()
        self.assertEqual(len(rows),1);self.assertEqual(rows[0][0],c.run_id)
    def test_root_budget_shared_not_reset_by_handoff(self):
        c,s,loop,p,alts,policy=self.open(primary_modes={'planner':'format'})
        s.db.execute('UPDATE durable_runs SET budgets=json_set(budgets,\'$.model_calls\',2) WHERE id=?',(c.run_id,));s.db.commit()
        with self.assertRaises(BudgetExhausted):loop.decide('planner','Plan',allowed_actions=[ACTION])
        self.assertEqual(p.calls,2);self.assertTrue(all(a.calls==0 for a in alts))
    def test_model_limit_counts_assignments_across_roles(self):
        c,s,loop,p,alts,policy=self.open(primary_modes={'planner':'format','analyst':'format'})
        plan,ref=loop.decide('planner','Plan',allowed_actions=[ACTION])
        value,ident=loop.decide('analyst','Select',allowed_actions=[ACTION],required_refs=(ref,))
        self.assertIsNotNone(value);self.assertEqual({a.model for a in alts},{'alternate'})
        self.assertEqual(s.db.execute("SELECT count(*) FROM evidence WHERE kind='model_repair_attempt'").fetchone()[0],2)
    def test_completed_decisions_and_native_receipt_repeat_without_model(self):
        c,s,loop,p,alts,policy=self.open(primary_modes={'planner':'format'})
        value,ident=loop.decide('planner','Plan',allowed_actions=[ACTION]);run=c.run_id
        invocation=Invocation('analysis.ghidra_decompile',dict(procedure='checksum'),evidence_refs=(ident,))
        c.execute('native',invocation);c.close(completed=True)
        for _ in range(2):
            c2,s2,l2,p2,a2,_=setup(self.target,self.work,resume=run,primary_modes={'planner':'format'})
            try:
                self.assertEqual(l2.decide('planner','Plan',allowed_actions=[ACTION]),[value,ident])
                c2.execute('native',invocation);self.assertEqual(p2.calls,0);self.assertFalse(a2)
            finally:c2.close(completed=True);s2.close()
        self.assertEqual(len((self.work/'native-calls').read_text().splitlines()),1)
    def test_policy_mutation_on_resume_refused(self):
        c,s,loop,p,alts,policy=self.open();run=c.run_id;c.close()
        policy['limits']['model_calls']-=1
        with self.assertRaises(RecoveryRequired):setup(self.target,self.work,resume=run,policy_override=policy)
    def test_role_capabilities_required(self):
        c,s,loop,p,alts,policy=self.open();policy['profiles'][0]['tasks']=['shell']
        with self.assertRaises(ValueError):decision_policy(policy)
    def another(self,policy,**kwargs):
        values=setup(self.target,self.work,policy_override=policy,**kwargs)
        self.addCleanup(values[1].close);self.addCleanup(values[0].close);return values
    def test_distinct_model_limit_cannot_reset_between_roles(self):
        c,s,l,p,a,policy=self.open();c.close()
        policy['limits']['models']=2
        plan=profile('plan');plan['tasks']=['planning']
        analysis=profile('analysis');analysis['tasks']=['analysis'];policy['profiles']=[plan,analysis]
        c,s,l,p,a,_=self.another(policy,primary_modes={'planner':'format','analyst':'format'})
        value,ref=l.decide('planner','Plan',allowed_actions=[ACTION]);self.assertIsNotNone(value)
        value,ref=l.decide('analyst','Select',allowed_actions=[ACTION],required_refs=(ref,))
        self.assertIsNone(value);self.assertEqual([m.model for m in a],['plan'])
    def test_role_filter_precedes_candidate_limit(self):
        c,s,l,p,a,policy=self.open();c.close();policy['limits']['models']=2
        other=profile('only-analysis');other['tasks']=['analysis'];planned=profile('plan');planned['tasks']=['planning'];planned['priority']=1
        policy['profiles']=[other,planned]
        c,s,l,p,a,_=self.another(policy,primary_modes={'planner':'format'})
        value,ref=l.decide('planner','Plan',allowed_actions=[ACTION]);self.assertIsNotNone(value);self.assertEqual(a[0].model,'plan')
    def test_cloud_without_target_and_auth_permission_never_created(self):
        c,s,l,p,a,policy=self.open();c.close();cloud=profile('cloud','chatgpt');cloud['tasks']=['planning'];policy['profiles']=[cloud]
        c,s,l,p,a,_=self.another(policy,primary_modes={'planner':'format'})
        self.assertIsNone(l.decide('planner','Plan',allowed_actions=[ACTION])[0]);self.assertFalse(a)
    def test_repeated_action_without_known_novel_alternative_does_not_switch(self):
        c,s,l,p,a,_=self.open(primary_modes={'planner':'repeat'});l.attempted.add(('ghidra_decompile','checksum'))
        self.assertIsNotNone(l.decide('planner','Plan',allowed_actions=[ACTION])[0]);self.assertFalse(a)
    def test_candidate_cannot_rename_repeated_action_sufficient_to_claim_progress(self):
        c,s,l,p,a,_=self.open(primary_modes={'planner':'repeat'});l.attempted.add(('ghidra_decompile','checksum'))
        choices=[ACTION,dict(operation='radare_disassemble',procedure='checksum')]
        value,ref=l.decide('planner','Plan',allowed_actions=choices)
        row=next(e for e in s.read(c.run_id,c.master.digest) if e['id']==ref)
        self.assertNotIn('source_child_run',row['payload']);self.assertEqual(value['assessment'],'insufficient')
    def test_global_critic_calls_use_same_budget(self):
        c,s,l,p,a,_=self.open(primary_modes={'planner':'format'})
        plan,ref=l.decide('planner','Plan',allowed_actions=[ACTION]);self.assertEqual(c.journal.run(c.run_id)['consumed']['model_calls'],4)
        value,ref=l.decide('critic','Review',allowed_actions=[],required_refs=(ref,))
        self.assertIsNotNone(value);self.assertEqual(c.journal.run(c.run_id)['consumed']['model_calls'],5)
    def test_global_deadline_stops_before_any_model_or_alternative(self):
        c,s,l,p,a,_=self.open();c.master.deadline=time.monotonic()-1
        with self.assertRaises(AnalysisStopped):l.decide('planner','Plan',allowed_actions=[ACTION])
        self.assertEqual(p.calls,0);self.assertFalse(a)
    def test_proven_not_sent_candidate_can_select_next_admitted_model(self):
        c,s,l,p,a,policy=self.open();c.close()
        first=profile('offline');first['tasks']=['planning'];second=profile('ready');second['tasks']=['planning'];second['priority']=1
        policy['profiles']=[first,second]
        c,s,l,p,a,_=self.another(policy,primary_modes={'planner':'format'})
        def factory(profile,policy):
            result=Scripted(profile['model'],{'planner':'transport'} if profile['id']=='offline' else {})
            a.append(result);return result
        l.decision_router.factory=factory
        value,ref=l.decide('planner','Plan',allowed_actions=[ACTION])
        self.assertIsNotNone(value);self.assertEqual([m.model for m in a],['offline','ready'])
        self.assertEqual(s.db.execute("SELECT count(*) FROM evidence WHERE kind='model_repair_attempt'").fetchone()[0],1)

    def test_timeout_candidate_cannot_select_next_model_or_redispatch_on_resume(self):
        c,s,l,p,a,policy=self.open();c.close()
        first=profile('uncertain');first['tasks']=['planning'];second=profile('must-not-run');second['tasks']=['planning'];second['priority']=1
        policy['profiles']=[first,second]
        c,s,l,p,a,_=self.another(policy,primary_modes={'planner':'format'})
        def factory(profile,policy):
            result=Scripted(profile['model'],{'planner':'ambiguous'});a.append(result);return result
        l.decision_router.factory=factory
        with self.assertRaises(RecoveryRequired):l.decide('planner','Plan',allowed_actions=[ACTION])
        self.assertEqual([m.model for m in a],['uncertain'])
        states=c.journal.tasks(c.run_id)
        self.assertTrue(any(row['state']=='unknown' for key,row in states.items() if key.startswith('routing-call/')))

    def crash_case(self,cut):
        args=[sys.executable,'-B',__file__,'--child',str(self.target),str(self.work),cut]
        with (self.work/'first.log').open('w') as log:
            worker=subprocess.Popen(args,stdout=log,stderr=log)
            try:
                until=time.monotonic()+20
                while not (self.work/'ready').exists():
                    if worker.poll() is not None:self.fail((self.work/'first.log').read_text())
                    if time.monotonic()>until:self.fail('Fixture gate timed out')
                    time.sleep(.03)
                run=(self.work/'ready').read_text();worker.kill();worker.wait(timeout=5)
            finally:
                if worker.poll() is None:worker.kill();worker.wait()
        before=[json.loads(x) for x in (self.work/'calls').read_text().splitlines()]
        (self.work/'killed').touch()
        resumed=subprocess.run([*args,run],capture_output=True,text=True,timeout=20)
        after=[json.loads(x) for x in (self.work/'calls').read_text().splitlines()]
        if cut=='unknown':
            self.assertNotEqual(resumed.returncode,0);self.assertEqual(before,after)
            self.assertFalse((self.work/'native-calls').exists());return
        self.assertEqual(resumed.returncode,0,resumed.stdout+resumed.stderr)
        if cut=='repair':
            self.assertEqual(sum(x['model']=='primary' for x in before),2)
            self.assertEqual(sum(x['model']=='primary' for x in after),2)
        else:self.assertEqual(before,after,'Completed model inference repeated')
        self.assertEqual(len((self.work/'native-calls').read_text().splitlines()),1)
        result=json.loads((self.work/'result.json').read_text())
        for _ in range(2):
            repeat=subprocess.run([*args,run],capture_output=True,text=True,timeout=20)
            self.assertEqual(repeat.returncode,0,repeat.stderr);self.assertEqual(json.loads((self.work/'result.json').read_text()),result)
        self.assertEqual(after,[json.loads(x) for x in (self.work/'calls').read_text().splitlines()])
    def test_sigkill_after_primary_repair_receipt_no_second_repair_or_inference(self):self.crash_case('repair')
    def test_sigkill_after_candidate_response_before_child_decision(self):self.crash_case('candidate')
    def test_sigkill_after_import_before_parent_decision_receipt(self):self.crash_case('import')
    def test_sigkill_after_native_receipt_does_not_dispatch_again(self):self.crash_case('native')
    def test_sigkill_before_inference_receipt_blocks_without_switch(self):self.crash_case('unknown')


def crash_child():
    target,work,cut=sys.argv[2:5];work=Path(work)
    c,s,loop,p,alts,policy=setup(target,work,resume=sys.argv[5] if len(sys.argv)>5 else None,
        primary_modes={'planner':'format'})
    infer=Scripted.complete;execute=RunCoordinator.execute;once=RunCoordinator.once
    def gate():
        if (work/'killed').exists():return
        (work/'ready').write_text(c.run_id)
        while True:time.sleep(.05)
    def complete(model,messages,schema,**kw):
        body=json.loads(messages[-1]['content'])
        with (work/'calls').open('a') as f:
            f.write(json.dumps(dict(model=model.model,role=body.get('role'),repair='decision_repair' in body))+'\n');f.flush();os.fsync(f.fileno())
        if cut=='unknown':gate()
        return infer(model,messages,schema,**kw)
    def operation(coordinator,key,invocation,**kw):
        result=execute(coordinator,key,invocation,**kw)
        if invocation.operation=='routing.inference':
            if cut=='repair' and result.get('kind')=='format' and len((work/'calls').read_text().splitlines())==2:gate()
            if cut=='candidate' and result.get('response',{}).get('model')=='alternate' and result['response']['value'].get('actions'):gate()
        if cut=='native' and invocation.operation=='analysis.ghidra_decompile':gate()
        return result
    def checkpoint(coordinator,key,callback,**kw):
        result=once(coordinator,key,callback,**kw)
        if cut=='import' and key=='stage/decision/planner/0/final' and result.get('imported'):gate()
        return result
    try:
        with patch.object(Scripted,'complete',complete),patch.object(RunCoordinator,'execute',operation),patch.object(RunCoordinator,'once',checkpoint):
            value,ident=loop.decide('planner','Plan',allowed_actions=[ACTION])
            if value is None:raise RuntimeError('Fixture decision rejected')
            native=c.execute('native',Invocation('analysis.ghidra_decompile',dict(procedure='checksum'),evidence_refs=(ident,)))
            result=dict(run_id=c.run_id,decision=value,id=ident,native=native)
            c.close(completed=True)
            (work/'result.json').write_text(json.dumps(result))
    finally:c.close();s.close()


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--child':crash_child()
    else:unittest.main()
