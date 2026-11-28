"""Deterministic evidence retrieval, real SQLite/coordinator/SIGKILL; no inference."""
import copy,hashlib,json,os,subprocess,sys,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from rea_context import POLICY,build,verify,budget_for
from rea_operations import fingerprint,Invocation
from rea_orchestrator import EvidenceStore,Context
from rea_run_coordinator import RunCoordinator
from rea_durable_analysis import registry_for,local_authority
from rea_llm_orchestration import LlmAnalysis
from rea_model_adapter import LocalModelAdapter
from rea_task_contract import TaskContract
from rea_task_store import RecoveryRequired
from sdk_combined_live import snapshot


def setup(root,run=None,*,dynamic=True,context=16384):
    target=root/'owned.elf'
    if not target.exists():target.write_bytes(b'Known inert bytes, NEVER executed')
    store=EvidenceStore(root/'state.sqlite');m=LocalModelAdapter('lmstudio','http://127.0.0.1:1234','scripted',context=context,output_tokens=768)
    task=TaskContract.create(hashlib.sha256(target.read_bytes()).hexdigest(),[dict(procedure='transform',arguments=[4])],'ghidra')
    cfg=dict(model=m.identity,task_contract=task.document)
    if dynamic:cfg['context_policy']=POLICY
    reg=registry_for(model=m)
    c=RunCoordinator(target,store,reg,local_authority(reg),configuration=cfg,run_id=run,window_seconds=30,budgets=dict(tokens=1048576))
    loop=LlmAnalysis(c.master,m,None,'Determine transform(4); never execute target')
    c.once('seed',lambda:c.master.record('operator','header_observation',dict(format='ELF')))
    return store,m,c,loop


def tool(c,procedure='transform',arguments=None,value=19,parents=()):
    return c.master.record('ghidra','tool_result',dict(action=dict(operation='ghidra_decompile',procedure=procedure),
        result=dict(engine='ghidra',result=dict(procedure=procedure,arguments=[4] if arguments is None else arguments,value=value)),
        limitations=['Scripted observation; not a live engine']),parents)


def fake(m,root=None,gate=None):
    def respond(messages,schema,**kw):
        m.calls+=1;body=json.loads(messages[-1]['content'])
        if root:
            with (root/'dispatch.jsonl').open('a') as f:f.write(json.dumps(dict(messages=messages,schema=schema))+'\n')
        if gate=='inflight':hold(root)
        refs=body.get('decision_constraints',{}).get('required_evidence_refs') or [body['evidence'][0]['id']]
        return dict(value=dict(rationale='Scripted only',actions=[],claims=[],hypotheses=[],assessment='insufficient',evidence_refs=refs),
            model=m.model,transport=m.identity,usage=dict(input_tokens=5,output_tokens=2))
    return respond


def hold(root):
    (root/'ready').write_text('1')
    while True:time.sleep(.02)


def manifest(c,role='planner',position=0):return c.journal.load_checkpoint(c.run_id,f'decision-response/decision/{role}/{position}/input')['result']


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        self.store,self.m,self.c,self.loop=setup(self.root)
        self.addCleanup(self.store.close);self.addCleanup(self.c.close)
    def decide(self,role='planner',refs=()):
        with patch.object(self.m,'complete',side_effect=fake(self.m)):
            return self.loop.decide(role,'Inspect evidence',allowed_actions=[],required_refs=refs)
    def test_old_evidence_among_thousand_unrelated_records(self):
        old=tool(self.c)
        for i in range(1000):tool(self.c,'irrelevant_'+str(i),[i],value=i)
        self.assertIsNotNone(self.decide()[0]);f=manifest(self.c)
        self.assertIn(old,[e['id'] for e in f['inputs']['evidence']]);self.assertGreater(f['context_manifest']['high_water'],1000)
        self.assertIn('task_arguments',next(e['reasons'] for e in f['context_manifest']['evidence'] if e['id']==old))
    def test_symbol_address_module_and_argument_relevance(self):
        from rea_context import rank
        entries=[dict(id=i+1,parents=[],kind='header_observation',payload=p) for i,p in enumerate([
            dict(procedure='0x000040',arguments=[4],module='owned.elf'),dict(procedure='0x40',arguments=[2]),dict(procedure='other',arguments=[4])])]
        contract=TaskContract.create(self.c.master.digest,[dict(procedure='0x40',arguments=[4])])
        r=rank(entries,contract,'analyst',[],'owned.elf');self.assertEqual(r[0]['entry']['id'],1)
        self.assertIn('target_module',r[0]['reasons']);self.assertGreater(r[0]['score'],r[1]['score'])
    def test_repeat_selection_and_manifest_are_deterministic(self):
        tool(self.c);inputs=dict(role='planner',goal='g',instruction='i',evidence=[])
        args=(self.loop,'planner','fixture',inputs,self.loop.schema,[self.loop.contract_ref])
        a=build(*args);b=build(*args);self.assertEqual(a,b);self.assertEqual(fingerprint(a),fingerprint(b))
    def test_role_specific_scores_share_same_evidence(self):
        from rea_context import rank
        entries=[dict(id=1,parents=[],kind='validation',payload=dict(procedure='transform')),dict(id=2,parents=[],kind='tool_failure',payload=dict(procedure='transform'))]
        planner=rank(entries,self.loop.contract,'planner',[],'owned.elf');critic=rank(entries,self.loop.contract,'critic',[],'owned.elf')
        self.assertEqual(planner[0]['entry']['id'],2);self.assertEqual(critic[0]['entry']['id'],1)
    def test_conflicting_and_negative_observations_kept_with_sources(self):
        a=tool(self.c,value=19);b=tool(self.c,value=21)
        bad=self.c.master.record('validator','claim_verdict',dict(claim=dict(procedure='transform',arguments=[4]),status='refuted',
            observed_return=19,reason='Scripted contradiction',method='fixture',scope='finite',source_decision=b),[b])
        self.decide('critic');f=manifest(self.c,'critic');ids=[e['id'] for e in f['inputs']['evidence']]
        self.assertTrue({a,b,bad}<=set(ids));state=f['context_manifest']['working_state']
        self.assertEqual(state['rejected_hypotheses'][0]['evidence_refs'],[bad]);self.assertFalse(state['independent_evidence'])
    def test_missing_and_foreign_required_refs_fail_before_model(self):
        other=self.store.append('foreign',self.c.master.digest,'foreign','header_observation',{})
        for ref in (99999,other):
            with patch.object(self.m,'complete') as call,self.assertRaises(RecoveryRequired):self.decide(refs=(ref,))
            call.assert_not_called()
    def test_wrong_target_rows_never_selected(self):
        foreign=self.store.append(self.c.run_id,'f'*64,'foreign','header_observation',dict(procedure='transform'))
        self.decide();self.assertNotIn(foreign,[e['id'] for e in manifest(self.c)['inputs']['evidence']])
    def test_corrupted_evidence_rejected_before_model(self):
        old=tool(self.c);self.store.db.execute('UPDATE evidence SET payload=? WHERE id=?',('{"changed":true}',old));self.store.db.commit()
        with patch.object(self.m,'complete') as call,self.assertRaises(ValueError):self.loop.decide('planner','inspect')
        call.assert_not_called()
    def test_broken_parent_provenance_rejected(self):
        old=tool(self.c);self.store.db.execute('UPDATE evidence SET parents=? WHERE id=?',('[999999]',old));self.store.db.commit()
        with patch.object(self.m,'complete') as call,self.assertRaises(RecoveryRequired):self.loop.decide('planner','inspect')
        call.assert_not_called()
    def test_input_checkpoint_failure_prevents_inference(self):
        old=self.c.once
        def fail(key,callback,**kw):
            if key.endswith('/input'):raise RecoveryRequired('Scripted disk write failure')
            return old(key,callback,**kw)
        with patch.object(self.c,'once',side_effect=fail),patch.object(self.m,'complete') as call,self.assertRaises(RecoveryRequired):self.loop.decide('planner','inspect')
        call.assert_not_called();self.assertEqual(self.c.journal.run(self.c.run_id)['consumed']['model_calls'],0)
    def test_manifest_must_exist_before_any_model_call(self):
        def respond(messages,schema,**kw):
            f=manifest(self.c);self.assertEqual(f['context_manifest']['serialized_input_sha256'],fingerprint(dict(messages=messages,schema=schema)))
            return fake(self.m)(messages,schema,**kw)
        with patch.object(self.m,'complete',side_effect=respond):self.loop.decide('planner','inspect')
    def test_new_decision_sees_new_evidence_old_manifest_fixed(self):
        tool(self.c);self.decide();old=manifest(self.c);new=tool(self.c,value=20)
        self.decide();fresh=manifest(self.c,position=1)
        self.assertEqual(manifest(self.c),old);self.assertGreater(fresh['context_manifest']['high_water'],old['context_manifest']['high_water'])
        self.assertIn(new,[e['id'] for e in fresh['inputs']['evidence']])
    def test_manifest_tampering_rejected(self):
        self.decide();f=copy.deepcopy(manifest(self.c));f['context_manifest']['role']='critic'
        with self.assertRaises(RecoveryRequired):verify(self.loop,'planner','decision/planner/0',f)
    def test_changed_source_after_freeze_rejected(self):
        old=tool(self.c);self.decide();f=manifest(self.c)
        self.store.db.execute('UPDATE evidence SET digest=? WHERE id=?',('0'*64,old));self.store.db.commit()
        with self.assertRaises(ValueError):verify(self.loop,'planner','decision/planner/0',f)
    def test_completed_replay_no_call_reservation_or_duplicate_evidence(self):
        tool(self.c);self.decide();f=manifest(self.c);run=self.c.run_id;self.c.close(completed=True)
        before=snapshot(self.store,self.c.journal,run)
        store,m,c,loop=setup(self.root,run)
        try:
            with patch('rea_context.rank',side_effect=AssertionError('No retrieval')),patch.object(m,'complete',side_effect=AssertionError('No inference')):
                loop.decide('planner','Inspect evidence',allowed_actions=[],required_refs=())
            c.close(completed=True);self.assertEqual(snapshot(store,c.journal,run),before);self.assertEqual(manifest(c),f)
        finally:c.close();store.close()
    def test_legacy_context_and_checkpoint_shape_unchanged(self):
        root=self.root/'legacy';root.mkdir();store,m,c,loop=setup(root,dynamic=False)
        try:
            tool(c)
            with patch.object(m,'complete',side_effect=fake(m)):loop.decide('planner','Inspect')
            self.assertNotIn('context_manifest',manifest(c));self.assertIsNone(loop.context_policy)
        finally:c.close();store.close()
    def test_required_context_too_large_no_silent_removal(self):
        refs=[tool(self.c,value='x'*3000) for _ in range(16)]
        with patch.object(self.m,'complete') as call,self.assertRaises(RecoveryRequired):self.loop.decide('planner','Inspect',required_refs=refs)
        call.assert_not_called()
    def test_summary_completed_tasks_and_remaining_budget(self):
        tool(self.c);self.decide();self.decide('analyst');f=manifest(self.c,'analyst')
        state=f['context_manifest']['working_state'];self.assertTrue(state['completed']);self.assertIn('tokens',state['remaining_budget'])
        for r in state['completed']:self.assertTrue(r['evidence_refs'])
    def test_cloud_consent_applies_after_retrieval(self):
        from rea_cloud_adapter import CloudConsent
        self.decide();f=manifest(self.c);msgs=[dict(role='system',content=self.loop.policy),dict(role='user',content=json.dumps(f['inputs']))]
        blocked=CloudConsent(self.c.master.digest,allow_goal=True,allow_excerpts=True,allow_task_scope=False)
        with self.assertRaises(ValueError):blocked.project(msgs,f['schema'])
        withheld=CloudConsent(self.c.master.digest,allow_goal=True,allow_excerpts=False,allow_task_scope=True).project(msgs,f['schema'])
        self.assertTrue(all(e['data_excerpt']=='[withheld by transfer policy]' for e in json.loads(withheld[1]['content'])['evidence']))
    def test_role_adapter_budget_not_shared_minimum(self):
        from rea_role_models import RoleModels
        small=LocalModelAdapter('lmstudio','http://127.0.0.1:1234','small',context=4096)
        roles=RoleModels(dict(planner=('p',self.m),critic=('q',small)),dict(p=2,q=2))
        self.assertEqual(budget_for(roles,'planner')['client_context'],16384)
        self.assertEqual(budget_for(roles,'critic')['client_context'],4096)
        self.assertIsNone(budget_for(roles,'planner')['loaded_context'])
    def test_loaded_and_declared_context_separate(self):
        from test_model_capabilities import policy
        from rea_role_policy import make_roles
        p=policy();roles,_=make_roles(p,p['target_sha256']);b=budget_for(roles,'planner',dict(role_policy=p))
        self.assertEqual(b['loaded_context'],16384);self.assertEqual(b['declared_max_context'],262144)
        self.assertEqual(b['client_context'],16384);self.assertEqual(b['reasoning_savings'],0)
    def test_responses_profile_context_is_observed_metadata_not_enforcement(self):
        from rea_local_responses import LocalResponsesAdapter
        from test_model_capabilities import profile
        p=profile();a=LocalResponsesAdapter(p,dict(version='fixture',artifacts={}),output_tokens=4096)
        b=budget_for(a,'analyst')
        self.assertEqual(b['loaded_context'],p['capability_snapshot']['loaded_context'])
        self.assertEqual(b['declared_max_context'],p['capability_snapshot']['max_context'])
        self.assertEqual(b['output_reservation'],4096);self.assertEqual(b['reasoning_savings'],0)
        a.profile['model']='different'
        with self.assertRaises((ValueError,RecoveryRequired)):budget_for(a,'analyst')
    def test_official_import_retains_local_receipt_and_remote_provenance(self):
        from rea_lab_client import LabTools
        # Exercise the actual atomic import writer, with an already authenticated
        # packet fixture; no transport, worker, remote machine or model.
        tools=object.__new__(LabTools)
        packet=dict(receipt=dict(worker_id='fixture-worker',operation_id='op-fixture',state='completed'),receipt_sha256='a'*64,
            body=dict(observations=[dict(id=1,kind='header_observation',payload=dict(procedure='transform',remote_run='another-worker-run'),parents=[])],
                      result=dict(engine='ghidra',evidence_ref=1,procedure='transform')))
        action=dict(operation='ghidra_decompile',procedure='transform')
        def imported(ctx,params):return self.c.once('import-fixture',lambda:tools._import(ctx,action,packet,[]))
        saved=self.c.execute('import-op',Invocation('core.headers'),handler=imported)
        self.decide(refs=(saved['refs'][-1],));f=manifest(self.c)
        self.assertTrue(set(saved['refs'])<=set(e['id'] for e in f['inputs']['evidence']))
        self.assertEqual(self.c.journal.db.execute('SELECT count(*) FROM durable_imports').fetchone()[0],1)
    def test_invalid_opt_in_policy_fails_closed(self):
        from rea_context import policy
        for p in (None,{},dict(POLICY,algorithm='other'),dict(POLICY,max_evidence=10000)):
            with self.subTest(policy=p),self.assertRaises(RecoveryRequired):policy(p)
    def test_offline_restore_does_not_require_current_catalogue(self):
        self.decide();f=manifest(self.c)
        with patch('rea_role_policy.local_catalog',side_effect=AssertionError('No model discovery')),patch('rea_context.rank',side_effect=AssertionError('No retrieval')):
            self.assertEqual(verify(self.loop,'planner','decision/planner/0',f),f)
    def test_unknown_settings_do_not_gain_reasoning_budget_space(self):
        b=budget_for(self.m,'planner');self.assertEqual(b['input_limit'],self.m.context-self.m.output_tokens-POLICY['safety_bytes'])
        self.assertEqual(b['reasoning_savings'],0)
    def test_repair_dispatch_keeps_separate_input_hash_without_mutating_base(self):
        calls=[]
        def response(messages,schema,**kw):
            calls.append(messages)
            r=fake(self.m)(messages,schema,**kw)
            if len(calls)==1:r['value']['evidence_refs']=[99999]
            return r
        with patch.object(self.m,'complete',side_effect=response):self.loop.decide('planner','Inspect',allowed_actions=[])
        self.assertEqual(len(calls),2);f=manifest(self.c)
        for attempt,request in enumerate(calls):
            state=self.c.journal.load_checkpoint(self.c.run_id,'decision-response/decision/planner/0/context-request-'+str(attempt))['result']
            self.assertEqual(state['manifest_sha256'],f['context_manifest_sha256'])
            self.assertEqual(state['serialized_input_sha256'],fingerprint(dict(messages=request,schema=f['schema'])))
        self.assertNotIn('decision_repair',f['inputs'])
    def test_frozen_cross_scope_message_cannot_pass(self):
        self.decide();f=copy.deepcopy(manifest(self.c));f['inputs']['target_sha256']='0'*64
        f['context_manifest']['serialized_input_sha256']=fingerprint(dict(messages=[],schema=f['schema']))
        f['context_manifest_sha256']=fingerprint(f['context_manifest'])
        with self.assertRaises(RecoveryRequired):verify(self.loop,'planner','decision/planner/0',f)
    def crash(self,gate):
        root=self.root/gate;root.mkdir()
        child=subprocess.Popen([sys.executable,'-B',__file__,'--worker',str(root),gate],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            end=time.monotonic()+20
            while not (root/'ready').exists():
                if child.poll() is not None:self.fail(child.communicate()[1].decode())
                if time.monotonic()>end:self.fail('Gate timeout')
                time.sleep(.02)
            child.kill();child.wait(timeout=5)
        finally:
            if child.poll() is None:child.kill();child.wait()
            child.stdout.close();child.stderr.close()
        run=(root/'run-id').read_text();store,m,c,loop=setup(root,run)
        try:
            frozen=manifest(c);new=tool(c,value=42)
            with patch('rea_context.rank',side_effect=AssertionError('No new retrieval')),patch.object(m,'complete',side_effect=fake(m,root)):
                value,_=loop.decide('planner','Inspect evidence',allowed_actions=[],required_refs=())
            self.assertEqual(manifest(c),frozen);self.assertNotIn(new,[e['id'] for e in frozen['inputs']['evidence']])
            calls=(root/'dispatch.jsonl').read_text().splitlines() if (root/'dispatch.jsonl').exists() else []
            self.assertEqual(len(calls),1)
            self.assertEqual(value is None,gate=='inflight')
            if gate=='input':self.assertEqual(json.loads(calls[0])['messages'],[dict(role='system',content=loop.policy),dict(role='user',content=json.dumps(frozen['inputs'],ensure_ascii=False,sort_keys=True))])
        finally:c.close();store.close()
    def test_sigkill_after_manifest_uses_pinned_context(self):self.crash('input')
    def test_sigkill_inflight_preserves_unknown_no_new_call(self):self.crash('inflight')
    def test_sigkill_after_outcome_reuses_saved_decision(self):self.crash('outcome')


def worker(root,gate):
    root=Path(root);store,m,c,loop=setup(root);(root/'run-id').write_text(c.run_id);tool(c)
    old=c.once
    def once(key,callback,**kw):
        result=old(key,callback,**kw)
        if (gate=='input' and key.endswith('/input')) or (gate=='outcome' and key.endswith('/outcome-0')):hold(root)
        return result
    c.once=once
    with patch.object(m,'complete',side_effect=fake(m,root,gate)):loop.decide('planner','Inspect evidence',allowed_actions=[],required_refs=())
    c.close();store.close()

if __name__=='__main__':
    if len(sys.argv)>1:worker(sys.argv[2],sys.argv[3])
    else:unittest.main()
