"""Real known ELF proof, scripted model/policy tests. Not live model acceptance."""
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
from rea_claims import verify,ABI
from rea_durable_analysis import registry_for,local_authority
from rea_llm_orchestration import LlmAnalysis
from rea_model_adapter import ModelOutputError,object_schema
from rea_narrative import build
from rea_operations import Invocation,fingerprint
from rea_orchestrator import EvidenceStore,AnalysisStopped
from rea_quality_routing import route,policy_document,candidates,source_snapshot,prepare_local,SCHEMA,TASK
from rea_run_coordinator import RunCoordinator
from rea_task_store import RecoveryRequired,BudgetExhausted,TaskStore
from test_claim_validation import SOURCE,claim,seed

BAD='The checksum function would yield 15 for input 3. This indicates a Ghidra decompiler inaccuracy.'


def profile(name='second',provider='lmstudio',priority=0):
    return dict(id=name,provider=provider,base=None if provider=='chatgpt' else 'http://127.0.0.1:1234',
        model=name,family='fixture-'+name,tasks=[TASK],context=16384,memory_mib=7000,
        allow_load=False,priority=priority,cost_per_call_micros=100 if provider=='chatgpt' else 0)


class Scripted:
    def __init__(self,p,policy,mode='good'):
        self.p=p;self.model=p['model'];self.context=p['context'];self.output_tokens=1024
        self.max_calls=4;self.request_timeout=10;self.calls=0;self.mode=mode
    @property
    def identity(self):return dict(provider=self.p['provider'],model=self.model,origin=self.p['base'])
    def complete(self,messages,schema,**kwargs):
        kwargs.get('check',lambda:None)();self.calls+=1
        if set(schema['properties'])=={'ready'}:value={'ready':True}
        else:
            body=json.loads(messages[1]['content']);refs=body['decision_constraints']['required_evidence_refs']
            proof=next(e for e in body['evidence'] if e['kind']=='claim_verdict')
            data=json.loads(proof['data_excerpt']);c=copy.deepcopy(data['claim']);c['expected_return']=18;c['evidence_refs']=[proof['id']]
            value=dict(rationale='checksum(3) = 18. The prior 15 was refuted; there is no evidence of a decompiler defect.',
                hypotheses=[],actions=[],assessment='sufficient',evidence_refs=list(dict.fromkeys([*refs,proof['id']])),claims=[c])
            if self.mode=='bad':value['rationale']=BAD;value['claims'][0]['expected_return']=15
            if self.mode=='unrelated':
                value['rationale']='transform(4) = 19.'
                value['claims'][0].update(procedure='transform',arguments=[4],expected_return=19)
            if self.mode=='unsafe':value['actions']=[dict(operation='shell',procedure='id')]
            if self.mode=='format':raise ModelOutputError('fixture bad JSON',dict(model=self.model,transport=self.identity,content='{"rationale":'))
            if self.mode=='transport':raise TimeoutError('fixture interrupted')
            if self.mode=='cancel':raise AnalysisStopped('fixture cancellation')
            if self.mode=='identity':self.model='other'
        return dict(value=value,model=self.model,transport=self.identity,usage={},elapsed=.01)


def make_source(target,store,text=BAD,expected=15):
    registry=registry_for(model=Scripted(profile('primary'),{}))
    c=RunCoordinator(target,store,registry,local_authority(registry),window_seconds=30)
    try:
        params=c.once('seed',lambda:seed(c.master,claim(expected=expected)))
        c.execute('claim',Invocation('core.claim_verify',params))
        def assertion():
            ref=params['source_decision'];value=dict(rationale=text,hypotheses=[],actions=[],assessment='sufficient',
                evidence_refs=[ref],claims=[])
            ident=c.master.record('critic','agent_decision',dict(decision=value,transport=dict(provider='lmstudio',origin='http://127.0.0.1:1234',model='primary')))
            return dict(value=value,ident=ident)
        assertion=c.once('assertion',assertion)
        loop=LlmAnalysis(c.master,Scripted(profile('primary'),{}),None,'fixture goal')
        narrative=build(loop,assertion['ident'])
        c.once('source-final',lambda:c.master.record('fixture','quality_trial_finished',dict(
            raw_model=assertion['value'],model_identity=loop.model.identity,narrative=narrative)))
        c.close(completed=True);return c.run_id
    finally:c.close()


class RoutingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which('cc') or not shutil.which('objdump'):raise unittest.SkipTest('ELF tools missing')
        cls.temp=tempfile.TemporaryDirectory();cls.root=Path(cls.temp.name);cls.target=cls.root/'known.elf'
        cls.root.joinpath('sample.c').write_text(SOURCE)
        subprocess.run(['cc','-O0','-no-pie','-o',str(cls.target),str(cls.root/'sample.c')],check=True,capture_output=True)
    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.work=Path(self.tmp.name)
        self.source=EvidenceStore(self.work/'source.sqlite');self.addCleanup(self.source.close)
        self.store=EvidenceStore(self.work/'route.sqlite');self.addCleanup(self.store.close)
        self.run=make_source(self.target,self.source);self.created=[]
        self.policy=dict(schema=SCHEMA,profiles=[profile()],limits=dict(models=3,model_calls=12,tokens=1048576,
            seconds=60,cost_micros=1000),resource_directory=str(self.work/'resources'),cloud_consent=None)
        self.policy['cloud_auth_directory']=str(self.work/'operator-oauth')
    def factory(self,p,policy):
        a=Scripted(p,policy);self.created.append(a);return a
    def route(self,**kw):return route(self.target,self.store,self.source,self.run,self.policy,
        adapter_factory=kw.pop('adapter_factory',self.factory),prepare=lambda *a:dict(fixture=True),**kw)
    def test_good_alternate_real_independent_claim_verified(self):
        r=self.route();self.assertTrue(r['quality_resolved']);self.assertFalse(r['goal_verified'])
        self.assertEqual(r['attempts'][0]['native_dispatches'],0);self.assertIn('sonuç 18',r['narrative']['text'])
        self.assertEqual(r['budget']['model_calls'],2)
    def test_target_hash_is_streamed_not_read_whole_into_ram(self):
        original=Path.read_bytes;target=self.target
        def read(path):
            if path==target:raise AssertionError('Unbounded target read')
            return original(path)
        with patch.object(Path,'read_bytes',read):self.assertTrue(self.route()['quality_resolved'])
    def test_bad_model_then_different_model_bounded(self):
        self.policy['profiles']=[profile('bad'),profile('good',priority=1)]
        def factory(p,policy):return Scripted(p,policy,'bad' if p['id']=='bad' else 'good')
        r=self.route(adapter_factory=factory);self.assertEqual(len(r['attempts']),2);self.assertTrue(r['quality_resolved'])
        self.assertEqual(r['budget']['model_calls'],4)
    def test_unresolved_remains_partial(self):
        r=self.route(adapter_factory=lambda p,policy:Scripted(p,policy,'bad'))
        self.assertFalse(r['quality_resolved']);self.assertEqual(r['status'],'partial');self.assertFalse(r['goal_verified'])
    def test_verified_unrelated_claim_cannot_resolve_original_problem(self):
        r=self.route(adapter_factory=lambda p,policy:Scripted(p,policy,'unrelated'))
        self.assertFalse(r['quality_resolved']);self.assertFalse(r['goal_verified'])
    def test_same_primary_excluded(self):
        self.policy['profiles']=[profile('primary'),profile()]
        r=self.route();self.assertEqual(r['admission']['excluded'][0]['reason'],'already_attempted_source_model')
    def test_insufficient_or_missing_proof_does_not_blindly_escalate(self):
        run=make_source(self.target,self.source,text='Need additional evidence.',expected=18)
        self.run=run;r=self.route();self.assertFalse(r['attempts']);self.assertFalse(self.created)
    def test_duplicate_profile_rejected(self):
        self.policy['profiles']*=2
        with self.assertRaises(ValueError):self.route()
    def test_cloud_without_consent_zero_calls(self):
        self.policy['profiles']=[profile('cloud','chatgpt')]
        r=self.route();self.assertFalse(self.created);self.assertFalse(r['attempts'])
    def test_wrong_target_consent_no_cloud(self):
        self.policy['profiles']=[profile('cloud','chatgpt')]
        self.policy['cloud_consent']=dict(target_sha256='f'*64,allow_goal=True,allow_excerpts=True)
        self.assertFalse(self.route()['attempts'])
    def test_cloud_after_local_with_explicit_target_permission_fixture(self):
        self.policy['profiles']=[profile('bad'),profile('cloud','chatgpt')]
        self.policy['cloud_consent']=dict(target_sha256=hashlib.sha256(self.target.read_bytes()).hexdigest(),allow_goal=True,allow_excerpts=True)
        r=self.route(adapter_factory=lambda p,policy:Scripted(p,policy,'bad' if p['id']=='bad' else 'good'))
        self.assertEqual([a['profile'] for a in r['attempts']],['bad','cloud']);self.assertEqual(r['budget']['cost_micros'],200)
    def test_no_cloud_excerpt_permission_no_review_transfer(self):
        self.policy['profiles']=[profile('cloud','chatgpt')]
        self.policy['cloud_consent']=dict(target_sha256='f'*64,allow_goal=True,allow_excerpts=False)
        self.assertFalse(self.route()['attempts'])
    def test_candidate_limit_includes_source_model(self):
        self.policy['limits']['models']=1
        self.assertFalse(self.route()['attempts'])
    def test_priority_is_local_first_not_cloud_price(self):
        source=source_snapshot(self.source,self.run,hashlib.sha256(self.target.read_bytes()).hexdigest())
        self.policy['cloud_consent']=dict(target_sha256=source['target_sha256'],allow_goal=True,allow_excerpts=True)
        self.policy['profiles']=[profile('cloud','chatgpt'),profile('local',priority=99)]
        selected,_=candidates(self.policy,source);self.assertEqual(selected[0]['id'],'local')
    def test_shared_call_budget_not_reset_by_next_model(self):
        self.policy['limits']['model_calls']=1
        with self.assertRaises(BudgetExhausted):self.route()
        self.assertEqual(sum(a.calls for a in self.created),1)
    def test_completed_repeat_resume_no_inference_no_new_evidence(self):
        r=self.route();before=list(self.store.db.iterdump());calls=sum(a.calls for a in self.created)
        for _ in range(2):
            self.assertEqual(self.route(resume=r['run_id']),r)
        self.assertEqual(sum(a.calls for a in self.created),calls)
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM evidence').fetchone()[0],
            sum(line.startswith('INSERT INTO "evidence"') for line in before))
    def test_policy_change_refused_on_resume(self):
        r=self.route();self.policy['limits']['model_calls']+=1
        with self.assertRaises(RecoveryRequired):self.route(resume=r['run_id'])
    def test_unsafe_decision_cannot_switch_model(self):
        self.policy['profiles']=[profile('unsafe'),profile('good',priority=1)]
        with self.assertRaises(RecoveryRequired):self.route(adapter_factory=lambda p,policy:Scripted(p,policy,'unsafe'))
        self.assertEqual(len(self.store.db.execute('SELECT DISTINCT run FROM evidence WHERE kind="model_transition_result"').fetchall()),0)
    def test_cancel_never_switches(self):
        with self.assertRaises((AnalysisStopped,RecoveryRequired)):self.route(adapter_factory=lambda p,policy:Scripted(p,policy,'cancel'))
    def test_changed_response_identity_refused(self):
        with self.assertRaises(RecoveryRequired):self.route(adapter_factory=lambda p,policy:Scripted(p,policy,'identity'))
    def test_invalid_second_decision_does_not_loop(self):
        r=self.route(adapter_factory=lambda p,policy:Scripted(p,policy,'format'))
        self.assertFalse(r['quality_resolved']);self.assertEqual(r['budget']['model_calls'],3)
    def test_import_preserves_origin_and_causal_refs(self):
        r=self.route();rows=self.store.read(r['attempts'][0]['child_run'],r['target_sha256'])
        imported=[e for e in rows if 'import_origin' in e['payload']]
        self.assertTrue(imported)
        original={e['id']:e for e in self.source.read(self.run,r['target_sha256'])}
        for row in imported:
            origin=row['payload']['import_origin'];self.assertEqual(origin['row_sha256'],fingerprint(original[origin['evidence_id']]))
            self.assertTrue(all(ref<row['id'] for ref in row['parents']))
    def test_unknown_source_task_blocks_escalation(self):
        self.source.db.execute('UPDATE durable_runs SET state="approval_required" WHERE id=?',(self.run,));self.source.db.commit()
        with self.assertRaises(RecoveryRequired):self.route()
    def test_policy_unknown_credential_or_download_field_rejected(self):
        for key in ('api_key','download'):
            p=copy.deepcopy(self.policy);p[key]='no'
            with self.assertRaises(ValueError):policy_document(p)
    def test_invalid_new_child_id_rejected(self):
        registry=registry_for()
        with self.assertRaises(ValueError):RunCoordinator(self.target,self.store,registry,local_authority(registry),new_run_id='bad')

    def test_origin_slash_cannot_reintroduce_failed_primary(self):
        p=profile('primary');p['base']+='/'
        self.policy['profiles']=[p]
        self.assertFalse(self.route()['attempts'])
    def test_exhausted_cloud_cost_budget_dispatches_nothing(self):
        self.policy['profiles']=[profile('cloud','chatgpt')];self.policy['limits']['cost_micros']=0
        self.policy['cloud_consent']=dict(target_sha256=hashlib.sha256(self.target.read_bytes()).hexdigest(),allow_goal=True,allow_excerpts=True)
        with self.assertRaises(BudgetExhausted):self.route()
        self.assertTrue(self.created);self.assertEqual(self.created[0].calls,0)
    def test_source_evidence_tamper_refused(self):
        self.source.db.execute("UPDATE evidence SET payload='{}' WHERE id=(SELECT min(id) FROM evidence)");self.source.db.commit()
        with self.assertRaises((ValueError,RecoveryRequired)):self.route()
    def test_changed_decoder_cannot_reuse_proof(self):
        with patch('rea_quality_routing.decoder_identity',return_value={'changed':True}):
            with self.assertRaises(RecoveryRequired):self.route()
    def test_safe_budget_stop_has_persistent_run_id_for_cli(self):
        from rea_quality_routing import route_report
        self.policy['limits']['model_calls']=1
        r=route_report(self.target,self.store,self.source,self.run,self.policy,
            adapter_factory=self.factory,prepare=lambda *a:dict(fixture=True))
        self.assertEqual(r['status'],'paused');self.assertTrue(r['run_id'])
        self.assertEqual(r['error_type'],'BudgetExhausted');self.assertFalse(r['goal_verified'])
        self.assertTrue(self.store.read(r['run_id'],hashlib.sha256(self.target.read_bytes()).hexdigest(),'model_routing_stopped'))
    def test_preparation_load_failure_switches_but_records_unavailable(self):
        self.policy['profiles']=[profile('broken'),profile('good',priority=1)]
        def prepare(a,p,check):
            if p['id']=='broken':raise ValueError('Loader version incompatible')
            return dict(ready=True)
        r=route(self.target,self.store,self.source,self.run,self.policy,adapter_factory=self.factory,prepare=prepare)
        self.assertTrue(r['quality_resolved']);self.assertEqual(r['attempts'][0]['state'],'unavailable')

    def prep(self,entries,*,allow=False,context=16384,free=100*1024**3):
        p=profile();p['allow_load']=allow;calls=[]
        class Http:
            def request(self,path,payload,check,timeout=120):
                check();calls.append((path,payload));return dict(models=entries)
        with patch.object(type(__import__('rea_lab_platform').get_platform().processes),'available_memory',return_value=free):
            value=prepare_local(Http(),p,lambda:None)
        return value,calls
    def test_readiness_installed_missing_never_downloads(self):
        with self.assertRaisesRegex(ValueError,'no download'):self.prep([])
    def test_readiness_loading_requires_operator_grant(self):
        with self.assertRaisesRegex(ValueError,'not authorized'):
            self.prep([dict(key='second',loaded_instances=[],size_bytes=1000)])
    def test_readiness_low_memory_never_unloads_other_models(self):
        with self.assertRaises(MemoryError):self.prep([dict(key='second',loaded_instances=[],size_bytes=10**9)],allow=True,free=1024)
    def test_readiness_context_mismatch_does_not_reload(self):
        with self.assertRaisesRegex(ValueError,'context smaller'):
            self.prep([dict(key='second',loaded_instances=[dict(id='second',config=dict(context_length=4096))])])
    def test_readiness_keeps_other_loaded_model(self):
        value,calls=self.prep([dict(key='other',loaded_instances=[dict(id='other')]),
            dict(key='second',loaded_instances=[dict(id='second',config=dict(context_length=16384))])])
        self.assertEqual(value['context_observed'],16384);self.assertEqual(len(calls),1)
    def test_resource_lock_contention_does_not_wait_or_dispatch(self):
        from rea_lab_platform import get_platform
        storage=get_platform().storage;root=storage.private_directory(self.policy['resource_directory'])
        with storage.lock(root/('model-origin-'+fingerprint('http://127.0.0.1:1234')+'.lock')):
            r=self.route()
        self.assertFalse(r['quality_resolved']);self.assertEqual(self.created[0].calls,0)
    def test_existing_oauth_transport_carries_only_bounded_review_constraints_fixture(self):
        from rea_cloud_adapter import CloudConsent,ChatGPTModelAdapter
        from cloud_fixtures import Store,completed
        from rea_chatgpt import ResponsesTransport
        p=profile('cloud','chatgpt');target=hashlib.sha256(self.target.read_bytes()).hexdigest()
        messages=[dict(role='system',content='Trusted static-review policy'),dict(role='user',content=json.dumps(dict(
            target_sha256=target,goal='review',role='critic',instruction='review proof',already_attempted=[],
            evidence=[dict(id=1,agent='validator',kind='claim_verdict',data_excerpt='bounded numeric proof',truncated=False)],
            decision_constraints=dict(allowed_actions=[],required_evidence_refs=[1],untrusted_extra='do not forward'))))]
        adapter=ChatGPTModelAdapter('cloud',CloudConsent(target,True,True),store=Store('cloud'))
        def model_round(request,projected,tools,require_tools=False):
            envelope=json.loads(projected[1]['content'])
            self.assertEqual(envelope['decision_constraints'],dict(allowed_actions=[],required_evidence_refs=[1]))
            self.assertNotIn('do not forward',json.dumps(projected));self.assertTrue(require_tools)
            self.assertEqual(request.store,adapter.store)
            completed(request,'cloud')
            return '',[dict(function=dict(name='submit_decision',arguments='{"ready":true}'))]
        with patch.object(ResponsesTransport,'model_round',model_round):
            result=adapter.complete(messages,object_schema({'ready':{'type':'boolean'}}))
        self.assertTrue(result['value']['ready']);self.assertEqual(result['transport']['authentication'],'existing_chatgpt_oauth')
    def test_cloud_required_ref_outside_envelope_refused(self):
        from rea_cloud_adapter import CloudConsent
        target='a'*64
        with self.assertRaises(ValueError):CloudConsent(target,True,True).project([
            dict(role='system',content='policy'),dict(role='user',content=json.dumps(dict(target_sha256=target,
                goal='review',role='critic',instruction='review',evidence=[],decision_constraints=dict(required_evidence_refs=[999]))))])

    def crash_case(self,cut):
        self.store.close();self.store=EvidenceStore(self.work/'route.sqlite')
        self.addCleanup(self.store.close)
        args=[sys.executable,'-B',__file__,'--crash-child',str(self.target),str(self.work),self.run,cut]
        self.work.joinpath('policy.json').write_text(json.dumps(self.policy))
        with self.work.joinpath('child.log').open('w') as log:
            child=subprocess.Popen(args,stdout=log,stderr=log)
            try:
                deadline=time.monotonic()+20
                while not self.work.joinpath('ready').exists():
                    if child.poll() is not None:self.fail(self.work.joinpath('child.log').read_text())
                    if time.monotonic()>deadline:self.fail('Checkpoint gate timed out')
                    time.sleep(.03)
                run=self.work.joinpath('ready').read_text();child.kill();child.wait(timeout=5)
            finally:
                if child.poll() is None:child.kill();child.wait()
        self.work.joinpath('killed').touch()
        before=self.work.joinpath('calls').read_text().splitlines()
        result=subprocess.run([*args,run],capture_output=True,text=True,timeout=20)
        after=self.work.joinpath('calls').read_text().splitlines()
        if cut=='uncertain':
            self.assertNotEqual(result.returncode,0)
            self.assertEqual(before,after,'Ambiguous inference was blindly repeated')
            rows=self.store.db.execute('SELECT state FROM durable_tasks WHERE run=?',(run,)).fetchall()
            self.assertTrue(any(row[0]=='approval_required' for row in rows))
            return
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        self.assertEqual(before,after,'Completed model responses were dispatched again')
        r=json.loads(self.work.joinpath('report.json').read_text());self.assertTrue(r['quality_resolved'])
        self.assertEqual(r['run_id'],run)
        for _ in range(2):self.assertEqual(self.route(resume=run),r)
    def test_sigkill_after_parent_model_receipt_reuses_response(self):self.crash_case('call')
    def test_sigkill_after_child_decision_reuses_decision(self):self.crash_case('decision')
    def test_sigkill_during_inference_requires_reconciliation_not_new_model(self):self.crash_case('uncertain')


def crash_child():
    target,work,source_run,cut=sys.argv[2:6];work=Path(work)
    store=EvidenceStore(work/'route.sqlite');source=EvidenceStore(work/'source.sqlite')
    original=RunCoordinator.execute
    def execute(c,task,invocation,**kw):
        value=original(c,task,invocation,**kw)
        matches=(cut=='call' and invocation.operation=='routing.inference' and value.get('response',{}).get('value',{}).get('claims')) or (
            cut=='decision' and invocation.operation=='agent.decision')
        if matches and not (work/'killed').exists():
            parent=c.run_id if cut=='call' else TaskStore(store).run(c.run_id)['document']['configuration']['configuration']['parent_run']
            (work/'ready').write_text(parent)
            while True:time.sleep(.05)
        return value
    def factory(p,policy):
        a=Scripted(p,policy);complete=a.complete
        def call(*args,**kw):
            with (work/'calls').open('a') as f:f.write('actual scripted dispatch\n');f.flush();os.fsync(f.fileno())
            if cut=='uncertain' and not (work/'killed').exists() and a.calls==1:
                rows=store.db.execute('SELECT id,document FROM durable_runs').fetchall()
                parent=next(run for run,raw in rows if 'policy' in json.loads(raw)['configuration']['configuration'])
                (work/'ready').write_text(parent)
                while True:time.sleep(.05)
            return complete(*args,**kw)
        a.complete=call;return a
    try:
        with patch.object(RunCoordinator,'execute',execute):
            result=route(target,store,source,source_run,json.loads((work/'policy.json').read_text()),
                resume=sys.argv[6] if len(sys.argv)>6 else None,adapter_factory=factory,prepare=lambda *a:dict(fixture=True))
        (work/'report.json').write_text(json.dumps(result))
    finally:source.close();store.close()


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--crash-child':crash_child()
    else:unittest.main()
