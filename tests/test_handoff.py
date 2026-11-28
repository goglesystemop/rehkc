"""Opt-in handoff acceptance. Scripted providers only; known ELF bytes, no target execution."""
import copy,hashlib,json,os,sqlite3,subprocess,sys,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from test_multistage import setup,provider,INPUTS,PROCS,ABI
from quote_oracle import expected
from rea_multistage import (PROJECTION,HANDOFF_PROJECTION,HANDOFF_POLICY,prompt_pin,project,receipt_view,
    function_directory,handoff_input,verify_handoff)
from rea_decision_repair import validate_decision,DecisionRejected
from rea_task_contract import TaskContract
from rea_task_store import RecoveryRequired
from rea_context import verify
from rea_operations import fingerprint
from sdk_combined_live import snapshot

FIXTURES=Path(__file__).parent/'fixtures'


def scripted(m,*,wrong=False,insufficient=False,gate=None,root=None):
    base=provider(m,root/'model.log' if root else None,wrong=wrong)
    def respond(messages,schema,**kw):
        body=json.loads(messages[1]['content']);role=body['role']
        if gate=='inflight' and role=='analyst':
            with (root/'model.log').open('a') as f:f.write(role+'\n')
            hold(root)
        r=base(messages,schema,**kw);v=r['value'];h=body['phase_handoff']
        if role=='analyst':
            refs=[e['evidence_ref'] for e in h['analytical_evidence']]
            for c in v['claims']:c['evidence_refs']=refs
            v['hypotheses']=[]
            for x in INPUTS:
                n=min(20,max(0,x));b=30+7*n;d=0 if n<5 else 2*n;s=12 if n<10 else 0;l=3*n+3+int(wrong)
                v['hypotheses'].append(f'x={x}; n={n}; B={b}; D={d}; S={s}; L={l}; T=B-D+S+L={expected(x)+int(wrong)}')
            if insufficient:
                v.update(assessment='insufficient',missing_requirements=['Scripted uncertain computation; no numerical claim'],claims=[],hypotheses=[])
        if role in ('analyst-review','critic') and (wrong or insufficient):
            v.update(assessment='insufficient',missing_requirements=['Prior numeric claims refuted or missing'])
        return r
    return respond


def frozen(c,role):return c.journal.load_checkpoint(c.run_id,'decision-response/decision/'+role+'/0/input')['result']


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        self.s,self.m,self.c,self.loop,self.tools=setup(self.root,handoff_v2=True)
        self.addCleanup(self.s.close);self.addCleanup(self.c.close)
    def run_fixture(self,**kw):
        with patch.object(self.m,'complete',side_effect=scripted(self.m,**kw)):return self.loop.run()
    def test_old_real_fixture_is_unchanged_and_still_rejected(self):
        req=FIXTURES/'handoff-old-request.json';resp=FIXTURES/'handoff-old-response.json'
        before=[hashlib.sha256(p.read_bytes()).hexdigest() for p in (req,resp)]
        request=json.loads(req.read_text());body=json.loads(request['messages'][1]['content'])
        raw=json.loads(json.loads(resp.read_text())['choices'][0]['message']['content'])
        original=copy.deepcopy(raw)
        with self.assertRaisesRegex(DecisionRejected,'missing_required_causal_refs'):
            validate_decision(raw,request['response_format']['json_schema']['schema'],
                body['decision_constraints']['required_evidence_refs'],[],TaskContract.parse(body['task_contract']['document']))
        self.assertEqual(raw,original);self.assertNotIn(6,raw['evidence_refs'])
        self.assertEqual(before,[hashlib.sha256(p.read_bytes()).hexdigest() for p in (req,resp)])
        old=Path(__file__).resolve().parents[2]/'ankare-multistage-20261120/live'
        if old.exists():
            self.assertEqual(req.read_bytes(),(old/'request-analyst.json').read_bytes())
            self.assertEqual(resp.read_bytes(),(old/'response-analyst.json').read_bytes())
    def test_dynamic_handoff_categories_not_old_ids(self):
        for i in range(4):self.c.master.record('fixture','fixture_note',dict(i=i))
        r=self.run_fixture();self.assertTrue(r.get('workflow_completed'),r.get('reason'))
        f=frozen(self.c,'analyst');h=f['inputs']['phase_handoff'];required=f['inputs']['decision_constraints']['required_evidence_refs']
        self.assertNotEqual(h['causal_handoff']['evidence_ref'],6)
        self.assertEqual(h['causal_handoff']['from_role'],'planner');self.assertEqual(len(h['analytical_evidence']),6)
        self.assertEqual(set(required),{h['causal_handoff']['evidence_ref'],*[x['evidence_ref'] for x in h['analytical_evidence']]})
        for claim in next(e for e in self.s.read(self.c.run_id,self.c.master.digest,'agent_decision') if e['agent']=='analyst')['payload']['decision']['claims']:
            self.assertNotIn(h['causal_handoff']['evidence_ref'],claim['evidence_refs'])
        self.assertIn('MUST include EVERY ID',HANDOFF_POLICY);self.assertIn('THREE hypotheses',HANDOFF_POLICY)
    def test_directory_observed_call_and_argument_producer_with_full_code(self):
        self.run_fixture();f=frozen(self.c,'analyst');items=f['inputs']['phase_handoff']['analytical_evidence']
        d={x['procedure']:x for x in items};root=d['quote_total'];norm=d['normalize_units']['evidence_ref']
        self.assertEqual(len(root['calls']),5)
        for name in PROCS[:-1]:
            incoming=d[name]['received_from'][0];self.assertEqual(incoming['caller_ref'],root['evidence_ref'])
            self.assertEqual(incoming['argument_producer_refs'],[None] if name=='normalize_units' else [norm])
        self.assertEqual(root['return_expressions'],['iVar5 + (iVar2 - iVar3) + iVar4'])
        for e in f['inputs']['evidence']:
            if e['kind']=='tool_result':
                p=e['data_excerpt'];self.assertIsInstance(p,dict);self.assertEqual(p['observation'],self.tools.codes[p['action']['procedure']]);self.assertFalse(e['truncated'])
    def test_trace_schema_bounds_and_correct_independent_verdicts(self):
        r=self.run_fixture();self.assertTrue(r.get('workflow_completed'),r.get('reason'));self.assertTrue(r['finite_task_contract']['satisfied'])
        a=next(e for e in self.s.read(self.c.run_id,self.c.master.digest,'agent_decision') if e['agent']=='analyst')['payload']['decision']
        self.assertEqual(len(a['hypotheses']),3);self.assertTrue(all(len(x)<=240 for x in a['hypotheses']))
        self.assertEqual([e['payload']['status'] for e in self.s.read(self.c.run_id,self.c.master.digest,'claim_verdict')],['verified']*3)
        self.assertFalse(r['goal_verified']);self.assertEqual(self.c.journal.run(self.c.run_id)['consumed']['model_calls'],4)
        self.assertLessEqual(len(json.dumps(a,separators=(',',':')).encode()),1024)
    def test_full_review_three_claims_preserves_refuted_and_verified_evidence(self):
        respond=scripted(self.m,wrong=True)
        def full(messages,*args,**kw):
            r=respond(messages,*args,**kw);b=json.loads(messages[1]['content'])
            if b['role']=='analyst-review':
                refs=[x['evidence_ref'] for x in b['phase_handoff']['analytical_evidence']]
                r['value']['claims']=[dict(kind='function_return',abi=ABI,procedure='quote_total',arguments=[x],
                    expected_return=expected(x),evidence_refs=refs) for x in INPUTS]
            return r
        with patch.object(self.m,'complete',side_effect=full):r=self.loop.run()
        self.assertTrue(r.get('workflow_completed'),r.get('reason'));self.assertEqual(self.m.calls,4)
        rows=self.s.read(self.c.run_id,self.c.master.digest,'claim_verdict')
        self.assertEqual([e['payload']['status'] for e in rows],['refuted']*3+['verified']*3)
        self.assertTrue({e['id'] for e in rows}<=set(frozen(self.c,'critic')['inputs']['phase_handoff']['validation_refs']))
        self.assertFalse(r['goal_verified']);self.assertEqual(len(self.s.read(self.c.run_id,self.c.master.digest,'binary_function_decode')),6)
    def test_wrong_numbers_refuted_and_given_to_review_and_critic(self):
        r=self.run_fixture(wrong=True);self.assertTrue(r.get('workflow_completed'),r.get('reason'))
        verdicts=self.s.read(self.c.run_id,self.c.master.digest,'claim_verdict');self.assertTrue(all(x['payload']['status']=='refuted' for x in verdicts))
        ids={e['id'] for e in verdicts}
        for role in ('analyst-review','critic'):
            f=frozen(self.c,role);self.assertTrue(ids<=set(f['inputs']['phase_handoff']['validation_refs']))
            self.assertTrue(ids<={e['id'] for e in f['inputs']['evidence']})
        self.assertFalse(r['finite_task_contract']['satisfied']);self.assertEqual(r['critic_assessment'],'insufficient')
        self.assertEqual(self.m.calls,4);self.assertEqual(len(self.s.read(self.c.run_id,self.c.master.digest,'binary_function_decode')),6)
    def test_insufficient_no_forced_claim_or_extra_inference(self):
        r=self.run_fixture(insufficient=True);self.assertTrue(r.get('workflow_completed'),r.get('reason'))
        self.assertFalse(r['finite_task_contract']['satisfied']);self.assertEqual(r['critic_assessment'],'insufficient')
        self.assertEqual(self.s.read(self.c.run_id,self.c.master.digest,'claim_verdict'),[]);self.assertEqual(self.m.calls,4)
    def test_causal_only_claim_ref_is_rejected_before_verifier(self):
        respond=scripted(self.m)
        def bad(messages,*a,**kw):
            r=respond(messages,*a,**kw);b=json.loads(messages[1]['content'])
            if b['role']=='analyst':r['value']['claims'][0]['evidence_refs']=[b['phase_handoff']['causal_handoff']['evidence_ref']]
            return r
        with patch.object(self.m,'complete',side_effect=bad):r=self.loop.run()
        self.assertEqual(r['status'],'paused');self.assertEqual(self.m.calls,2)
        failures=self.s.read(self.c.run_id,self.c.master.digest,'model_failure');self.assertEqual(failures[-1]['payload']['reason'],'claim_refs_not_analytical')
        self.assertEqual(self.s.read(self.c.run_id,self.c.master.digest,'binary_function_decode'),[])
    def test_new_missing_causal_ref_still_rejected_without_repair(self):
        respond=scripted(self.m)
        def bad(messages,*a,**kw):
            r=respond(messages,*a,**kw);b=json.loads(messages[1]['content'])
            if b['role']=='analyst':r['value']['evidence_refs'].remove(b['phase_handoff']['causal_handoff']['evidence_ref'])
            return r
        with patch.object(self.m,'complete',side_effect=bad):r=self.loop.run()
        self.assertEqual(r['status'],'paused');self.assertEqual(self.m.calls,2);self.assertEqual(self.s.read(self.c.run_id,self.c.master.digest,'claim_verdict'),[])
    def test_overlong_hypothesis_is_not_trimmed_or_repaired(self):
        respond=scripted(self.m)
        def bad(messages,*a,**kw):
            r=respond(messages,*a,**kw)
            if json.loads(messages[1]['content'])['role']=='analyst':r['value']['hypotheses'][0]='x'*241
            return r
        with patch.object(self.m,'complete',side_effect=bad):r=self.loop.run()
        self.assertEqual(r['status'],'paused');self.assertEqual(self.m.calls,2)
        p=self.s.read(self.c.run_id,self.c.master.digest,'model_failure')[-1]['payload']
        self.assertEqual(len(p['rejected_response']['value']['hypotheses'][0]),241)
    def test_receipt_compaction_is_exact_and_metadata_preserved(self):
        self.run_fixture();rows=self.s.read(self.c.run_id,self.c.master.digest,provenance=True)
        row=next(e for e in rows if e['kind']=='routing_inference_receipt' and e['payload']['profile']=='planner')
        out=receipt_view(row,rows);self.assertIn('value_ref',out['result']['response'])
        ref=out['result']['response'].pop('value_ref');source=next(e for e in rows if e['id']==ref['evidence_ref'])
        self.assertEqual(ref['source_sha256'],source['source_sha256']);out['result']['response']['value']=source['payload']['decision']
        self.assertEqual(out,row['payload']);self.assertEqual(ref['claim_status'],'unverified_model_assertions')
        legacy=project(rows,PROJECTION);current=project(rows,HANDOFF_PROJECTION)
        before=next(x for x in legacy if x['id']==row['id']);after=next(x for x in current if x['id']==row['id'])
        self.assertLess(len(json.dumps(after)),len(json.dumps(before)))
    def test_receipt_missing_source_bad_usage_and_negative_are_lossless(self):
        self.run_fixture();rows=self.s.read(self.c.run_id,self.c.master.digest,provenance=True)
        row=next(e for e in rows if e['kind']=='routing_inference_receipt')
        for mutate in ('missing','usage','negative','unlinked'):
            data=copy.deepcopy(rows);packet=next(e for e in data if e['id']==row['id'])
            if mutate=='missing':data=[e for e in data if e['kind']!='agent_decision']
            elif mutate=='usage':packet['payload']['result']['response']['usage']={'different':1}
            elif mutate=='negative':packet['payload']['result']['ok']=False
            else:data=[e for e in data if e['kind']!='operation_receipt']
            self.assertEqual(receipt_view(packet,data),packet['payload'])
    def test_immutable_handoff_and_completed_replay_no_changes(self):
        result=self.run_fixture();run=self.c.run_id;f=frozen(self.c,'analyst');before=fingerprint(f)
        verify(self.loop,'analyst','decision/analyst/0',f);verify_handoff(self.loop,'analyst',f)
        wrong=copy.deepcopy(f);wrong['inputs']['phase_handoff']['causal_handoff']['evidence_ref']=999
        with self.assertRaises(RecoveryRequired):verify_handoff(self.loop,'analyst',wrong)
        self.c.close(completed=True);snap=snapshot(self.s,self.c.journal,run)
        for _ in range(2):
            s,m,c,loop,tools=setup(self.root,run,handoff_v2=True)
            try:
                with patch.object(m,'complete',side_effect=AssertionError('no model')),patch.object(tools,'execute',side_effect=AssertionError('no native')):
                    self.assertEqual(loop.run(),result);verify_handoff(loop,'analyst',frozen(c,'analyst'))
                self.assertEqual(fingerprint(frozen(c,'analyst')),before);c.close(completed=True)
                self.assertEqual(snapshot(s,c.journal,run),snap)
            finally:c.close();s.close()
    def test_directory_ignores_fake_calls_in_comments_and_strings(self):
        self.run_fixture();rows=self.s.read(self.c.run_id,self.c.master.digest,'tool_result',provenance=True)
        for row in rows:
            if row['payload']['action']['procedure']=='normalize_units':
                row['payload']['result']['result']['normalized_result']='int f(int x) { /* base_charge(x); */ "loop_charge(x);"; return x; }'
        directory=function_directory(rows,self.loop.contract)
        self.assertEqual(next(r for r in directory if r['procedure']=='normalize_units')['calls'],[])
    def test_directory_invalidates_overwritten_argument_producer(self):
        self.run_fixture();rows=self.s.read(self.c.run_id,self.c.master.digest,'tool_result',provenance=True)
        for row in rows:
            if row['payload']['action']['procedure']=='quote_total':
                row['payload']['result']['result']['normalized_result']=self.tools.codes['quote_total'].replace('iVar2 = base_charge','uVar1 = 99;\n  iVar2 = base_charge')
        directory=function_directory(rows,self.loop.contract)
        self.assertEqual(next(r for r in directory if r['procedure']=='base_charge')['received_from'][0]['argument_producer_refs'],[None])
    def test_legacy_projection_matches_archived_request_exactly(self):
        request=json.loads((FIXTURES/'handoff-old-request.json').read_text());body=json.loads(request['messages'][1]['content'])
        old=Path(__file__).resolve().parents[2]/'ankare-multistage-20261120/live/state.sqlite'
        if not old.exists():self.skipTest('Historical workspace archive unavailable; golden validation still tested separately')
        db=sqlite3.connect(old.as_uri()+'?mode=ro',uri=True);db.row_factory=sqlite3.Row
        try:
            rows={r['id']:dict(id=r['id'],agent=r['agent'],kind=r['kind'],payload=json.loads(r['payload']),
                parents=json.loads(r['parents']),source_sha256=r['digest']) for r in db.execute('SELECT * FROM evidence')}
            self.assertEqual(project([rows[e['id']] for e in body['evidence']],PROJECTION),body['evidence'])
        finally:db.close()
    def test_new_prompt_pin_and_legacy_behavior_are_distinct(self):
        self.assertNotEqual(self.loop.projection_identity,PROJECTION);self.assertEqual(self.loop.projection_identity,HANDOFF_PROJECTION)
        root=self.root/'legacy';root.mkdir();s,m,c,l,t=setup(root)
        try:
            with patch.object(m,'complete',side_effect=provider(m)):l.run()
            f=frozen(c,'analyst');self.assertNotIn('phase_handoff',f['inputs']);self.assertIn('at most one short hypothesis',l.policy)
            self.assertTrue(all(x['excerpt']['projector']==PROJECTION for x in f['context_manifest']['evidence']))
        finally:c.close();s.close()
    def test_normal_factory_and_chat_wire_with_handoff_and_three_traces(self):
        from test_model_capabilities import policy
        from test_multistage import compile_target,contract,Tools
        from rea_role_policy import make_roles
        from rea_claims import call_identity
        from rea_durable_analysis import registry_for,local_authority
        from rea_quality_routing import register_routing_operations
        from rea_context import POLICY
        from rea_orchestrator import EvidenceStore
        from rea_run_coordinator import RunCoordinator
        from rea_llm_orchestration import LlmAnalysis
        from rea_multistage import WORKFLOW
        root=self.root/'factory';root.mkdir();target=compile_target(root);tc=contract(target)
        p=policy();p['target_sha256']=tc.document['target_sha256']
        for row in p['roles'].values():row['calls']=1
        roles,prepare=make_roles(p,p['target_sha256']);tools=Tools();tools.codes=self.tools.codes
        reg=registry_for(tools,roles,claim_profile=call_identity(PROCS));register_routing_operations(reg)
        cfg=dict(workflow=WORKFLOW,task_contract=tc.document,context_policy=POLICY,context_projection=HANDOFF_PROJECTION,
            multistage_prompt=prompt_pin(),native_dispatch_limit=6,claim_validator=call_identity(PROCS),role_models=roles.identity,role_policy=p)
        store=EvidenceStore(root/'state.sqlite');c=RunCoordinator(target,store,reg,local_authority(reg),configuration=cfg,
            window_seconds=60,budgets=dict(model_calls=4,tokens=139264,attempts=64))
        try:
            roles.bind(c,prepare);loop=LlmAnalysis(c.master,roles,tools,'Compute the three requested finite outputs')
            adapter=roles.expected('planner');respond=scripted(adapter);calls=[]
            def request(path,payload,check=lambda:None,timeout=None):
                self.assertEqual(path,'/v1/chat/completions');self.assertEqual(payload['max_tokens'],1024)
                self.assertEqual(payload['reasoning_effort'],'none');calls.append(json.loads(payload['messages'][1]['content'])['role'])
                before=adapter.calls;r=respond(payload['messages'],payload['response_format']['json_schema']['schema']);adapter.calls=before
                return dict(model=adapter.model,choices=[dict(message=dict(content=json.dumps(r['value'])),finish_reason='stop')],
                    usage=dict(prompt_tokens=25,completion_tokens=80,total_tokens=105))
            with patch('rea_role_policy.local_catalog',return_value=[dict(profile=p['profiles']['p'])]),patch.object(adapter,'request',side_effect=request):result=loop.run()
            self.assertTrue(result.get('workflow_completed'),result.get('reason'));self.assertEqual(calls,['planner','analyst','analyst-review','critic'])
            self.assertEqual(c.journal.run(c.run_id)['consumed']['model_calls'],4)
        finally:c.close();store.close()


def hold(root):
    (root/'ready').write_text('ready')
    while True:time.sleep(.02)


def worker(root,run,gate):
    s,m,c,l,t=setup(root,None if run=='-' else run,handoff_v2=True);(root/'run-id').write_text(c.run_id)
    original=l.decide
    def decide(role,*a,**kw):
        result=original(role,*a,**kw)
        if gate=='receipt' and role=='analyst':hold(root)
        return result
    l.decide=decide
    try:
        with patch.object(m,'complete',side_effect=scripted(m,gate=gate,root=root)):result=l.run()
        (root/'result.json').write_text(json.dumps({k:v for k,v in result.items() if k!='evidence'}))
        c.close(completed=bool(result.get('workflow_completed')))
    finally:c.close();s.close()


class CrashTests(unittest.TestCase):
    def test_receipt_sigkill_and_completed_two_process_replay(self):self.scenario('receipt')
    def test_unknown_inflight_is_never_redispatched(self):self.scenario('inflight')
    def scenario(self,gate):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);cmd=[sys.executable,'-B',__file__,'worker',str(root)]
            p=subprocess.Popen([*cmd,'-',gate],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
            try:
                end=time.monotonic()+30
                while not (root/'ready').exists() and p.poll() is None and time.monotonic()<end:time.sleep(.02)
                self.assertTrue((root/'ready').exists(),p.stderr.read().decode() if p.poll() is not None else 'timeout')
                p.kill();p.wait(timeout=5);rid=(root/'run-id').read_text()
                before=(root/'model.log').read_text();self.assertEqual(before.splitlines(),['planner','analyst'])
                r=subprocess.run([*cmd,rid,'none'],capture_output=True,text=True,timeout=30);self.assertEqual(r.returncode,0,r.stderr)
                result=json.loads((root/'result.json').read_text());calls=(root/'model.log').read_text()
                if gate=='receipt':
                    self.assertTrue(result.get('workflow_completed'),result.get('reason'));self.assertEqual(len(calls.splitlines()),4)
                    db=sqlite3.connect(root/'state.sqlite');saved=list(db.iterdump());db.close()
                    # Durable run fence/events may legitimately change; payload/
                    # receipt/reservation tables and consumed counters may not.
                    s,m,c,l,t=setup(root,rid,handoff_v2=True);snap=snapshot(s,c.journal,rid);c.close(completed=True);s.close()
                    for _ in range(2):
                        subprocess.run([*cmd,rid,'none'],check=True,capture_output=True,timeout=30)
                        s,m,c,l,t=setup(root,rid,handoff_v2=True)
                        try:self.assertEqual(snapshot(s,c.journal,rid),snap)
                        finally:c.close(completed=True);s.close()
                    self.assertEqual((root/'model.log').read_text(),calls)
                else:self.assertEqual(result['status'],'paused');self.assertEqual(calls,before)
                self.assertEqual(len((root/'native.log').read_text().splitlines()),6)
            finally:
                if p.poll() is None:p.kill();p.wait(timeout=5)
                p.stderr.close()


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='worker':worker(Path(sys.argv[2]),sys.argv[3],sys.argv[4])
    else:unittest.main()
