"""Metadata, wire compatibility and real SIGKILL with SCRIPTED HTTP only."""
import copy,json,os,subprocess,sys,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from rea_model_capabilities import LEGACY,discover,enrich_profile,adapter_key,decision_binding
from rea_model_adapter import LocalModelAdapter,object_schema
from rea_role_policy import SCHEMA,LEGACY_SCHEMA,ROLES,AUTHORITY,local_catalog,validate_policy,make_roles
from rea_operations import fingerprint
from rea_task_store import RecoveryRequired,BudgetExhausted


def catalogue():
    return dict(models=[dict(type='llm',key='model-key',quantization=dict(name='Q4_K_M',bits_per_weight=4),
        max_context_length=262144,capabilities=dict(reasoning=dict(allowed_options=['off','on'],default='on')),
        loaded_instances=[dict(id='instance-a',config=dict(context_length=16384,flash_attention=True))])])


def profile(data=None):
    with patch.object(LocalModelAdapter,'request',return_value=data or catalogue()):return local_catalog('http://127.0.0.1:1234')[0]['profile']


def policy(legacy=False):
    p=profile()
    if legacy:p={k:v for k,v in p.items() if k in ('provider','base','model','context','runtime')}
    return dict(schema=LEGACY_SCHEMA if legacy else SCHEMA,target_sha256='a'*64,profiles={'p':p},authority=copy.deepcopy(AUTHORITY),
        transfer=dict(allow_goal=False,allow_task_scope=False,allow_excerpts=False),
        roles={r:dict(profile='p',mode='manual',locked=True,reasoning=None if legacy else copy.deepcopy(LEGACY),calls=2,full_intervention=False,rule='manual-pinned') for r in ROLES})


def setup(root,run=None,legacy=False):
    from rea_orchestrator import EvidenceStore
    from rea_run_coordinator import RunCoordinator
    from rea_durable_analysis import registry_for,local_authority
    from rea_llm_orchestration import LlmAnalysis
    from rea_quality_routing import register_routing_operations
    import hashlib
    p=policy(legacy);p['target_sha256']=hashlib.sha256((root/'target').read_bytes()).hexdigest()
    roles,prepare=make_roles(p,p['target_sha256']);store=EvidenceStore(root/'state.sqlite')
    reg=registry_for(model=roles);register_routing_operations(reg)
    c=RunCoordinator(root/'target',store,reg,local_authority(reg),run_id=run,window_seconds=30,
        configuration=dict(role_policy=p,role_models=roles.identity),budgets=dict(model_calls=12,tokens=1048576))
    roles.bind(c,prepare);loop=LlmAnalysis(c.master,roles,None,'Inspect fixture only')
    ref=c.once('fixture',lambda:c.master.record('operator','header_observation',dict(fixture=True)))
    return store,c,roles,loop,ref


def scripted_request(root,gate='none'):
    def request(adapter,path,payload,check=lambda:None,timeout=120):
        with (root/'http').open('a') as f:f.write(('GET' if payload is None else 'POST')+'\n')
        if payload is None:return catalogue()
        if gate=='inflight':hold(root)
        body=json.loads(payload['messages'][-1]['content']);refs=body['decision_constraints']['required_evidence_refs']
        value=dict(rationale='SCRIPTED decision',actions=[],hypotheses=[],evidence_refs=refs,assessment='insufficient',claims=[])
        return dict(model=adapter.model,choices=[dict(message=dict(content=json.dumps(value)),finish_reason='stop')],usage=dict(prompt_tokens=20,completion_tokens=10,total_tokens=30))
    return request


def hold(root):
    (root/'ready').write_text('ready')
    while True:time.sleep(.02)


def worker(root,run,gate):
    store,c,roles,loop,ref=setup(root,None if run=='-' else run)
    (root/'run-id').write_text(c.run_id);original=c.once
    def once(key,callback,**kw):
        result=original(key,callback,**kw)
        if gate=='outcome' and key.endswith('/outcome-0'):hold(root)
        return result
    c.once=once
    original_complete=roles.complete
    def complete(*args,**kw):
        response=original_complete(*args,**kw)
        if gate=='receipt':hold(root)
        return response
    roles.complete=complete
    with patch.object(LocalModelAdapter,'request',scripted_request(root,gate)):
        try:
            value,ident=loop.decide('planner','Inspect',allowed_actions=[],required_refs=(ref,));error=None
        except RecoveryRequired as exc:
            value,ident,error=None,None,str(exc)
    (root/'result.json').write_text(json.dumps(dict(value=value,id=ident,error=error)))
    c.close(completed=value is not None);store.close()


class MetadataTests(unittest.TestCase):
    def test_identity_and_three_levels_remain_distinct(self):
        p=profile();s=p['capability_snapshot']
        self.assertEqual((s['model_key'],s['instance_id']),('model-key','instance-a'))
        self.assertEqual(s['quantization']['name'],'Q4_K_M');self.assertEqual(s['loaded_context'],16384)
        self.assertEqual(s['max_context'],262144);self.assertEqual(s['declared_reasoning']['default'],'on')
        self.assertEqual(s['adapter']['selectable_reasoning'],[]);self.assertEqual(s['adapter']['requested_reasoning'],'off')
        self.assertEqual(s['inference'],dict(state='not_verified',reasoning_options=[]))
        self.assertEqual(p['capability_sha256'],fingerprint(s))
    def test_unloaded_and_unknown_metadata_are_observations_not_ready_models(self):
        d=catalogue();d['models'][0]['loaded_instances']=[];d['models'][0]['capabilities']={}
        r=discover(d);self.assertFalse(r['models'][0]['selectable']);self.assertEqual(r['snapshots'],[])
        self.assertEqual(r['models'][0]['declared_reasoning']['state'],'unknown')
    def test_missing_reasoning_does_not_infer_support_from_name_or_architecture(self):
        d=catalogue();del d['models'][0]['capabilities'];p=profile(d)
        self.assertEqual(p['capability_snapshot']['declared_reasoning']['state'],'unknown')
        self.assertEqual(p['capability_snapshot']['inference']['reasoning_options'],[])
    def test_old_profile_does_not_invent_model_key_from_instance_alias(self):
        p=profile();old={k:v for k,v in p.items() if k in ('provider','base','model','context','runtime')}
        s=enrich_profile(old)['capability_snapshot']
        self.assertIsNone(s['model_key']);self.assertEqual(s['instance_id'],'instance-a')
        self.assertIsNone(s['quantization']);self.assertEqual(s['source'],'legacy_profile')
    def test_invalid_reasoning_rejected_without_selectable_snapshot(self):
        for reasoning in (dict(allowed_options=['off'],default='on'),dict(allowed_options='on',default='on'),
                          dict(allowed_options=['on','on'],default='on'),dict(allowed_options=[],default='on'),{'default':'on'}):
            with self.subTest(reasoning=reasoning):
                d=catalogue();d['models'][0]['capabilities']['reasoning']=reasoning;r=discover(d)
                self.assertEqual(r['snapshots'],[]);self.assertIn('error',r['models'][0])
    def test_maximum_context_and_quantization_conflicts_block_selection(self):
        for key,value in [('max_context_length',4096),('quantization',{'name':False})]:
            d=catalogue();d['models'][0][key]=value
            self.assertEqual(discover(d)['snapshots'],[])
    def test_duplicate_instance_is_not_resolved_by_catalogue_order(self):
        d=catalogue();d['models'].append(copy.deepcopy(d['models'][0]));d['models'][1]['key']='different-key'
        r=discover(d);self.assertEqual(r['snapshots'],[])
        self.assertTrue(all(not m['selectable'] for m in r['models']))
    def test_snapshot_stable_across_observation_time_and_option_order(self):
        a=profile();d=catalogue();d['models'][0]['capabilities']['reasoning']['allowed_options'].reverse()
        self.assertEqual(a,profile(d))
    def test_read_only_endpoint_no_probe_load_or_inference(self):
        with patch.object(LocalModelAdapter,'request',return_value=catalogue()) as request:
            local_catalog('http://127.0.0.1:1234')
        self.assertEqual(request.call_count,1);self.assertEqual(request.call_args.args,('/api/v1/models',None))
    def test_forged_verification_and_bad_hash_not_accepted(self):
        for recompute in (False,True):
            p=policy();s=p['profiles']['p']['capability_snapshot'];s['inference']['reasoning_options']=['on']
            if recompute:p['profiles']['p']['capability_sha256']=fingerprint(s)
            with self.assertRaises(ValueError):validate_policy(p)
    def test_future_preferences_have_distinct_sharing_keys_but_are_not_admitted(self):
        p=policy();base=p['profiles']['p'];keys={adapter_key(base,dict(mode=m,value=v)) for m,v in [('legacy',None),('provider_default',None),('explicit','on'),('explicit','off')]}
        self.assertEqual(len(keys),4)
        for pref in (dict(mode='explicit',value='on'),dict(mode='provider_default',value=None)):
            p=policy();p['roles']['critic']['reasoning']=pref
            with self.assertRaises(ValueError):validate_policy(p)
    def test_same_binding_reuses_adapter_without_new_wire_setting(self):
        p=policy();r,_=make_roles(p,'a'*64)
        self.assertIs(r.expected('planner'),r.expected('critic'))
        self.assertEqual(r.expected('planner').identity['decision_binding']['reasoning'],LEGACY)
    def test_legacy_policy_unchanged_identity_and_no_auto_upgrade(self):
        p=policy(True);self.assertEqual(validate_policy(p),p)
        r,_=make_roles(p,'a'*64);self.assertNotIn('decision_binding',r.expected('planner').identity)
        self.assertEqual(r.expected('planner').identity,LocalModelAdapter('lmstudio','http://127.0.0.1:1234','instance-a',max_calls=24,context=16384,output_tokens=1024).identity)
    def test_quantization_instance_config_default_and_model_key_changes_stop_before_post(self):
        variants=[]
        for change in ('quantization','instance','config','default','key','missing'):
            d=catalogue();m=d['models'][0]
            if change=='quantization':m['quantization']['name']='Q8_0'
            if change=='instance':m['loaded_instances'][0]['id']='instance-b'
            if change=='config':m['loaded_instances'][0]['config']['flash_attention']=False
            if change=='default':m['capabilities']['reasoning']['default']='off'
            if change=='key':m['key']='other-key'
            if change=='missing':del m['capabilities']
            variants.append((change,d))
        p=policy();r,prepare=make_roles(p,'a'*64)
        for change,d in variants:
            with self.subTest(change=change),patch.object(LocalModelAdapter,'request',return_value=d) as request:
                with self.assertRaises(RecoveryRequired):prepare(r.expected('planner'),{},lambda:None)
                self.assertTrue(all(call.args[1] is None for call in request.call_args_list))
    def test_legacy_prepare_does_not_retroactively_require_missing_old_quantization(self):
        r,prepare=make_roles(policy(True),'a'*64);d=catalogue();d['models'][0]['quantization']['name']='Q8_0'
        with patch.object(LocalModelAdapter,'request',return_value=d):prepare(r.expected('planner'),{},lambda:None)
    def test_identical_wire_and_usage_for_v2_binding(self):
        old=LocalModelAdapter('lmstudio','http://127.0.0.1:1234','instance-a')
        new=LocalModelAdapter('lmstudio','http://127.0.0.1:1234','instance-a',decision_binding=decision_binding(profile(),LEGACY))
        schema=object_schema({'ok':{'type':'boolean'}});response=dict(model='instance-a',choices=[dict(message=dict(content='{"ok":true}'),finish_reason='stop')],usage=dict(prompt_tokens=7,completion_tokens=3))
        sent=[]
        for adapter in (old,new):
            with patch.object(adapter,'request',return_value=response) as request:r=adapter.complete([dict(role='user',content='fixture')],schema)
            sent.append(request.call_args.args);self.assertEqual(r['usage'],response['usage'])
        self.assertEqual(sent[0],sent[1]);self.assertEqual(sent[1][0],'/v1/chat/completions')
        self.assertEqual(sent[1][1]['reasoning_effort'],'none')
    def test_cloud_binding_does_not_claim_reasoning_from_successful_inference_proof(self):
        from rea_cloud_adapter import ChatGPTModelAdapter,CloudConsent
        from cloud_fixtures import Store
        from test_direct_oauth import Connection,envelope
        base=dict(provider='chatgpt',model='test',base=None,context=16384,account=Store().reference,auth_directory='/fixture/auth',proof={})
        p=enrich_profile(base);a=ChatGPTModelAdapter('test',CloudConsent('a'*64,True),store=Store(),decision_binding=decision_binding(p,LEGACY))
        conn=Connection()
        with patch('rea_chatgpt.http.client.HTTPSConnection',return_value=conn):result=a.complete(envelope(),object_schema({'ok':{'type':'boolean'}}))
        wire=json.loads(conn.posts[0][2]);self.assertNotIn('reasoning',wire)
        self.assertEqual(p['capability_snapshot']['inference']['reasoning_options'],[])
        self.assertEqual(result['provenance']['terminal_event'],'response.completed')


class RecoveryTests(unittest.TestCase):
    def test_resume_rejects_changed_snapshot_or_budget_configuration_without_network(self):
        from rea_run_coordinator import RunCoordinator
        from rea_durable_analysis import local_authority
        for change in ('snapshot','budget'):
            with self.subTest(change=change),tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp);(root/'target').write_bytes(b'fixture');store,c,r,loop,ref=setup(root);run=c.run_id
                config=copy.deepcopy(c.journal.run(run)['document']['configuration']['configuration']);registry=c.registry;c.close()
                if change=='snapshot':
                    s=config['role_policy']['profiles']['p']['capability_snapshot'];s['quantization']['name']='Q8_0'
                    config['role_policy']['profiles']['p']['capability_sha256']=fingerprint(s)
                else:config['role_policy']['roles']['planner']['calls']=3
                try:
                    with patch.object(LocalModelAdapter,'request') as request,self.assertRaises(RecoveryRequired):
                        RunCoordinator(root/'target',store,registry,local_authority(registry),run_id=run,configuration=config)
                    request.assert_not_called()
                finally:store.close()

    def test_legacy_request_key_and_v2_scope_are_distinct_without_reinterpreting_old_keys(self):
        from rea_quality_routing import inference_key
        for legacy in (False,True):
            with self.subTest(legacy=legacy),tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp);(root/'target').write_bytes(b'fixture');store,c,r,loop,ref=setup(root,legacy=legacy)
                try:
                    scope=r.scope('planner',r.expected('planner'));old=c.run_id+'/planner'
                    self.assertEqual(scope==old,legacy)
                    if not legacy:self.assertTrue(scope.startswith(old+'/binding-v2/'))
                    messages=[dict(role='user',content='fixture')];schema=object_schema({'ok':{'type':'boolean'}})
                    self.assertEqual(inference_key(scope,messages,schema)==inference_key(old,messages,schema),legacy)
                finally:c.close();store.close()

    def test_completed_and_legacy_receipts_replay_without_catalogue_or_new_budget(self):
        for legacy in (False,True):
            with self.subTest(legacy=legacy),tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp);(root/'target').write_bytes(b'owned fixture')
                store,c,roles,loop,ref=setup(root,legacy=legacy);run=c.run_id
                with patch.object(LocalModelAdapter,'request',scripted_request(root)):
                    first=loop.decide('planner','Inspect',allowed_actions=[],required_refs=(ref,))
                self.assertIsNotNone(first[0]);rows=store.read(run,c.master.digest);used=c.journal.run(run)['consumed']
                self.assertEqual(used['model_calls'],1)
                tasks=c.journal.tasks(run)
                requests=[k for k in tasks if k.startswith('routing-call/')];self.assertEqual(len(requests),1)
                c.close(completed=True);store.close()
                for _ in range(2):
                    store,c,roles,loop,ref=setup(root,run,legacy)
                    with patch.object(LocalModelAdapter,'request',side_effect=AssertionError('Completed replay must not GET/POST')):
                        self.assertEqual(list(loop.decide('planner','Inspect',allowed_actions=[],required_refs=(ref,))),list(first))
                    self.assertEqual(store.read(run,c.master.digest),rows);self.assertEqual(c.journal.run(run)['consumed'],used)
                    self.assertEqual([k for k in c.journal.tasks(run) if k.startswith('routing-call/')],requests)
                    c.close(completed=True);store.close()
    def test_mutated_bound_snapshot_rejected_before_request(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'target').write_bytes(b'fixture');store,c,r,loop,ref=setup(root)
            r.expected('planner').decision_binding['capability_sha256']='b'*64
            try:
                with patch.object(LocalModelAdapter,'request') as request,self.assertRaises(RecoveryRequired):r.expected('critic')
                request.assert_not_called()
            finally:c.close();store.close()
    def test_role_budget_cannot_be_reset_by_metadata_binding(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'target').write_bytes(b'fixture');store,c,r,loop,ref=setup(root)
            try:
                with patch.object(LocalModelAdapter,'request',scripted_request(root)):
                    for _ in range(2):self.assertIsNotNone(loop.decide('planner','Inspect',allowed_actions=[],required_refs=(ref,))[0])
                    with self.assertRaises(RecoveryRequired):loop.decide('planner','Inspect',allowed_actions=[],required_refs=(ref,))
                self.assertEqual((root/'http').read_text().splitlines().count('POST'),2)
            finally:c.close();store.close()
    def crash(self,gate):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'target').write_bytes(b'fixture')
            def start(run,g):return subprocess.Popen([sys.executable,'-B',__file__,'--worker',str(root),run,g],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            p=start('-',gate)
            try:
                end=time.monotonic()+15
                while not (root/'ready').exists():
                    if p.poll() is not None:self.fail(p.communicate()[1].decode())
                    if time.monotonic()>end:self.fail('Worker gate timeout')
                    time.sleep(.02)
                p.kill();p.wait(timeout=5)
            finally:
                if p.poll() is None:p.kill();p.wait()
                p.stdout.close();p.stderr.close()
            run=(root/'run-id').read_text();before=(root/'http').read_text();snapshots=[]
            for _ in range(2):
                p=start(run,'none');_,err=p.communicate(timeout=15);self.assertEqual(p.returncode,0,err.decode())
                self.assertEqual((root/'http').read_text(),before)
                value=json.loads((root/'result.json').read_text())['value']
                self.assertEqual(value is None,gate=='inflight')
                from rea_orchestrator import EvidenceStore
                from rea_task_store import TaskStore
                s=EvidenceStore(root/'state.sqlite');j=TaskStore(s);snapshots.append(s.read(run,j.run(run)['target']))
                self.assertEqual(j.run(run)['consumed']['model_calls'],1)
                self.assertEqual(j.run(run)['consumed']['tokens'],2*(16384+1024))
                if gate=='inflight':
                    self.assertTrue(json.loads((root/'result.json').read_text())['error'])
                    routing=[t for key,t in j.tasks(run).items() if key.startswith('routing-call/')]
                    self.assertEqual(len(routing),1);self.assertIn(routing[0]['state'],('unknown','approval_required'))
                    self.assertIsNone(routing[0]['receipt'])
                s.close()
            self.assertEqual(snapshots[0],snapshots[1])
    def test_v2_inflight_sigkill_is_unknown_and_never_resent(self):self.crash('inflight')
    def test_v2_outcome_sigkill_replays_without_new_get_or_post(self):self.crash('outcome')
    def test_v2_metered_receipt_before_parent_outcome_reuses_reservation(self):self.crash('receipt')


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--worker':worker(Path(sys.argv[2]),sys.argv[3],sys.argv[4])
    else:unittest.main()
