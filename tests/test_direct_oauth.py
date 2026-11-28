"""Real SSE parser + durable journal, synthetic OAuth/HTTP only. Never inference."""
import copy
from contextlib import closing
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from cloud_fixtures import Store
from rea_cloud_adapter import CloudConsent,ChatGPTModelAdapter,HybridModelAdapter
from rea_chatgpt import ChatGPTStore,ISSUER,RESOURCE,PLAN_SCOPES
from rea_inference import InferenceUnresolved,InferenceNotSent,ProviderRejected
from rea_model_adapter import object_schema,ModelOutputError
from rea_task_contract import TaskContract
from rea_task_store import RecoveryRequired

SCHEMA=object_schema({'ok':{'type':'boolean'}})


def envelope():
    return [dict(role='system',content='Trusted decision-only policy'),dict(role='user',content=json.dumps(dict(
        target_sha256='a'*64,goal='Review harmless arithmetic',role='critic',instruction='Assess only supplied evidence',
        evidence=[dict(id=1,agent='validator',kind='claim_verdict',data_excerpt='private proof',truncated=False)])))]


def stream(model='test',kind='response.completed',name='submit_decision',arguments='{"ok":true}',ident='resp_fixture'):
    events=[dict(type='response.created',response=dict(id=ident,model=model,status='in_progress')),
        dict(type=kind,response=dict(id=ident,model=model,status='completed' if kind=='response.completed' else 'incomplete',
            output=[dict(type='function_call',namespace='rea_tools',name=name,call_id='decision_fixture',arguments=arguments)],
            usage=dict(input_tokens=30,output_tokens=8),error=dict(code='subscription_sharing_usage_limit_exceeded')))]
    return ''.join('data: '+json.dumps(x)+'\n\n' for x in events).encode()


class Response(io.BytesIO):
    def __init__(self,raw,status=200):super().__init__(raw);self.status=status
    def getheader(self,name):return {'Content-Type':'text/event-stream','x-request-id':'req_fixture'}.get(name)


class Connection:
    def __init__(self,raw=None,status=200,fail=None,hold=None):
        self.raw=stream() if raw is None else raw;self.status=status;self.fail=fail;self.hold=hold;self.posts=[];self.sock=self
    def connect(self):
        if self.fail=='connect':raise OSError('fixture connect failure')
    def settimeout(self,*args):pass
    def shutdown(self,*args):pass
    def request(self,*args):self.posts.append(args)
    def getresponse(self):
        if self.hold:self.hold()
        if self.fail=='response':raise TimeoutError('fixture lost response')
        return Response(self.raw,self.status)
    def close(self):pass


class DirectOauthTests(unittest.TestCase):
    def adapter(self,**kwargs):return ChatGPTModelAdapter('test',CloudConsent('a'*64,True),store=Store(),**kwargs)
    def run_http(self,connection,adapter=None,messages=None,schema=SCHEMA):
        with patch('rea_chatgpt.http.client.HTTPSConnection',return_value=connection):
            return (adapter or self.adapter()).complete(messages or envelope(),schema)

    def test_success_has_terminal_and_provenance_only_inert_submission(self):
        conn=Connection();r=self.run_http(conn)
        self.assertEqual(r['value'],{'ok':True});self.assertEqual(r['model'],'test')
        self.assertEqual(r['provenance']['response_id'],'resp_fixture')
        self.assertEqual(r['provenance']['http_request_id'],'req_fixture')
        self.assertEqual(r['provenance']['terminal_event'],'response.completed')
        body=json.loads(conn.posts[0][2]);self.assertFalse(body['store']);self.assertTrue(body['stream'])
        tools=body['tools'][0]['tools'];self.assertEqual([t['name'] for t in tools],['submit_decision'])
        for key in ('max_output_tokens','previous_response_id','multi_agent','temperature'):self.assertNotIn(key,body)

    def test_active_account_change_does_not_change_pinned_request(self):
        adapter=self.adapter();conn=Connection()
        with patch.object(adapter.store,'token',wraps=adapter.store.token) as token:
            self.run_http(conn,adapter)
        self.assertEqual(token.call_args.args,('fixture-account',))
        self.assertEqual(token.call_args.kwargs['expected'],adapter.account_binding)

    def test_registration_mutation_blocks_before_dispatch(self):
        adapter=self.adapter();adapter.store.reference['client_id']='different';conn=Connection()
        with self.assertRaises(RecoveryRequired):self.run_http(conn,adapter)
        self.assertEqual(conn.posts,[])

    def test_uncatalogued_model_blocks_before_dispatch(self):
        adapter=self.adapter();adapter.store.model='other';conn=Connection()
        with self.assertRaises(ProviderRejected):self.run_http(conn,adapter)
        self.assertEqual(conn.posts,[])

    def test_reasoning_is_not_assumed_from_cli_metadata(self):
        with self.assertRaises(ValueError):self.adapter(reasoning='ultra')

    def test_wrong_model_is_not_relabelled_requested_model(self):
        with self.assertRaises(ProviderRejected):self.run_http(Connection(stream(model='other')))

    def test_missing_response_id_is_not_success(self):
        with self.assertRaises(ProviderRejected):self.run_http(Connection(stream(ident=None)))

    def test_only_completed_response_is_accepted(self):
        for kind in ('response.incomplete','response.failed'):
            with self.subTest(kind=kind),self.assertRaises(ProviderRejected):self.run_http(Connection(stream(kind=kind)))

    def test_eof_malformed_and_done_only_are_unresolved(self):
        for raw in (b'',b'data: not-json\n\n',b'data: [DONE]\n\n'):
            with self.subTest(raw=raw),self.assertRaises(InferenceUnresolved):self.run_http(Connection(raw))

    def test_nonterminal_error_is_unresolved(self):
        with self.assertRaises(InferenceUnresolved):self.run_http(Connection(stream(kind='error')))

    def test_request_timeout_cannot_be_automatically_resent(self):
        adapter=self.adapter();conn=Connection(fail='response')
        for _ in range(2):
            with self.assertRaises(InferenceUnresolved):self.run_http(conn,adapter)
        self.assertEqual(len(conn.posts),1);self.assertEqual(adapter.calls,1)

    def test_connect_failure_is_explicitly_not_sent(self):
        conn=Connection(fail='connect')
        with self.assertRaises(InferenceNotSent):self.run_http(conn)
        self.assertEqual(conn.posts,[])

    def test_quota_and_opaque_admission_rejections_do_not_succeed(self):
        for status,body in ((429,b'{"error":{"code":"subscription_sharing_usage_limit_exceeded"}}'),(403,b'{"detail":"denied"}')):
            with self.subTest(status=status),self.assertRaises(ProviderRejected) as caught:self.run_http(Connection(body,status))
            self.assertEqual(caught.exception.provenance['http_status'],status)
            self.assertEqual(caught.exception.provenance['http_request_id'],'req_fixture')

    def test_5xx_is_conservatively_unresolved(self):
        with self.assertRaises(InferenceUnresolved):self.run_http(Connection(b'{}',503))

    def test_native_or_unexpected_calls_never_escape_as_decision(self):
        with self.assertRaises(ProviderRejected):self.run_http(Connection(stream(name='shell')))

    def test_invalid_completed_json_remains_repairable_format_error(self):
        with self.assertRaises(ModelOutputError) as caught:self.run_http(Connection(stream(arguments='{"wrong":true}')))
        self.assertEqual(caught.exception.response['provenance']['terminal_event'],'response.completed')

    def test_provider_events_are_observable_without_credentials(self):
        adapter=self.adapter();events=[]
        with adapter.observing(events.append):self.run_http(Connection(),adapter)
        self.assertEqual(events[0]['phase'],'dispatch_started');self.assertEqual(events[-1]['phase'],'completed')
        self.assertNotIn('fixture-not-a-real-token',json.dumps(events))

    def test_full_scope_and_schema_need_explicit_permission(self):
        msgs=envelope();body=json.loads(msgs[1]['content']);contract=TaskContract.create('a'*64,[dict(procedure='checksum',arguments=[3])],'ghidra',('radare2',))
        body.update(task_contract=dict(document=contract.document,sha256=contract.digest,evidence_ref=1),
            critic_scope=dict(assessment_scope='finite_task_contract',goal_verified=False),
            operation_engines={'ghidra_decompile':'ghidra'},observed_static_engines={'ghidra':1},
            decision_constraints=dict(required_evidence_refs=[1],allowed_actions=[dict(operation='ghidra_decompile',procedure='checksum')]))
        msgs[1]['content']=json.dumps(body)
        with self.assertRaises(ValueError):CloudConsent('a'*64,True).project(msgs,SCHEMA)
        out=json.loads(CloudConsent('a'*64,True,False,True).project(msgs,SCHEMA)[1]['content'])
        for k in ('task_contract','critic_scope','operation_engines','observed_static_engines','decision_constraints'):self.assertEqual(out[k],body[k])
        self.assertNotIn('private proof',json.dumps(out));self.assertEqual(out['task_contract']['document']['functions'][0]['arguments'],[3])
        body['task_contract']['sha256']='b'*64;msgs[1]['content']=json.dumps(body)
        with self.assertRaises(ValueError):CloudConsent('a'*64,True,False,True).project(msgs,SCHEMA)

    def test_constrained_output_schema_is_also_data_transfer(self):
        schema=object_schema({'procedure':{'type':'string','enum':['private_function']}})
        with self.assertRaises(ValueError):CloudConsent('a'*64,True).project(envelope(),schema)

    def test_missing_evidence_reference_refuses_transfer(self):
        msgs=envelope();body=json.loads(msgs[1]['content']);body['decision_constraints']=dict(required_evidence_refs=[9]);msgs[1]['content']=json.dumps(body)
        with self.assertRaises(ValueError):CloudConsent('a'*64,True).project(msgs)

    def test_hybrid_does_not_hide_unknown_local_inference(self):
        local=self.adapter();cloud=self.adapter();hybrid=HybridModelAdapter(local,cloud)
        for failure in (TimeoutError(),OSError(),ValueError('invalid remote stream'),InferenceUnresolved('lost')):
            with patch.object(local,'complete',side_effect=failure),patch.object(cloud,'complete') as remote:
                with self.assertRaises(RecoveryRequired):hybrid.complete(envelope(),SCHEMA)
                remote.assert_not_called()

    def test_hybrid_can_escalate_proven_not_sent_failure(self):
        local=self.adapter();cloud=self.adapter()
        with patch.object(local,'complete',side_effect=InferenceNotSent('proven predispatch')),patch.object(cloud,'complete',return_value={'value':{'ok':True}}) as remote:
            self.assertTrue(HybridModelAdapter(local,cloud).complete(envelope(),SCHEMA)['value']['ok']);remote.assert_called_once()

    def test_real_store_scope_and_selected_account_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            store=ChatGPTStore(tmp)
            account=dict(client_id='issued-client',issuer=ISSUER,subject='fixture-subject',scopes=list(PLAN_SCOPES),access_token='fixture-only',expires_at=time.time()+3600)
            with store.locked():store._write(dict(host_id='urn:uuid:fixture',active='first',accounts=dict(first=account,second=dict(account,client_id='other'))))
            bound=store.binding()
            store.activate('second')
            self.assertEqual(store.token('first',expected=bound),'fixture-only')
            with store.locked():
                data=store._read();data['accounts']['first']['scopes']=[];store._write(data)
            with self.assertRaises(ValueError):store.token('first',expected=bound)


def durable(root,run=None,hold=False,role='planner',metered=False):
    from rea_durable_analysis import registry_for,local_authority
    from rea_orchestrator import EvidenceStore
    from rea_run_coordinator import RunCoordinator
    from rea_llm_orchestration import LlmAnalysis
    model=ChatGPTModelAdapter('test',CloudConsent(hashlib.sha256((root/'known').read_bytes()).hexdigest(),True,False,True),store=Store())
    registry=registry_for(model=model);store=EvidenceStore(root/'state.sqlite')
    if metered:
        from rea_quality_routing import register_routing_operations,MeteredAdapter
        register_routing_operations(registry)
    c=RunCoordinator(root/'known',store,registry,local_authority(registry),run_id=run,configuration=dict(model=model.identity,role=role,metered=metered),window_seconds=30)
    (root/'run-id').write_text(c.run_id)
    ref=c.once('fixture',lambda:c.master.record('operator','header_observation',dict(owned_fixture=True)))
    def wait():
        (root/'http-dispatched').write_text('fixture POST observed, no response saved')
        while True:time.sleep(.02)
    value=dict(rationale='Insufficient independent coverage',hypotheses=[],actions=[],assessment='insufficient',claims=[],evidence_refs=[ref])
    conn=Connection(stream(arguments=json.dumps(value)),hold=wait if hold else None)
    # Every actual inference dispatch (including a forbidden second dispatch) is logged.
    original=conn.request
    def request(*args):
        with (root/'posts').open('a') as f:f.write('POST\n')
        original(*args)
    conn.request=request
    try:
        active=(MeteredAdapter(model,c,dict(id='fixture',provider='chatgpt',cost_per_call_micros=0),
            'fixture/'+role,{},lambda *args:None,reserved=True) if metered else model)
        with patch('rea_chatgpt.http.client.HTTPSConnection',return_value=conn):
            result=LlmAnalysis(c.master,active,None,'Known harmless fixture').decide(role,'Return no actions',allowed_actions=[])
        return dict(result=list(result),run_id=c.run_id,evidence=store.read(c.run_id,c.master.digest))
    finally:c.close();store.close()


class DurableCloudTests(unittest.TestCase):
    def test_completed_decision_and_provider_receipt_replay_without_http(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'known').write_bytes(b'owned benign fixture')
            first=durable(root);second=durable(root,first['run_id']);third=durable(root,first['run_id'])
            self.assertIsNotNone(first['result'][0])
            self.assertEqual(first['result'],second['result']);self.assertEqual(second['result'],third['result'])
            self.assertEqual((root/'posts').read_text().splitlines(),['POST'])
            self.assertEqual(first['evidence'],third['evidence'])
            events=[e for e in first['evidence'] if e['kind']=='model_provider_event'];self.assertEqual(events[-1]['payload']['response_id'],'resp_fixture')

    def test_all_three_roles_share_real_sse_validation_and_metered_replay(self):
        for role in ('planner','analyst','critic'):
            with self.subTest(role=role),tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp);(root/'known').write_bytes(b'owned benign fixture')
                first=durable(root,role=role,metered=True)
                second=durable(root,first['run_id'],role=role,metered=True)
                self.assertIsNotNone(first['result'][0]);self.assertEqual(first['result'],second['result'])
                self.assertEqual((root/'posts').read_text().splitlines(),['POST'])
                self.assertEqual(first['evidence'],second['evidence'])

    def test_metered_sigkill_blocks_resume_at_unknown_inference(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'known').write_bytes(b'owned benign fixture')
            child=subprocess.Popen([sys.executable,'-B',__file__,'--metered-worker',str(root)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                end=time.monotonic()+15
                while not (root/'http-dispatched').exists():
                    if child.poll() is not None:self.fail(child.communicate()[1].decode())
                    if time.monotonic()>end:self.fail('fixture worker did not dispatch')
                    time.sleep(.02)
                child.kill();child.communicate(timeout=5)
            finally:
                if child.poll() is None:child.kill();child.communicate()
            run=(root/'run-id').read_text()
            for _ in range(2):
                with self.assertRaises(RecoveryRequired):durable(root,run,metered=True)
            self.assertEqual((root/'posts').read_text().splitlines(),['POST'])

    def test_sigkill_inflight_is_unresolved_without_second_dispatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'known').write_bytes(b'owned benign fixture')
            child=subprocess.Popen([sys.executable,'-B',__file__,'--worker',str(root)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                end=time.monotonic()+15
                while not (root/'http-dispatched').exists():
                    if child.poll() is not None:self.fail(child.communicate()[1].decode())
                    if time.monotonic()>end:self.fail('fixture worker did not dispatch')
                    time.sleep(.02)
                child.kill();child.communicate(timeout=5)
            finally:
                if child.poll() is None:child.kill();child.communicate()
            run=(root/'run-id').read_text()
            first=durable(root,run);second=durable(root,run)
            self.assertIsNone(first['result'][0]);self.assertEqual(first['result'],second['result'])
            self.assertEqual((root/'posts').read_text().splitlines(),['POST'])
            self.assertTrue(any(e['payload'].get('reason')=='model_response_unknown' for e in second['evidence'] if e['kind']=='model_failure'))


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--worker':durable(Path(sys.argv[2]),hold=True)
    elif len(sys.argv)>1 and sys.argv[1]=='--metered-worker':durable(Path(sys.argv[2]),hold=True,metered=True)
    else:unittest.main()
