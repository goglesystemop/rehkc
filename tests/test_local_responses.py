"""Local Responses protocol tests: scripted HTTP only; no model or OAuth."""
import copy,io,json,sys,tempfile,time,unittest,subprocess
from pathlib import Path
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from rea_local_responses import LocalResponsesAdapter,parse_events,MAX_BYTES
from rea_model_adapter import object_schema,ModelOutputError
from rea_inference import InferenceNotSent,InferenceUnresolved,ProviderRejected
from rea_task_store import RecoveryRequired,BudgetExhausted
from test_model_capabilities import profile

SCHEMA=object_schema({'ok':{'type':'boolean'}})
MESSAGES=[dict(role='system',content='Trusted fixture'),dict(role='user',content='Read the supplied fixture.')]
SERVER=dict(version='0.4.28+2',artifact_sha256='b'*64)


def response(**changes):
    r=dict(id='resp_fixture',model='instance-a',status='completed',output=[dict(type='reasoning',id='rs_fixture',summary=[]),
        dict(type='function_call',id='fc_fixture',call_id='call_fixture',name='submit_decision',arguments='{"ok":true}',status='completed')],
        usage=dict(input_tokens=10,output_tokens=8,total_tokens=18,output_tokens_details=dict(reasoning_tokens=5)))
    r.update(changes);return r


def stream(r=None,extra=(),terminal='response.completed'):
    r=response() if r is None else r
    events=[dict(type='response.created',response=dict(id='resp_fixture',model='instance-a',status='in_progress')),
            *extra,dict(type=terminal,response=r)]
    return ''.join('event: '+e['type']+'\ndata: '+json.dumps(e)+'\n\n' for e in events).encode()


class Reply(io.BytesIO):
    def __init__(self,data,status=200,content_type='text/event-stream'):super().__init__(data);self.status=status;self.content_type=content_type
    def getheader(self,name):return {'Content-Type':self.content_type,'x-request-id':'req_fixture'}.get(name)


class Connection:
    def __init__(self,raw=None,status=200,content_type='text/event-stream',fail=None):
        self.raw=stream() if raw is None else raw;self.status=status;self.content_type=content_type;self.fail=fail;self.posts=[];self.sock=self
    def connect(self):
        if self.fail=='connect':raise OSError('No connection')
    def request(self,*args):
        self.posts.append(args)
        if self.fail=='request':raise TimeoutError('Unknown send')
    def getresponse(self):
        if self.fail=='response':raise TimeoutError('No response')
        if self.fail=='slow':time.sleep(.15)
        return Reply(self.raw,self.status,self.content_type)
    def settimeout(self,*args):pass
    def shutdown(self,*args):pass
    def close(self):pass


class ProtocolTests(unittest.TestCase):
    def adapter(self,**kw):return LocalResponsesAdapter(profile(),SERVER,**kw)
    def call(self,conn,adapter=None,schema=SCHEMA,**kw):
        with patch('rea_local_responses.http.client.HTTPConnection',return_value=conn):
            return (adapter or self.adapter()).complete(MESSAGES,schema,**kw)
    def test_opt_in_does_not_change_old_adapter_or_wire(self):
        from rea_model_adapter import LocalModelAdapter
        a=LocalModelAdapter('lmstudio','http://127.0.0.1:1234','instance-a');self.assertEqual(a.identity['transport'],'/v1/chat/completions')
        c=Connection();r=self.call(c);wire=json.loads(c.posts[0][2])
        self.assertEqual(c.posts[0][:2],('POST','/v1/responses'));self.assertFalse(wire['store']);self.assertTrue(wire['stream'])
        self.assertNotIn('reasoning',wire);self.assertNotIn('previous_response_id',wire);self.assertNotIn('integrations',wire)
        self.assertEqual([t['name'] for t in wire['tools']],['submit_decision'])
        self.assertEqual(wire['tools'][0]['type'],'function');self.assertEqual(r['value'],{'ok':True})
    def test_off_on_and_other_explicit_values_block_before_http(self):
        for value in ('off','on','none','medium'):
            with patch('rea_local_responses.http.client.HTTPConnection') as conn,self.assertRaises(ValueError):self.adapter(reasoning=value)
            conn.assert_not_called()
    def test_identity_pins_transport_capability_and_reasoning_mode(self):
        a=self.adapter();self.assertEqual(a.identity['capability_sha256'],profile()['capability_sha256'])
        self.assertEqual(a.identity['reasoning_preference'],{'mode':'provider_default','value':None})
        a.server_identity['version']='changed'
        with self.assertRaises(RecoveryRequired):a.serialize(MESSAGES,SCHEMA)
    def test_stateless_echo_conflict_is_rejected_and_absence_is_not_proof(self):
        for changes in ({'store':True},{'previous_response_id':'resp_old'}):
            with self.assertRaises(ProviderRejected):self.call(Connection(stream(response(**changes))))
        self.assertFalse(self.call(Connection())['provenance']['store_echo_verified'])
        self.assertTrue(self.call(Connection(stream(response(store=False))))['provenance']['store_echo_verified'])
    def test_full_critic_schema_contract_and_admission_reject_wrong_scope_and_tools(self):
        from local_responses_live import case_schema
        from rea_task_contract import TaskContract
        from rea_decision_repair import validate_decision
        contract=TaskContract.create('a'*64,[dict(procedure='transform',arguments=[4])],'ghidra');schema=case_schema(contract,[1,2])
        value=dict(rationale='Only fixture facts',evidence_refs=[1,2],hypotheses=[],actions=[],assessment='sufficient',claims=[
            dict(kind='function_return',procedure='transform',arguments=[4],expected_return=19,abi='sysv_amd64_int32_1arg',evidence_refs=[1,2])])
        for change in ('valid','input','function','return','tool','causal'):
            v=copy.deepcopy(value)
            if change=='input':v['claims'][0]['arguments']=[1]
            if change=='function':v['claims'][0]['procedure']='checksum'
            if change=='return':v['claims'][0]['expected_return']=15
            if change=='tool':v['actions']=[dict(operation='ghidra_decompile',procedure='transform')]
            if change=='causal':v['evidence_refs']=[1];v['claims'][0]['evidence_refs']=[1]
            r=response();r['output'][1]['arguments']=json.dumps(v)
            def accept():
                result=self.call(Connection(stream(r)),schema=schema)
                validate_decision(result['value'],schema,[1,2],[],contract)
            if change=='valid':accept()
            else:
                with self.subTest(change=change),self.assertRaises(ValueError):accept()
    def test_incomplete_http_body_is_unresolved(self):
        import http.client
        c=Connection()
        with patch.object(c,'getresponse',side_effect=http.client.IncompleteRead(b'partial')),self.assertRaises(InferenceUnresolved):self.call(c)
        self.assertEqual(len(c.posts),1)
    def test_no_external_tools_or_automatic_probes(self):
        a=self.adapter()
        with self.assertRaises(ValueError):a.complete(MESSAGES,SCHEMA,tools=[{'name':'shell'}])
        with self.assertRaises(RecoveryRequired):a.capabilities()
        self.assertEqual(a.calls,0)
    def test_authoritative_constraints_retained_even_if_wire_defers(self):
        schema=object_schema({'ok':{'type':'integer','minimum':18,'maximum':18}})
        c=Connection(stream(response(output=[dict(type='function_call',id='fc_fixture',call_id='c',name='submit_decision',arguments='{"ok":15}')])))
        with self.assertRaises(ModelOutputError):self.call(c,schema=schema)
        wire=json.loads(c.posts[0][2]);self.assertIn('Authoritative constraints',wire['instructions'])
    def test_usage_not_double_counted_and_reasoning_not_parsed_as_decision(self):
        r=response();r['output'][0]['summary']=[{'type':'summary_text','text':'{"ok": false}'}]
        result=self.call(Connection(stream(r)));self.assertEqual(result['value'],{'ok':True})
        self.assertEqual(result['usage']['total_tokens'],18);self.assertEqual(result['usage']['output_tokens'],8)
        self.assertFalse(result['provenance']['reasoning_observation']['applied_setting_verified'])
    def test_response_id_model_instance_and_terminal_status_required(self):
        variants=[dict(id='resp_other'),dict(model='other'),dict(model_instance_id='other'),dict(status='incomplete'),dict(error={'code':'bad'}),dict(incomplete_details={'reason':'length'})]
        for changes in variants:
            with self.subTest(changes=changes),self.assertRaises(ProviderRejected):self.call(Connection(stream(response(**changes))))
    def test_missing_or_duplicate_created_event_rejected(self):
        for raw in [('data: '+json.dumps(dict(type='response.completed',response=response()))+'\n\n').encode(),stream(extra=[dict(type='response.created',response={'id':'resp_again'})])]:
            with self.assertRaises(RecoveryRequired):self.call(Connection(raw))
    def test_empty_duplicate_wrong_or_mcp_function_call_rejected(self):
        call=response()['output'][1]
        for output in ([],[call,copy.deepcopy(call)],[dict(call,name='shell')],[dict(type='mcp_call',id='mcp_fixture')],[dict(call,arguments={})]):
            with self.subTest(output=output),self.assertRaises(ProviderRejected):self.call(Connection(stream(response(output=output))))
    def test_arguments_not_repaired_from_prose(self):
        for argument in ('```json\n{"ok":true}\n```','{"ok":true} trailing','not json'):
            r=response();r['output'][1]['arguments']=argument
            with self.assertRaises(ModelOutputError):self.call(Connection(stream(r)))
    def test_delta_must_match_terminal_arguments(self):
        delta=dict(type='response.function_call_arguments.delta',item_id='fc_fixture',delta='{"ok":false}')
        with self.assertRaises(ProviderRejected):self.call(Connection(stream(extra=[delta])))
    def test_incomplete_failed_or_error_terminal_is_not_success(self):
        for kind in ('response.incomplete','response.failed','error'):
            with self.subTest(kind=kind),self.assertRaises(ProviderRejected):self.call(Connection(stream(terminal=kind)))
    def test_lost_truncated_malformed_and_done_only_streams_are_unknown(self):
        for raw in (b'data: [DONE]\n\n',b'data: {bad}\n\n',stream()[:-2],b''):
            with self.subTest(raw=raw[:20]),self.assertRaises(InferenceUnresolved):self.call(Connection(raw))
    def test_bad_content_type_and_unsupported_event_stop(self):
        with self.assertRaises(InferenceUnresolved):self.call(Connection(content_type='application/json'))
        with self.assertRaises(InferenceUnresolved):self.call(Connection(stream(extra=[dict(type='response.mcp_call.in_progress')])))
    def test_invalid_usage_rejected_instead_of_assuming_zero(self):
        for usage in (None,{},dict(input_tokens=1,output_tokens=2,total_tokens=99),dict(input_tokens=1,output_tokens=2,total_tokens=3,output_tokens_details={'reasoning_tokens':4})):
            with self.subTest(usage=usage),self.assertRaises(ProviderRejected):self.call(Connection(stream(response(usage=usage))))
    def test_byte_budget_is_bounded(self):
        with self.assertRaises(InferenceUnresolved):self.call(Connection(b'data: '+b'x'*MAX_BYTES+b'\n\n'))
    def test_pre_send_failure_and_unknown_sent_failure_are_different_no_retry(self):
        for failure,expected in [('connect',InferenceNotSent),('request',InferenceUnresolved),('response',InferenceUnresolved)]:
            c=Connection(fail=failure)
            with self.assertRaises(expected):self.call(c)
            self.assertEqual(len(c.posts),0 if failure=='connect' else 1)
    def test_http_rejections_and_unknown_server_error(self):
        for status,expected in [(400,ProviderRejected),(429,ProviderRejected),(500,InferenceUnresolved)]:
            c=Connection(b'{"error":"fixture"}',status=status)
            with self.assertRaises(expected):self.call(c)
            self.assertEqual(len(c.posts),1)
    def test_timeout_and_call_budget_do_not_trigger_retry(self):
        a=self.adapter();c=Connection(fail='slow')
        with self.assertRaises(InferenceUnresolved):self.call(c,a,timeout=.05)
        with self.assertRaises(RecoveryRequired):self.call(Connection(),a)
        self.assertEqual(len(c.posts),1);self.assertEqual(a.calls,1)


def durable(root,run=None,conn=None,mode='ok',gate=None):
    from rea_orchestrator import EvidenceStore
    from rea_run_coordinator import RunCoordinator
    from rea_operations import OperationRegistry,Authority
    from rea_quality_routing import MeteredAdapter,register_routing_operations
    a=LocalResponsesAdapter(profile(),SERVER);reg=OperationRegistry();register_routing_operations(reg);s=EvidenceStore(root/'state.sqlite')
    c=RunCoordinator(root/'target',s,reg,Authority('fixture',{'local':{'operations':['routing.inference'],'privileges':['user']}}),run_id=run,
        configuration=dict(adapter=a.identity,mode=mode),window_seconds=30,budgets=dict(model_calls=1,tokens=65536))
    m=MeteredAdapter(a,c,dict(id='critic',provider='lmstudio',cost_per_call_micros=0),c.run_id+'/responses',{},lambda *args:None)
    try:
        with patch('rea_local_responses.http.client.HTTPConnection',return_value=conn or Connection()):
            result=m.complete(MESSAGES,SCHEMA)
        if gate:gate()
        final=c.once('acceptance-result',lambda:c.master.record('validator','accepted',{'value':result['value']}))
        result=dict(run_id=c.run_id,evidence=s.read(c.run_id,c.master.digest),consumed=c.journal.run(c.run_id)['consumed'],final=final)
        c.close(completed=True);return result
    except Exception:
        (root/'run-id').write_text(c.run_id);raise
    finally:c.close();s.close()


class DurableTests(unittest.TestCase):
    def test_completed_resume_has_no_http_or_new_evidence_reservation(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);(root/'target').write_bytes(b'owned fixture');first=durable(root)
            for _ in range(2):
                c=Connection(fail='connect');again=durable(root,first['run_id'],c)
                self.assertEqual(again,first);self.assertEqual(c.posts,[])
    def test_unknown_outcome_stays_unresolved_without_second_http(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);(root/'target').write_bytes(b'owned fixture');c=Connection(fail='response')
            with self.assertRaises(InferenceUnresolved):durable(root,conn=c)
            run=(root/'run-id').read_text()
            for _ in range(2):
                c=Connection()
                with self.assertRaises(RecoveryRequired):durable(root,run,c)
                self.assertEqual(c.posts,[])
    def test_config_change_rejected_before_http(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);(root/'target').write_bytes(b'fixture');first=durable(root);c=Connection()
            with self.assertRaises(RecoveryRequired):durable(root,first['run_id'],c,mode='changed')
            self.assertEqual(c.posts,[])

    def crash(self,phase):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);(root/'target').write_bytes(b'owned fixture')
            def start(run,phase):return subprocess.Popen([sys.executable,'-B',__file__,'--worker',str(root),run,phase],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            process=start('-',phase)
            try:
                end=time.monotonic()+15
                while not (root/'ready').exists():
                    if process.poll() is not None:self.fail(process.communicate()[1].decode())
                    if time.monotonic()>end:self.fail('Fixture crash gate timeout')
                    time.sleep(.02)
                process.kill();process.wait(timeout=5)
            finally:
                if process.poll() is None:process.kill();process.wait()
                process.stdout.close();process.stderr.close()
            import sqlite3
            db=sqlite3.connect(root/'state.sqlite');run=db.execute('SELECT id FROM durable_runs').fetchone()[0];db.close()
            snapshots=[]
            for _ in range(2):
                p=start(run,'none');_,err=p.communicate(timeout=15);self.assertEqual(p.returncode,0,err.decode())
                self.assertEqual((root/'posts').read_text().splitlines(),['POST'])
                result=json.loads((root/'worker-result.json').read_text())
                self.assertEqual(result.get('blocked',False),phase=='inflight')
                from rea_orchestrator import EvidenceStore
                from rea_task_store import TaskStore
                store=EvidenceStore(root/'state.sqlite');j=TaskStore(store)
                self.assertEqual(j.run(run)['consumed']['model_calls'],1)
                snapshots.append(store.read(run,j.run(run)['target']));store.close()
            self.assertEqual(snapshots[0],snapshots[1])
    def test_real_sigkill_inflight_fixture_is_not_resent(self):self.crash('inflight')
    def test_real_sigkill_after_receipt_fixture_is_reused(self):self.crash('receipt')


def worker(root,run,phase):
    def hold():
        (root/'ready').write_text('ready')
        while True:time.sleep(.02)
    class Observed(Connection):
        def request(self,*args):
            with (root/'posts').open('a') as f:f.write('POST\n')
            return super().request(*args)
        def getresponse(self):
            if phase=='inflight':hold()
            return super().getresponse()
    try:result=durable(root,None if run=='-' else run,Observed(),gate=hold if phase=='receipt' else None)
    except RecoveryRequired as exc:result=dict(blocked=True,reason=str(exc))
    (root/'worker-result.json').write_text(json.dumps(result))


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--worker':worker(Path(sys.argv[2]),sys.argv[3],sys.argv[4])
    else:unittest.main()
