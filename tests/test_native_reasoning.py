"""Native experiment protocol and durable guarantees; no real model calls."""
import copy,io,json,sys,tempfile,time,unittest,subprocess
from pathlib import Path
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from rea_native_reasoning_experiment import NativeReasoningExperiment,parse_native,strict_json,MAX_BYTES
from rea_model_adapter import object_schema,ModelOutputError
from rea_inference import InferenceNotSent,InferenceUnresolved,ProviderRejected
from rea_task_store import RecoveryRequired
from test_model_capabilities import profile
from test_local_responses import Connection

SCHEMA=object_schema({'ok':{'type':'boolean'}})
MESSAGES=[dict(role='system',content='Fixture only'),dict(role='user',content='Return the supported fixture fact.')]
SERVER=dict(version='0.4.28+2',artifact_sha256='b'*64)


def result(**changes):
    r=dict(model_instance_id='instance-a',output=[dict(type='reasoning',content='reasoning data, not a decision'),dict(type='message',content='{"ok":true}')],
        stats=dict(input_tokens=10,total_output_tokens=8,reasoning_output_tokens=5))
    r.update(changes);return r


def stream(r=None,extra=(),terminal=True):
    r=result() if r is None else r
    events=[dict(type='chat.start',model_instance_id='instance-a'),*extra]
    if terminal:events.append(dict(type='chat.end',result=r))
    return ''.join('event: '+e['type']+'\ndata: '+json.dumps(e)+'\n\n' for e in events).encode()


class ProtocolTests(unittest.TestCase):
    def adapter(self,**kw):return NativeReasoningExperiment(profile(),SERVER,reasoning=kw.pop('reasoning','off'),**kw)
    def call(self,c=None,a=None,schema=SCHEMA,**kw):
        c=c or Connection(stream())
        with patch('rea_native_reasoning_experiment.http.client.HTTPConnection',return_value=c):
            return (a or self.adapter()).complete(MESSAGES,schema,**kw)
    def test_serialization_native_only_no_custom_tools_or_response_format(self):
        for mode in ('off','on'):
            c=Connection(stream());self.call(c,self.adapter(reasoning=mode));p=json.loads(c.posts[0][2])
            self.assertEqual(c.posts[0][:2],('POST','/api/v1/chat'));self.assertEqual(p['reasoning'],mode)
            self.assertFalse(p['store']);self.assertTrue(p['stream']);self.assertEqual(p['integrations'],[])
            self.assertNotIn('tools',p);self.assertNotIn('response_format',p);self.assertNotIn('previous_response_id',p)
            self.assertIn(json.dumps(SCHEMA,separators=(',',':')),p['system_prompt'])
    def test_existing_transports_and_policy_unchanged(self):
        from rea_model_adapter import LocalModelAdapter
        from rea_local_responses import LocalResponsesAdapter
        self.assertEqual(LocalModelAdapter('lmstudio','http://127.0.0.1:1234','x').identity['transport'],'/v1/chat/completions')
        self.assertEqual(LocalResponsesAdapter(profile(),SERVER).identity['reasoning_preference']['mode'],'provider_default')
    def test_undeclared_reasoning_and_unknown_metadata_block_before_http(self):
        for mode in ('medium','provider_default','none'):
            with patch('rea_native_reasoning_experiment.http.client.HTTPConnection') as c,self.assertRaises(ValueError):self.adapter(reasoning=mode)
            c.assert_not_called()
        p=profile();p['capability_snapshot']['declared_reasoning']['default']='invalid'
        with self.assertRaises(ValueError):NativeReasoningExperiment(p,SERVER,reasoning='off')
    def test_reasoning_transport_and_capability_identity_pinned(self):
        off=self.adapter();on=self.adapter(reasoning='on');self.assertNotEqual(off.identity,on.identity)
        for mutate in ('reasoning','capability','quantization','instance','server'):
            a=self.adapter()
            if mutate=='reasoning':a.reasoning='on'
            elif mutate=='capability':a.profile['capability_sha256']='d'*64
            elif mutate=='quantization':a.profile['capability_snapshot']['quantization']={'name':'Q8_0'}
            elif mutate=='instance':a.profile['runtime']['id']='new'
            else:a.server_identity['version']='new'
            with self.assertRaises((RecoveryRequired,ValueError)):a.serialize(MESSAGES,SCHEMA)
    def test_reasoning_and_message_separate_usage_not_double_counted(self):
        r=result();r['output'][0]['content']='{"ok":false}'
        out=self.call(Connection(stream(r)));self.assertEqual(out['value'],{'ok':True});self.assertEqual(out['usage']['total_tokens'],18)
        self.assertEqual(out['usage']['output_tokens'],8);self.assertEqual(out['provenance']['reasoning_observation']['tokens'],5)
        self.assertFalse(out['provenance']['reasoning_observation']['internal_mechanism_proven'])
    def test_no_reasoning_off_response_is_valid_without_response_id(self):
        r=result(output=[dict(type='message',content='{"ok":true}')],stats=dict(input_tokens=5,total_output_tokens=6,reasoning_output_tokens=0))
        out=self.call(Connection(stream(r)));self.assertIsNone(out['provenance']['response_id'])
        self.assertEqual(out['provenance']['reasoning_observation']['characters'],0)
    def test_only_whole_json_message_no_repair_or_reasoning_extraction(self):
        for text in ('```json\n{"ok":true}\n```','text {"ok":true}','{"ok":true} trailing','{"ok":true}{"ok":true}','not JSON'):
            with self.subTest(text=text),self.assertRaises(ModelOutputError):self.call(Connection(stream(result(output=[dict(type='message',content=text)]))))
    def test_duplicate_keys_and_nan_rejected(self):
        for text in ('{"ok":false,"ok":true}','{"ok":NaN}'):
            with self.assertRaises(ModelOutputError):self.call(Connection(stream(result(output=[dict(type='message',content=text)]))))
    def test_empty_duplicate_and_executable_items_rejected(self):
        message=dict(type='message',content='{"ok":true}')
        for out in ([],[message,message],[dict(type='reasoning',content='{"ok":true}')],[message,dict(type='tool_call',tool='shell')],[dict(type='message',content={})]):
            with self.subTest(output=out),self.assertRaises(ProviderRejected):self.call(Connection(stream(result(output=out))))
    def test_native_start_and_terminal_instance_mismatch(self):
        with self.assertRaises(ProviderRejected):self.call(Connection(stream(result(model_instance_id='other'))))
        with self.assertRaises(InferenceUnresolved):self.call(Connection(stream().replace(b'instance-a',b'other',1)))
    def test_missing_or_duplicate_start_terminal(self):
        for raw in (b'event: chat.end\ndata: '+json.dumps(dict(type='chat.end',result=result())).encode()+b'\n\n',
                    stream(extra=[dict(type='chat.start',model_instance_id='instance-a')]),stream()+stream()):
            with self.assertRaises(RecoveryRequired):self.call(Connection(raw))
    def test_truncated_malformed_no_terminal_or_error_unknown(self):
        for raw in (b'',stream(terminal=False),stream()[:-2],b'data: {bad}\n\n',stream(extra=[dict(type='error',error={'type':'internal_error'})])):
            with self.assertRaises(InferenceUnresolved):self.call(Connection(raw))
    def test_bad_terminal_result_and_stateless_conflict_rejected(self):
        for changes in ({'response_id':'resp_unexpected'},{'store':True},{'previous_response_id':'resp_old'},{'error':{'message':'bad'}}):
            with self.assertRaises(ProviderRejected):self.call(Connection(stream(result(**changes))))
        raw=b'event: chat.start\ndata: {"type":"chat.start","model_instance_id":"instance-a"}\n\nevent: chat.end\ndata: {"type":"chat.end"}\n\n'
        with self.assertRaises(ProviderRejected):self.call(Connection(raw))
    def test_missing_negative_boolean_or_inconsistent_usage_rejected(self):
        for stats in (None,{},dict(input_tokens=True,total_output_tokens=8,reasoning_output_tokens=0),dict(input_tokens=1,total_output_tokens=-1,reasoning_output_tokens=0),dict(input_tokens=1,total_output_tokens=2,reasoning_output_tokens=3)):
            with self.assertRaises(ProviderRejected):self.call(Connection(stream(result(stats=stats))))
    def test_load_and_tool_events_never_accepted(self):
        for kind in ('model_load.start','model_load.progress','tool_call.start','tool_call.success'):
            with self.assertRaises(InferenceUnresolved):self.call(Connection(stream(extra=[dict(type=kind)])))
        with self.assertRaises(ProviderRejected):self.call(Connection(stream(result(stats=dict(input_tokens=1,total_output_tokens=2,reasoning_output_tokens=0,model_load_time_seconds=1)))))
    def test_streamed_message_boundaries_and_aggregate_must_match(self):
        events=[dict(type='message.start'),dict(type='message.delta',content='{"ok":true}'),dict(type='message.end')]
        self.call(Connection(stream(extra=events)))
        events[1]['content']='{"ok":false}'
        with self.assertRaises(ProviderRejected):self.call(Connection(stream(extra=events)))
        with self.assertRaises(ProviderRejected):self.call(Connection(stream(extra=[dict(type='message.start')])))
    def test_unsupported_labels_events_and_content_type(self):
        for c in (Connection(stream(extra=[dict(type='unknown')])),Connection(stream().replace(b'event: chat.start',b'event: chat.end',1)),Connection(stream(),content_type='application/json')):
            with self.assertRaises(InferenceUnresolved):self.call(c)
    def test_external_tools_and_probes_refused_before_dispatch(self):
        a=self.adapter()
        with self.assertRaises(ValueError):a.complete(MESSAGES,SCHEMA,tools=[dict(name='shell')])
        with self.assertRaises(RecoveryRequired):a.capabilities()
        self.assertEqual(a.calls,0)
    def test_full_authoritative_scope_evidence_engine_and_numeric_rejections(self):
        from local_responses_live import case_schema
        from rea_task_contract import TaskContract
        from rea_decision_repair import validate_decision
        contract=TaskContract.create('a'*64,[dict(procedure='transform',arguments=[4])],'ghidra');schema=case_schema(contract,[1,2])
        value=dict(rationale='Verified supplied facts only',evidence_refs=[1,2],hypotheses=[],actions=[],assessment='sufficient',claims=[dict(kind='function_return',procedure='transform',arguments=[4],expected_return=19,abi='sysv_amd64_int32_1arg',evidence_refs=[1,2])])
        for mutation in ('valid','input','function','return','engine','refs'):
            v=copy.deepcopy(value)
            if mutation=='input':v['claims'][0]['arguments']=[1]
            elif mutation=='function':v['claims'][0]['procedure']='checksum'
            elif mutation=='return':v['claims'][0]['expected_return']=15
            elif mutation=='engine':v['actions']=[dict(operation='radare2_decompile',procedure='transform')]
            elif mutation=='refs':v['evidence_refs']=[999]
            def accept():
                out=self.call(Connection(stream(result(output=[dict(type='message',content=json.dumps(v))]))),schema=schema)
                validate_decision(out['value'],schema,[1,2],[],contract)
            if mutation=='valid':accept()
            else:
                with self.subTest(mutation=mutation),self.assertRaises(ValueError):accept()
    def test_input_and_output_byte_limits(self):
        with self.assertRaises(ValueError):self.adapter().serialize([MESSAGES[0],dict(role='user',content='x'*20000)],SCHEMA)
        with self.assertRaises(InferenceUnresolved):self.call(Connection(b'data: '+b'x'*MAX_BYTES+b'\n\n'))
    def test_connect_vs_sent_timeout_and_http_errors_no_retry(self):
        for failure,expected in [('connect',InferenceNotSent),('request',InferenceUnresolved),('response',InferenceUnresolved)]:
            c=Connection(stream(),fail=failure)
            with self.assertRaises(expected):self.call(c)
            self.assertEqual(len(c.posts),0 if failure=='connect' else 1)
        for status,expected in [(400,ProviderRejected),(429,ProviderRejected),(500,InferenceUnresolved)]:
            c=Connection(b'{"error":"fixture"}',status=status)
            with self.assertRaises(expected):self.call(c)
            self.assertEqual(len(c.posts),1)
    def test_incomplete_body_timeout_and_call_budget(self):
        import http.client
        c=Connection(stream())
        with patch.object(c,'getresponse',side_effect=http.client.IncompleteRead(b'partial')),self.assertRaises(InferenceUnresolved):self.call(c)
        a=self.adapter();c=Connection(stream(),fail='slow')
        with self.assertRaises(InferenceUnresolved):self.call(c,a,timeout=.05)
        with self.assertRaises(RecoveryRequired):self.call(Connection(stream()),a)
        self.assertEqual(len(c.posts),1)
    def test_second_case_is_blocked_after_first_failure_or_unknown(self):
        from native_reasoning_live import allowed_case
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);(root/'case-off').mkdir()
            with self.assertRaises(ValueError):allowed_case(root,'on',False)
            (root/'case-off/first.json').write_text(json.dumps(dict(decision_schema_accepted=True,off_observation_consistent=True)))
            self.assertEqual(allowed_case(root,'on',False),root/'case-on')
            (root/'case-off/failure.json').write_text('{}')
            with self.assertRaises(ValueError):allowed_case(root,'on',False)
            (root/'case-off/case.json').write_text('{}')
            with self.assertRaises(ValueError):allowed_case(root,'off',False)


def durable(root,run=None,c=None,reasoning='off',gate=None):
    from rea_orchestrator import EvidenceStore
    from rea_run_coordinator import RunCoordinator
    from rea_operations import OperationRegistry,Authority
    from rea_quality_routing import MeteredAdapter,register_routing_operations
    a=NativeReasoningExperiment(profile(),SERVER,reasoning=reasoning);registry=OperationRegistry();register_routing_operations(registry);s=EvidenceStore(root/'state.sqlite')
    co=RunCoordinator(root/'target',s,registry,Authority('fixture',{'local':{'operations':['routing.inference'],'privileges':['user']}}),run_id=run,
        configuration=dict(adapter=a.identity),window_seconds=30,budgets=dict(model_calls=1,tokens=65536))
    (root/'run-id').write_text(co.run_id)
    m=MeteredAdapter(a,co,dict(id='critic',provider='lmstudio',cost_per_call_micros=0),co.run_id+'/native',{},lambda *args:None)
    try:
        with patch('rea_native_reasoning_experiment.http.client.HTTPConnection',return_value=c or Connection(stream())):response=m.complete(MESSAGES,SCHEMA)
        if gate:gate()
        final=co.once('native-final',lambda:co.master.record('validator','accepted',response['value']))
        out=dict(run_id=co.run_id,evidence=s.read(co.run_id,co.master.digest),consumed=co.journal.run(co.run_id)['consumed'],final=final)
        co.close(completed=True);return out
    finally:co.close();s.close()


class RecoveryTests(unittest.TestCase):
    def test_completed_native_two_resumes_no_http_evidence_or_budget_change(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);(root/'target').write_bytes(b'owned fixture');first=durable(root)
            for _ in range(2):
                c=Connection(stream(),fail='connect');again=durable(root,first['run_id'],c)
                self.assertEqual(again,first);self.assertEqual(c.posts,[])
    def test_unknown_native_inference_cannot_repeat_on_resume(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);(root/'target').write_bytes(b'owned fixture')
            with self.assertRaises(InferenceUnresolved):durable(root,c=Connection(stream(),fail='response'))
            for _ in range(2):
                c=Connection(stream())
                with self.assertRaises(RecoveryRequired):durable(root,(root/'run-id').read_text(),c)
                self.assertEqual(c.posts,[])
    def test_resume_changed_reasoning_identity_refused_before_http(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);(root/'target').write_bytes(b'owned fixture');first=durable(root);c=Connection(stream())
            with self.assertRaises(RecoveryRequired):durable(root,first['run_id'],c,reasoning='on')
            self.assertEqual(c.posts,[])
    def crash(self,phase):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);(root/'target').write_bytes(b'owned fixture')
            def start(run,phase):return subprocess.Popen([sys.executable,'-B',__file__,'--worker',str(root),run,phase],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            child=start('-',phase)
            try:
                end=time.monotonic()+15
                while not (root/'ready').exists():
                    if child.poll() is not None:self.fail(child.communicate()[1].decode())
                    if time.monotonic()>end:self.fail('Native fixture crash gate timed out')
                    time.sleep(.02)
                child.kill();child.wait(timeout=5)
            finally:
                if child.poll() is None:child.kill();child.wait()
                child.stdout.close();child.stderr.close()
            previous=None
            for _ in range(2):
                p=start((root/'run-id').read_text(),'none');_,error=p.communicate(timeout=15);self.assertEqual(p.returncode,0,error.decode())
                self.assertEqual((root/'posts').read_text().splitlines(),['POST'])
                result=json.loads((root/'worker-result.json').read_text());self.assertEqual(result.get('blocked',False),phase=='inflight')
                if previous is not None:self.assertEqual(result,previous)
                previous=result
    def test_sigkill_inflight_native_fixture_no_resend(self):self.crash('inflight')
    def test_sigkill_after_native_receipt_fixture_reused(self):self.crash('receipt')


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
    try:out=durable(root,None if run=='-' else run,Observed(stream()),gate=hold if phase=='receipt' else None)
    except RecoveryRequired as exc:out=dict(blocked=True,reason=type(exc).__name__)
    (root/'worker-result.json').write_text(json.dumps(out))


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--worker':worker(Path(sys.argv[2]),sys.argv[3],sys.argv[4])
    else:unittest.main()
