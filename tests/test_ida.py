"""Mock contract tests; never presented as real Windows/IDA/model execution."""
from contextlib import contextmanager
import copy
import hashlib
import http.server
import json
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_mcp_http import StreamableMcp, McpError, McpToolError, SessionExpired
from rea_ida import IdaProvider, analysis_code, compare_static_findings, IDA_OPERATIONS
from rea_agent_tools import AgentTools, validate_action
from rea_llm_orchestration import LlmAnalysis, DECISION_SCHEMA, decision_schema
from rea_model_adapter import LocalModelAdapter, validate
from rea_orchestrator import Context, EvidenceStore, MasterOrchestrator
from ida_live_probe import evidence_proof, proof_passed

SHA = hashlib.sha256(b'known fixture').hexdigest()
DB = r'C:\fixtures\known.exe'


@contextmanager
def http_fixture(callback):
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        def do_POST(self):
            data=json.loads(self.rfile.read(int(self.headers.get('Content-Length',0))))
            callback(self,data)
        def do_DELETE(self):
            self.send_response(204); self.end_headers()
        def log_message(self,*args):pass
    server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
    thread=threading.Thread(target=lambda:server.serve_forever(poll_interval=.01),daemon=True);thread.start()
    try:yield f'http://127.0.0.1:{server.server_port}/mcp'
    finally:server.shutdown();server.server_close();thread.join()


def send(handler, value, status=200, content_type='application/json', headers=None):
    raw=value if isinstance(value,bytes) else json.dumps(value).encode()
    handler.send_response(status);handler.send_header('Content-Type',content_type)
    handler.send_header('Content-Length',str(len(raw)))
    for k,v in (headers or {}).items():handler.send_header(k,v)
    handler.end_headers();handler.wfile.write(raw);handler.wfile.flush()


class HttpTests(unittest.TestCase):
    def test_live_proof_accepts_real_transport_object_and_requires_critic_citation(self):
        evidence=[{'id':1,'kind':'tool_result','payload':{'action':{'operation':'ida_functions'}}}]
        for i,role in enumerate(('planner','analyst','critic'),2):
            evidence.append({'id':i,'kind':'agent_decision','agent':role,'payload':{'model':'fixture',
                'transport':{'provider':'fixture','transport':'/v1/chat/completions'},'decision':{'evidence_refs':[1]}}})
        proof=evidence_proof({'evidence':evidence},['ida_functions'],True)
        self.assertTrue(proof_passed(proof));self.assertIsInstance(proof['actual_transports'][0],dict)
        evidence[-1]['payload']['decision']['evidence_refs']=[]
        self.assertFalse(proof_passed(evidence_proof({'evidence':evidence},[],True)))

    def test_explicit_endpoint_and_verified_remote_policy(self):
        for url in ['http://evil.test/mcp','http://127.0.0.1@evil/mcp','file:///mcp',
                    'http://localhost/mcp?secret=x','https://localhost/mcp#fragment']:
            with self.assertRaises(ValueError):StreamableMcp(url)
        StreamableMcp('https://example.test/mcp',allow_remote=True)
        with self.assertRaises(ValueError):StreamableMcp('http://example.test/mcp',allow_remote=True)

    def test_initialize_session_headers_and_delete(self):
        seen=[]
        def cb(h,q):
            seen.append((q,h.headers.get('Mcp-Session-Id')))
            if q['method']=='initialize':
                send(h,{'jsonrpc':'2.0','id':q['id'],'result':{'protocolVersion':'2025-03-26','capabilities':{'tools':{}},'serverInfo':{'name':'ida','version':'test'}}},headers={'Mcp-Session-Id':'session-1'})
            elif 'id' not in q:send(h,b'',202)
            else:send(h,{'jsonrpc':'2.0','id':q['id'],'result':{'ok':True}})
        with http_fixture(cb) as url:
            c=StreamableMcp(url);c.initialize();self.assertEqual(c.call('tools/list'),{'ok':True});c.close()
        self.assertEqual([s for _,s in seen],[None,'session-1','session-1'])

    def test_sse_notifications_then_response_without_waiting_for_stream_close(self):
        def cb(h,q):
            if 'id' not in q:send(h,b'',202);return
            raw=(f': keepalive\r\ndata: {{"jsonrpc":"2.0","method":"notifications/message"}}\r\n\r\n'
                 f'data: {{"jsonrpc":"2.0",\r\ndata: "id":{q["id"]},"result":{{"ok":true}}}}\r\n\r\n').encode()
            h.send_response(200);h.send_header('Content-Type','text/event-stream');h.end_headers()
            h.wfile.write(raw);h.wfile.flush();time.sleep(.3)
        with http_fixture(cb) as url:
            started=time.monotonic();self.assertEqual(StreamableMcp(url).call('tools/list'),{'ok':True})
            self.assertLess(time.monotonic()-started,.2)

    def test_bad_json_id_envelope_and_oversize_fail_closed(self):
        for mode in ('json','id','boolid','error','oversize','type','duplicate'):
            def cb(h,q):
                if 'id' not in q:send(h,b'',202);return
                raw={'jsonrpc':'2.0','id':q['id'],'result':{}}
                if mode=='json':raw=b'not json'
                if mode=='id':raw['id']=99
                if mode=='boolid':raw['id']=True
                if mode=='error':raw['error']={'code':-1}
                if mode=='oversize':raw['result']='x'*2048
                if mode=='duplicate':raw=b'{"jsonrpc":"2.0","id":1,"result":{},"result":{}}'
                send(h,raw,content_type='text/html' if mode=='type' else 'application/json')
            with self.subTest(mode=mode),http_fixture(cb) as url:
                with self.assertRaises((ValueError,McpError)):StreamableMcp(url,max_bytes=1024).call('tools/list')

    def test_session_404_no_replay(self):
        calls=[]
        def cb(h,q):calls.append(q);send(h,b'',404)
        with http_fixture(cb) as url:
            c=StreamableMcp(url);c.session='expired';c.server={'name':'ida'}
            with self.assertRaises(SessionExpired):c.call('tools/list')
            self.assertIsNone(c.session)
        self.assertEqual(sum('id' in q for q in calls),1)

    def test_disconnect_no_replay(self):
        calls=[]
        def cb(h,q):
            calls.append(q)
            if 'id' not in q:send(h,b'',202);return
            h.connection.shutdown(socket.SHUT_RDWR);h.connection.close()
        with http_fixture(cb) as url:
            c=StreamableMcp(url)
            with self.assertRaises(Exception):c.call('tools/call')
            self.assertIs(c.last_cancel_confirmed,False)
        self.assertEqual(sum('id' in q for q in calls),1)

    def test_timeout_sends_cancel_and_monitor_is_joined(self):
        self._aborted(cancel=False)

    def test_cancellation_sends_cancel_and_monitor_is_joined(self):
        self._aborted(cancel=True)

    def _aborted(self,cancel):
        seen=[]
        def cb(h,q):
            seen.append(q)
            if 'id' not in q:send(h,b'',202);return
            h.send_response(200);h.send_header('Content-Type','application/json');h.end_headers();h.wfile.flush();time.sleep(.4)
        with http_fixture(cb) as url:
            c=StreamableMcp(url,timeout=.15);started=time.monotonic()
            def check():
                if cancel and time.monotonic()-started>.075:raise RuntimeError('test cancellation')
            with self.assertRaises((TimeoutError,RuntimeError)):c.call('tools/call',check=check)
            self.assertLess(time.monotonic()-started,.35)
        self.assertTrue(any(q['method']=='notifications/cancelled' for q in seen))
        self.assertFalse(any(t.name=='rea-ida-http-cancel' for t in threading.enumerate()))

    def test_redirect_is_not_followed(self):
        with http_fixture(lambda h,q:send(h,b'',302,headers={'Location':'http://evil.test'})) as url:
            with self.assertRaises(McpError):StreamableMcp(url).call('initialize')

    def test_tool_error_and_text_only_result(self):
        c=StreamableMcp('http://127.0.0.1:1/mcp')
        with patch.object(c,'call',return_value={'isError':True}),self.assertRaises(McpError):c.tool('execute_python',{})
        with patch.object(c,'call',return_value={'content':[{'type':'text','text':'{"ok":true}'}]}):self.assertEqual(c.tool('x',{}),{'ok':True})


class ProviderTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.p=IdaProvider('http://127.0.0.1:18737/mcp',{SHA:DB},Path(self.tmp.name)/'state')
        self.calls=[]
        self.p.client.initialize=lambda check: setattr(self.p.client,'server',{'name':'ida','version':'test'})
        self.p.client.call=lambda *a,**kw:{'tools':[{'name':name,'inputSchema':{'properties':dict.fromkeys(keys,{})}} for name,keys in
            {'open_database':['path','set_current'],'execute_python':['code','instance_id','timeout'],'list_databases':[],'reference':['query']}.items()]}
        self.p.client.tool=self.tool
        self.listing={'instances':[{'path':DB,'status':'current','instance_id':'fixture-db'}]}
        self.data={'identity':{'sha256':SHA,'path':DB},'functions':[{'address':'0x401000','end':'0x401020','name':'main'}],'returned':1,'truncated':False}

    def tool(self,name,args,check):
        self.calls.append((name,args));check()
        if name=='reference':return 'IDA Domain reference fixture'
        if name=='list_databases':return self.listing
        if name=='open_database':return {'instance_id':'new-db','recovery':'none'}
        if name=='execute_python':return {'result':copy.deepcopy(self.data),'stdout':'','stderr':''}
        if name=='close_database':return {'closed':True}
        raise AssertionError(name)

    def test_query_identity_provenance_no_global_current_no_save(self):
        r=self.p.query(SHA,'ida_functions')
        self.assertTrue(r['validation']['database_input_hash_matches']);self.assertEqual(r['database']['instance_id'],'fixture-db')
        self.assertEqual(len(r['provenance']['template_sha256']),64)
        args=next(args for name,args in self.calls if name=='execute_python')
        self.assertEqual(args['instance_id'],'fixture-db');self.assertIn('db.sha256',args['code'])
        self.assertFalse(any(name in ('open_database','save_database','close_database') for name,_ in self.calls))

    def test_unmapped_target_before_network(self):
        with self.assertRaises(ValueError):self.p.query('0'*64,'ida_functions')
        self.assertFalse(self.calls)

    def test_arbitrary_code_and_database_from_model_rejected(self):
        for action in ({'operation':'execute_python','procedure':'print(1)'}, {'operation':'ida_functions','procedure':'main'},
                       {'operation':'ida_pseudocode','procedure':'__import__("os")'},
                       {'operation':'ida_pseudocode','procedure':'main','database':'C:\\evil'}):
            with self.assertRaises(ValueError):validate_action(action)

    def test_ambiguous_database_refused(self):
        self.listing['instances']*=2
        with self.assertRaises(McpError):self.p.query(SHA,'ida_functions')
        self.assertFalse(any(n=='execute_python' for n,_ in self.calls))

    def test_missing_database_not_automatically_opened(self):
        self.listing={'instances':[]}
        with self.assertRaises(McpError):self.p.query(SHA,'ida_functions')
        self.assertFalse(any(n=='open_database' for n,_ in self.calls))

    def test_explicit_open_pins_instance_and_releases_only_owned(self):
        self.p.allow_open=True;self.listing={'instances':[]};self.p.client.close=lambda:None
        self.p.query(SHA,'ida_functions');self.p.close()
        args=next(a for n,a in self.calls if n=='open_database')
        self.assertIs(args['set_current'],False);self.assertIs(args['gui'],False)
        self.assertEqual(next(a for n,a in self.calls if n=='close_database'),{'instance_id':'new-db'})

    def test_borrowed_current_database_never_closed(self):
        self.p.client.close=lambda:None;self.p.query(SHA,'ida_functions');self.p.close()
        self.assertFalse(any(n=='close_database' for n,_ in self.calls))

    def test_mismatched_hash_or_path_rejected(self):
        for field,value in [('sha256','0'*64),('path',r'C:\other.exe')]:
            self.data['identity']={'sha256':SHA,'path':DB};self.data['identity'][field]=value
            with self.assertRaises(McpError):self.p.query(SHA,'ida_functions')

    def test_malformed_data_is_not_evidence(self):
        for bad in [dict(self.data,returned=2),dict(self.data,truncated='no'),dict(self.data,functions=[{'address':'shell'}])]:
            self.data=bad
            with self.assertRaises(McpError):self.p.query(SHA,'ida_functions')

    def test_disconnect_leaves_durable_quarantine(self):
        original=self.tool
        def dropped(n,a,c):
            if n=='execute_python':raise ConnectionResetError('test drop')
            return original(n,a,c)
        self.p.client.tool=dropped
        with self.assertRaises(ConnectionResetError):self.p.query(SHA,'ida_functions')
        self.assertTrue(self.p.dirty.exists());self.p.client.tool=original
        with self.assertRaises(McpError):self.p.query(SHA,'ida_functions')

    def test_final_api_error_can_replan_but_remote_timeout_stays_quarantined(self):
        original=self.tool
        for reason,uncertain in [('Function not found',False),('Execution timeout',True)]:
            def failed(n,a,c):
                if n=='execute_python':raise McpToolError(reason)
                return original(n,a,c)
            self.p.client.tool=failed
            with self.assertRaises(McpToolError):self.p.query(SHA,'ida_functions')
            self.assertEqual(self.p.dirty.exists(),uncertain)

    def test_concurrent_providers_serialize_same_endpoint(self):
        peer=IdaProvider('http://localhost:18737/mcp',{SHA:DB},self.p.state)
        entered=threading.Event();released=threading.Event()
        def work():
            with peer.lease(lambda:None):entered.set();released.wait(1)
        thread=threading.Thread(target=work);thread.start();self.assertTrue(entered.wait(1))
        self.p.client.timeout=.1
        try:
            with self.assertRaises(TimeoutError):self.p.query(SHA,'ida_functions')
        finally:released.set();thread.join()
        self.assertFalse(self.calls)

    def test_templates_use_function_objects_and_bound_output(self):
        func=SimpleNamespace(start_ea=0x401000,end_ea=0x401020)
        def check_func(value):self.assertIs(value,func);return 'fixture'
        functions=SimpleNamespace(get_all=lambda:iter([func]),get_at=lambda addr:func,get_name=check_func,
            get_disassembly=lambda f:[check_func(f)],get_pseudocode=check_func)
        xref=SimpleNamespace(from_ea=0x401000,to_ea=0x402000,type=SimpleNamespace(name='CALL_NEAR'))
        db=SimpleNamespace(sha256=SHA,path=DB,functions=functions,xrefs=SimpleNamespace(to_ea=lambda addr:iter([xref]),from_ea=lambda addr:iter([xref])))
        for op in IDA_OPERATIONS:
            scope={};exec(analysis_code(op,'' if op=='ida_functions' else '0x401000',SHA),scope)
            r=scope['run'](db);self.assertIs(r['truncated'],False)
        db.sha256='0'*64
        with self.assertRaises(ValueError):scope['run'](db)

    def test_schema_opt_in_and_default_static_unchanged(self):
        d={'rationale':'fixture','evidence_refs':[1],'hypotheses':[],'actions':[{'operation':'ida_functions','procedure':''}],'assessment':'insufficient'}
        with self.assertRaises(ValueError):validate(d,DECISION_SCHEMA)
        validate(d,decision_schema(ida=True))
        d['actions'][0]['procedure']='main'
        with self.assertRaises(ValueError):validate(d,decision_schema(ida=True))

    def test_permissions_must_be_booleans(self):
        with self.assertRaises(ValueError):IdaProvider('http://localhost:18737/mcp',{SHA:DB},self.p.state,allow_open='false')

    def test_new_session_refreshes_contract_and_reference(self):
        self.p.query(SHA,'ida_functions')
        self.assertEqual(sum(n=='reference' for n,_ in self.calls),1)
        self.p.client.generation+=1
        self.p.query(SHA,'ida_functions')
        self.assertEqual(sum(n=='reference' for n,_ in self.calls),2)

    def test_close_reports_uncertain_without_masking_run_failure(self):
        self.p._mark_uncertain();self.p.client.close=lambda: (_ for _ in ()).throw(ConnectionError('test offline'))
        self.assertFalse(self.p.close());self.assertTrue(self.p.dirty.exists())

    def test_sqlite_provenance_and_parent_decision(self):
        target=Path(self.tmp.name)/'fixture';target.write_bytes(b'known fixture');store=EvidenceStore(Path(self.tmp.name)/'evidence')
        try:
            m=MasterOrchestrator(target,store);ctx=Context(m,'analysis');ctx.decision_evidence=m.record('planner','agent_decision',{})
            r=self.p.execute(ctx,{'operation':'ida_functions','procedure':''});rows=ctx.evidence('static_provider_observation')
            self.assertEqual(rows[0]['parents'],[ctx.decision_evidence]);self.assertEqual(r['evidence_ref'],rows[0]['id'])
        finally:store.close()

    def test_full_loop_mock_decisions_real_scheduler_sqlite(self):
        target=Path(self.tmp.name)/'fixture';target.write_bytes(b'known fixture');store=EvidenceStore(Path(self.tmp.name)/'evidence')
        model=LocalModelAdapter('ollama','http://127.0.0.1','mock-model')
        def complete(messages,schema,**kw):
            inp=json.loads(messages[-1]['content']);role=inp['role'];refs=[e['id'] for e in inp['evidence']]
            if role=='critic':
                # Parallel evidence and a comparison may change the tail order.
                # The simulated critic explicitly cites a tool result it saw.
                results=[e['id'] for e in inp['evidence'] if e['kind']=='tool_result']
                self.assertTrue(results)
                refs=list(dict.fromkeys([*refs[-1:],results[-1]]))
            d={'rationale':'mock contract decision','evidence_refs':refs[-2:],'hypotheses':[],
               'actions':[{'operation':'ida_functions','procedure':''}] if role in ('planner','analyst') else [],'assessment':'sufficient' if role=='critic' else 'insufficient'}
            return {'value':d,'model':'mock-model','transport':{'provider':'mock'},'usage':{}}
        try:
            tools=AgentTools(None,ida_provider=self.p);m=MasterOrchestrator(target,store)
            with patch.object(model,'complete',side_effect=complete):r=LlmAnalysis(m,model,tools,'inspect fixture',rounds=1).run()
            self.assertEqual(r['model_failures'],0)
            self.assertTrue(any(e['kind']=='static_provider_observation' for e in r['evidence']))
            critic=next(e for e in r['evidence'] if e['kind']=='agent_decision' and e['agent']=='critic')
            referenced={e['id']:e['kind'] for e in r['evidence']}
            self.assertIn('tool_result',[referenced[i] for i in critic['payload']['decision']['evidence_refs']])
        finally:store.close()

    def test_same_address_comparison_is_cited_not_equivalence(self):
        target=Path(self.tmp.name)/'fixture';target.write_bytes(b'known fixture');store=EvidenceStore(Path(self.tmp.name)/'evidence')
        try:
            m=MasterOrchestrator(target,store);ctx=Context(m,'validation')
            for engine,op,addr in [('ida','ida_pseudocode','0x00401000'),('ghidra','ghidra_decompile','0x401000'),('ghidra','ghidra_decompile','0x402000')]:
                ctx.publish('tool_result',{'action':{'operation':op,'procedure':addr},'result':{'engine':engine,'address':addr}})
            compare_static_findings(ctx);r=ctx.evidence('static_engine_comparison')[0]
            self.assertEqual(len(r['payload']['pairs']),1);self.assertFalse(r['payload']['functional_equivalence_verified']);self.assertEqual(len(r['parents']),2)
        finally:store.close()


if __name__=='__main__':unittest.main()
