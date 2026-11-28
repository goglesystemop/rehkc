"""Policy/adapter regression tests. Real inference is a separate opt-in live probe."""
import json
import http.server
import threading
import time
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_model_adapter import LocalModelAdapter, validate, object_schema
from rea_agent_tools import validate_action, AgentTools
from rea_llm_orchestration import DECISION_SCHEMA, LlmAnalysis
from rea_orchestrator import MasterOrchestrator, EvidenceStore


def decision(**kw):
    return dict(rationale='test explanation',evidence_refs=[1],hypotheses=[],actions=[],assessment='insufficient',**kw)


class ModelTests(unittest.TestCase):
    def test_schema_rejects_extra_fields_and_wrong_types(self):
        d=decision();validate(d,DECISION_SCHEMA)
        for bad in [dict(d,shell='id'),dict(d,evidence_refs=[True]),dict(d,actions=[{'operation':'shell','procedure':'id'}]),dict(d,rationale='x'*1201)]:
            with self.assertRaises(ValueError):validate(bad,DECISION_SCHEMA)

    def test_only_local_explicit_origins(self):
        for base in ['http://example.com','http://localhost','http://127.0.0.1@evil.test','https://127.0.0.1','http://127.0.0.1/a','http://127.0.0.1?x=1']:
            with self.assertRaises(ValueError):LocalModelAdapter('ollama',base,'test')
        with self.assertRaises(ValueError):LocalModelAdapter('chatgpt','http://127.0.0.1','test')

    def test_no_generated_command_or_path(self):
        for proc in ['main;!id','$(id)','main\nid','../../file','-x','main | sh']:
            with self.assertRaises(ValueError):validate_action({'operation':'radare_disassemble','procedure':proc})
        validate_action({'operation':'radare_disassemble','procedure':'0x401000'})
        with self.assertRaises(ValueError):validate_action({'operation':'functions','procedure':'main'})

    def test_ollama_and_lmstudio_adapter_contract(self):
        schema=object_schema({'ok':{'type':'boolean'}})
        for provider in ('ollama','lmstudio'):
            adapter=LocalModelAdapter(provider,'http://127.0.0.1','test',max_calls=1)
            response={'model':'actual','message':{'content':'{"ok":true}'},'done_reason':'stop'} if provider=='ollama' else {'model':'actual','choices':[{'message':{'content':'{"ok":true}'},'finish_reason':'stop'}]}
            with patch.object(adapter,'request',return_value=response) as request:
                r=adapter.complete([{'role':'user','content':'test'}],schema)
                self.assertEqual(r['model'],'actual');self.assertEqual(r['value'],{'ok':True})
                self.assertIn('format' if provider=='ollama' else 'response_format',request.call_args.args[1])
                with self.assertRaises(ValueError):adapter.complete([],schema)

    def test_truncated_or_invalid_output_never_accepted(self):
        adapter=LocalModelAdapter('ollama','http://127.0.0.1','test')
        for response in [{'message':{'content':'{}'},'done_reason':'length'}, {'message':{'content':'not json'}}]:
            with patch.object(adapter,'request',return_value=response),self.assertRaises(ValueError):
                adapter.complete([],object_schema({'ok':{'type':'boolean'}}))

    def test_active_http_response_cancelled_without_waiting_for_server(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers['Content-Length']))
                self.send_response(200);self.end_headers();self.wfile.flush()
                time.sleep(1)
            def log_message(self,*args):pass
        server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
        thread=threading.Thread(target=lambda:server.serve_forever(poll_interval=.02),daemon=True)
        thread.start()
        adapter=LocalModelAdapter('ollama',f'http://127.0.0.1:{server.server_port}','test')
        started=time.monotonic()
        def check():
            if time.monotonic()-started>.1:raise RuntimeError('cancelled test')
        try:
            with self.assertRaises(Exception):adapter.request('/api/chat',{},check=check,timeout=5)
            self.assertLess(time.monotonic()-started,.8)
            self.assertFalse(any(t.name=='rea-model-cancel' for t in threading.enumerate()))
        finally:server.shutdown();server.server_close();thread.join()

    def test_schema_forbids_empty_native_procedures(self):
        d=decision();d['actions']=[{'operation':'ghidra_decompile','procedure':''}]
        with self.assertRaises(ValueError):validate(d,DECISION_SCHEMA)
        d['actions']=[{'operation':'functions','procedure':''}]
        validate(d,DECISION_SCHEMA)

    def test_native_failure_does_not_silently_invoke_registered_fallback(self):
        from types import SimpleNamespace
        from rea_mcp import SelectedTargetTools
        with tempfile.TemporaryDirectory() as t:
            target=Path(t)/'known';target.write_bytes(b'known bytes')
            error={'isError':True,'structuredContent':{'ok':False,'error':'missing procedure'}}
            client=SimpleNamespace(binary='never-launched',deadline=time.monotonic()+20,
                stopped=threading.Event(),ghidra_initial_timeout=10,check=lambda deadline:None,
                call=lambda method,params,**kw: {'structuredContent':{'ok':True}} if params['name']=='open_binary' else error)
            inventory={'open_binary':{'inputSchema':{'properties':{'provider_id':{}}}},'procedure_pseudo_code':{}}
            with patch('rea_mcp.engine_identity',side_effect=AssertionError('No cache lookup')), \
                 patch('rea_analysis.StaticAnalysis.fallback',side_effect=AssertionError('No fallback')):
                router=SelectedTargetTools(client,target,inventory,lambda event:None,enable_cache=False)
                self.assertIs(router.execute('procedure_pseudo_code',{'procedure':'transform'}),error)

    def test_prompt_budget_before_transport(self):
        a=LocalModelAdapter('ollama','http://127.0.0.1','test')
        with patch.object(a,'request') as request,self.assertRaises(ValueError):
            a.complete([{'role':'user','content':'x'*30000}],DECISION_SCHEMA)
        request.assert_not_called()

    def test_model_outage_keeps_deterministic_evidence(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t);target=p/'fixture';target.write_bytes(b'\x7fELF'+b'\0'*60+b'known sample')
            store=EvidenceStore(p/'state')
            try:
                m=MasterOrchestrator(target,store)
                a=LocalModelAdapter('ollama','http://127.0.0.1','test')
                with patch.object(a,'complete',side_effect=ConnectionError('offline')):
                    result=LlmAnalysis(m,a,None,'inspect fixture').run()
                self.assertEqual(result['model_failures'],1)
                self.assertTrue(any(e['kind']=='validation' for e in result['evidence']))
                self.assertFalse(any(e['kind']=='tool_result' for e in result['evidence']))
                self.assertEqual(result['status'],'partial')
            finally:store.close()

    def test_fabricated_citations_reject_decision(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t);target=p/'fixture';target.write_bytes(b'known sample')
            store=EvidenceStore(p/'state')
            try:
                m=MasterOrchestrator(target,store);m.record('headers','header_observation',{})
                a=LocalModelAdapter('ollama','http://127.0.0.1','test')
                d=decision();d['evidence_refs']=[999]
                with patch.object(a,'complete',return_value={'value':d}):
                    value,_=LlmAnalysis(m,a,None,'inspect').decide('planner','plan')
                self.assertIsNone(value)
                self.assertFalse(store.read(m.run_id,m.digest,'agent_decision'))
            finally:store.close()

    def test_planner_cancellation_is_durable(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t);target=p/'fixture';target.write_bytes(b'\x7fELF'+b'\0'*60+b'known sample')
            store=EvidenceStore(p/'state')
            try:
                m=MasterOrchestrator(target,store)
                a=LocalModelAdapter('ollama','http://127.0.0.1','test')
                def cancel(*args,**kwargs):
                    m.stop.set();kwargs['check']()
                with patch.object(a,'complete',side_effect=cancel):
                    result=LlmAnalysis(m,a,None,'inspect').run()
                self.assertEqual(result['status'],'aborted')
                self.assertTrue(any(e['kind']=='llm_run_aborted' for e in result['evidence']))
            finally:store.close()

    def test_identical_actions_are_not_repeated(self):
        loop=LlmAnalysis(None,None,None,'inspect')
        action={'operation':'functions','procedure':''}
        self.assertIsNotNone(loop.tool_task(action,1,0))
        self.assertIsNone(loop.tool_task(action,2,1))


if __name__=='__main__':unittest.main()
