"""OAuth consent, bounded queueing and context guard regression tests."""
from concurrent.futures import ThreadPoolExecutor
import json
import http.client
import http.server
from pathlib import Path
import sys
import threading
import time
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_cloud_adapter import CloudConsent,ChatGPTModelAdapter,HybridModelAdapter
from rea_model_adapter import LocalModelAdapter,object_schema
from rea_llm_orchestration import POLICY

from cloud_fixtures import Store,completed

SCHEMA=object_schema({'ok':{'type':'boolean'}})


def envelope(digest='a'*64):
    return [{'role':'system','content':POLICY},{'role':'user','content':json.dumps({
        'target_sha256':digest,'goal':'inspect known fixture','role':'planner','instruction':'plan',
        'evidence':[{'id':1,'agent':'static','kind':'tool_result','data_excerpt':'PRIVATE_CODE /home/private','truncated':False}],
        'already_attempted':[['functions','']]})}]


class CompletionTests(unittest.TestCase):
    def test_metadata_consent_withholds_excerpts(self):
        projected=CloudConsent('a'*64,allow_goal=True).project(envelope())
        self.assertNotIn('PRIVATE_CODE',json.dumps(projected))
        self.assertNotIn('/home/private',json.dumps(projected))
        self.assertEqual(json.loads(projected[1]['content'])['evidence'][0]['id'],1)

    def test_cloud_requires_goal_consent_and_target_match(self):
        for policy,msgs in [(CloudConsent('a'*64),envelope()),
                            (CloudConsent('b'*64,True,True),envelope())]:
            with self.assertRaises(ValueError):policy.project(msgs)
        with self.assertRaises(ValueError):CloudConsent('a'*64,True).project([{'role':'user','content':'raw text'}])

    def test_explicit_excerpt_policy(self):
        self.assertIn('PRIVATE_CODE',json.dumps(CloudConsent('a'*64,True,True).project(envelope())))

    def test_local_success_does_not_call_cloud(self):
        local=LocalModelAdapter('ollama','http://127.0.0.1:18001','test')
        cloud=ChatGPTModelAdapter('test',CloudConsent('a'*64,True),store=Store())
        with patch.object(local,'complete',return_value={'value':{'ok':True}}),patch.object(cloud,'complete') as remote:
            result=HybridModelAdapter(local,cloud).complete(envelope(),SCHEMA)
        remote.assert_not_called();self.assertEqual(result['routing']['selected'],'local')

    def test_cancelled_local_failure_cannot_send_cloud(self):
        local=LocalModelAdapter('ollama','http://127.0.0.1:18002','test')
        cloud=ChatGPTModelAdapter('test',CloudConsent('a'*64,True),store=Store())
        def stop():raise RuntimeError('cancelled')
        with patch.object(local,'complete',side_effect=TimeoutError('local')),patch.object(cloud,'complete') as remote:
            with self.assertRaises(RuntimeError):HybridModelAdapter(local,cloud).complete(envelope(),SCHEMA,check=stop)
        remote.assert_not_called()

    def test_cloud_uses_existing_transport_and_one_validated_submission(self):
        cloud=ChatGPTModelAdapter('test',CloudConsent('a'*64,True),store=Store(),max_calls=1)
        from rea_chatgpt import ResponsesTransport
        def round(request,messages,tools,require_tools=False):
            self.assertTrue(require_tools)
            self.assertNotIn('PRIVATE_CODE',json.dumps(messages))
            completed(request,'test')
            request.capture_response_metadata({'usage':{'input_tokens':10,'output_tokens':4}})
            return '',[{'function':{'name':'submit_decision','arguments':'{"ok":true}'}}]
        with patch.object(ResponsesTransport,'model_round',round):
            result=cloud.complete(envelope(),SCHEMA)
            self.assertEqual(result['value'],{'ok':True})
            self.assertEqual(result['usage']['output_tokens'],4)
            with self.assertRaises(ValueError):cloud.complete(envelope(),SCHEMA)

    def test_unexpected_cloud_tool_never_executed(self):
        cloud=ChatGPTModelAdapter('test',CloudConsent('a'*64,True),store=Store())
        from rea_chatgpt import ResponsesTransport
        from rea_inference import ProviderRejected
        def unexpected(request,*args,**kwargs):
            completed(request,'test')
            return '',[{'function':{'name':'shell','arguments':'{}'}}]
        with patch.object(ResponsesTransport,'model_round',unexpected):
            with self.assertRaisesRegex(ProviderRejected,'one decision submission'):cloud.complete(envelope(),SCHEMA)

    def test_shared_ollama_origin_serializes_distinct_adapters(self):
        adapters=[LocalModelAdapter('ollama',base,name) for base,name in
                  [('http://127.0.0.1:18003','a'),('http://127.0.0.1:18003/','b')]]
        active=0;peak=0;lock=threading.Lock()
        def request(*args,**kwargs):
            nonlocal active,peak
            with lock:active+=1;peak=max(peak,active)
            time.sleep(.06)
            with lock:active-=1
            return {'message':{'content':'{"ok":true}'},'done_reason':'stop','eval_count':4}
        with patch.object(adapters[0],'request',side_effect=request),patch.object(adapters[1],'request',side_effect=request):
            with ThreadPoolExecutor(2) as pool:
                results=list(pool.map(lambda a:a.complete([],SCHEMA),adapters))
        self.assertEqual(peak,1);self.assertTrue(any(r['queue_seconds']>.03 for r in results))

    def test_queue_cancellation_has_no_network_or_call_reservation(self):
        a=LocalModelAdapter('ollama','http://127.0.0.1:18004','test');a.gate.acquire()
        try:
            def check():raise RuntimeError('cancelled')
            with patch.object(a,'request') as request,self.assertRaises(RuntimeError):a.complete([],SCHEMA,check=check)
            request.assert_not_called();self.assertEqual(a.calls,0)
        finally:a.gate.release()

    def test_queue_deadline_is_named(self):
        a=LocalModelAdapter('ollama','http://127.0.0.1:18005','test');a.gate.acquire()
        try:
            with self.assertRaisesRegex(TimeoutError,'queue deadline'):a.complete([],SCHEMA,timeout=.05)
        finally:a.gate.release()

    def test_actual_dropped_http_response_retried_once(self):
        seen=[]
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers['Content-Length']));seen.append(1)
                if len(seen)==1:
                    self.close_connection=True;return
                raw=json.dumps({'message':{'content':'{"ok":true}'},'done_reason':'stop'}).encode()
                self.send_response(200);self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
            def log_message(self,*args):pass
        server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
        worker=threading.Thread(target=lambda:server.serve_forever(poll_interval=.02),daemon=True);worker.start()
        try:
            a=LocalModelAdapter('ollama',f'http://127.0.0.1:{server.server_port}','test')
            result=a.complete([],SCHEMA)
            self.assertEqual(result['value'],{'ok':True});self.assertEqual(result['transport_retries'],1)
            self.assertEqual(a.calls,2);self.assertEqual(len(seen),2)
        finally:server.shutdown();server.server_close();worker.join()

    def test_disconnect_retry_respects_call_budget(self):
        a=LocalModelAdapter('ollama','http://127.0.0.1:18007','test',max_calls=1)
        with patch.object(a,'request',side_effect=http.client.RemoteDisconnected('closed')) as request:
            with self.assertRaisesRegex(ValueError,'retry call budget'):a.complete([],SCHEMA)
            self.assertEqual(request.call_count,1)

    def test_input_boundaries_exact_and_overflow_for_supported_profiles(self):
        for context in (4096,8192,16384):
            a=LocalModelAdapter('ollama','http://127.0.0.1:18006','test',context=context,output_tokens=128)
            messages=[{'role':'user','content':''}]
            used=len(json.dumps(messages).encode())+len(json.dumps(SCHEMA).encode())
            messages[0]['content']='x'*(context-128-256-used)
            with patch.object(a,'request',return_value={'message':{'content':'{"ok":true}'},'done_reason':'stop'}) as req:
                a.complete(messages,SCHEMA);self.assertEqual(req.call_count,1)
                messages[0]['content']+='x'
                with self.assertRaises(ValueError):a.complete(messages,SCHEMA)
                self.assertEqual(req.call_count,1)


if __name__=='__main__':unittest.main()
