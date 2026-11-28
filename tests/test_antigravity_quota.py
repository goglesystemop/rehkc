"""Offline tests of official Antigravity CLI 429 quota errors, MCP provenance and fallback."""
import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from rea_antigravity_adapter import (DEFAULT_BRIDGE,PREVIOUS_BRIDGE,LEGACY_BRIDGE,
    BRIDGE_SHA256,PREVIOUS_BRIDGE_SHA256,LEGACY_BRIDGE_SHA256,bridge_digest,
    mcp_call,AntigravityMcpAdapter)
from rea_cloud_adapter import CloudConsent
from rea_inference import InferenceUnresolved,ProviderRejected
from rea_role_models import classify_fallback_eligibility
from rea_model_capabilities import enrich_profile
from rea_model_adapter import LocalModelAdapter
from test_ordered_bench import OrderedBenchExecutionTests,_lm,_ol,_make_policy
from test_antigravity_mcp import MODEL,TARGET,envelope,SCHEMA_ONE

spec=importlib.util.spec_from_file_location('ankare_quota_bridge',DEFAULT_BRIDGE)
bridge=importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)

class AntigravityQuotaTests(unittest.TestCase):
    def test_old_bridges_unchanged_and_all_pins_trusted(self):
        for f,digest,context in ((LEGACY_BRIDGE,LEGACY_BRIDGE_SHA256,16384),
                                 (PREVIOUS_BRIDGE,PREVIOUS_BRIDGE_SHA256,32768),
                                 (DEFAULT_BRIDGE,BRIDGE_SHA256,32768)):
            self.assertEqual(bridge_digest(f),digest)
            a=AntigravityMcpAdapter(MODEL,CloudConsent(TARGET,True,False,True),
                bridge_path=f,expected_digest=digest,context=context)
            self.assertEqual(a.bridge_sha256,digest)

    def test_only_definite_terminal_quota_qualifies(self):
        cases=[
          (3,'HTTP 429 RESOURCE_EXHAUSTED Individual quota reached',True),
          (3,'429 RESOURCE_EXHAUSTED quota reached',True),
          (3,'HTTP 429 RESOURCE_EXHAUSTED',False),
          (3,'HTTP 429 connection timeout',False),
          (3,'Antigravity CLI failed (exit 3)',False),
          (0,'HTTP 429 RESOURCE_EXHAUSTED quota',False),
          (3,'HTTP 500 RESOURCE_EXHAUSTED quota',False)]
        for code,stderr,expected in cases:
            with self.subTest(stderr=stderr):
                proc=subprocess.CompletedProcess([],code,'',stderr)
                self.assertEqual(bridge._confirmed_quota_rejection(proc),expected)

    def test_bridge_sanitizes_terminal_quota_and_no_prompt_echo(self):
        with patch.object(bridge,'catalog',return_value={MODEL:'Claude'}), \
             patch.object(bridge.subprocess,'run',return_value=subprocess.CompletedProcess(
                 [],3,'','HTTP 429 RESOURCE_EXHAUSTED: Individual quota reached; resets in 2h38m')):
            with self.assertRaises(bridge.TerminalQuotaRejection) as raised:
                bridge.completion({'model':MODEL,'role':'critic','input':'PRIVATE_TEST_PROMPT'})
        detail=raised.exception.metadata
        self.assertEqual(detail['http_status'],429)
        self.assertEqual(detail['error_code'],'resource_exhausted')
        self.assertNotIn('PRIVATE_TEST_PROMPT',json.dumps(detail))
        self.assertNotIn('2h38m',json.dumps(detail))

    def _reply(self,body):
        init={'jsonrpc':'2.0','id':1,'result':{
            'protocolVersion':'2025-06-18','serverInfo':{'name':'ankare-antigravity-bridge'}}}
        err={'jsonrpc':'2.0','id':2,'result':{
            'content':[{'type':'text','text':body}],'isError':True}}
        return json.dumps(init)+chr(10)+json.dumps(err)+chr(10)

    def _quota(self,requested_model):
        return json.dumps(dict(schema='ankare.antigravity-terminal-error/1',
           category='provider_rejected',http_status=429,error_code='resource_exhausted',
           terminal_event='error',source='official_cli_terminal_exit',
           requested_model=requested_model))

    def test_real_jsonrpc_bridge_emits_exact_quota_envelope(self):
        import io
        entry={'jsonrpc':'2.0','id':2,'method':'tools/call','params':{
            'name':'antigravity_complete','arguments':{'model':MODEL,'role':'critic',
             'input':'No side effects allowed'}}}
        init={'jsonrpc':'2.0','id':1,'method':'initialize'}
        incoming=io.StringIO(json.dumps(init)+chr(10)+json.dumps(entry)+chr(10))
        outgoing=io.StringIO()
        with tempfile.TemporaryDirectory() as temp, \
             patch.object(bridge,'SANDBOX',Path(temp)), \
             patch.object(bridge,'catalog',return_value={MODEL:'Claude'}), \
             patch.object(bridge.subprocess,'run',return_value=subprocess.CompletedProcess(
               [],3,'','HTTP 429 RESOURCE_EXHAUSTED: Individual quota reached')), \
             patch('sys.stdin',incoming),patch('sys.stdout',outgoing):
            bridge.main()
        replies=[json.loads(x) for x in outgoing.getvalue().splitlines()]
        self.assertEqual(len(replies),2)
        self.assertTrue(replies[1]['result']['isError'])
        detail=json.loads(replies[1]['result']['content'][0]['text'])
        self.assertEqual(detail['error_code'],'resource_exhausted')
        self.assertEqual(detail['source'],'official_cli_terminal_exit')

    def test_mcp_quota_eligible_only_when_pinned_and_bound(self):
        for f,payload,expected in [
            (DEFAULT_BRIDGE,self._quota(MODEL),True),
            (PREVIOUS_BRIDGE,self._quota(MODEL),False),
            (DEFAULT_BRIDGE,self._quota('other-model'),False),
            (DEFAULT_BRIDGE,'Antigravity CLI failed (exit 3)',False)]:
            with self.subTest(bridge=f.name,payload=payload[:32]), \
                 patch('rea_antigravity_adapter.subprocess.Popen') as fake:
                obj=fake.return_value
                obj.returncode=0
                obj.communicate.return_value=(self._reply(payload),'')
                typ=ProviderRejected if expected else InferenceUnresolved
                with self.assertRaises(typ) as raised:
                    mcp_call(f,'antigravity_complete',{'model':MODEL,'role':'critic','input':'x'})
                self.assertEqual(classify_fallback_eligibility(raised.exception)[0],expected)
                fake.assert_called_once()

    def test_role_adapter_does_not_misclassify_terminal_rejection(self):
        a=AntigravityMcpAdapter(MODEL,CloudConsent(TARGET,True,False,True))
        q=ProviderRejected('Antigravity terminal quota 429',{'http_status':429,'error_code':'resource_exhausted'})
        with patch('rea_antigravity_adapter.list_models',return_value={MODEL:'Claude'}), \
             patch('rea_antigravity_adapter.mcp_call',side_effect=q) as fake:
            with self.assertRaises(ProviderRejected):
                a.complete(envelope(),SCHEMA_ONE)
            fake.assert_called_once()
        self.assertIsNone(a.unresolved)

    def test_operator_ordered_backup_after_cloud_quota(self):
        import test_ordered_bench as mod
        runner=OrderedBenchExecutionTests()
        ag=enrich_profile(dict(provider='antigravity',base=None,model=MODEL,context=32768,
                bridge_path=str(DEFAULT_BRIDGE.resolve()),bridge_sha256=BRIDGE_SHA256))
        lm,ol=_lm('local-primary'),_ol('backup-available')
        seen=[]
        def local_complete(adapter,messages,schema=None,**kw):
            role=json.loads(messages[-1]['content'])['role']
            if role=='critic':seen.append(('backup',adapter.model))
            return runner._ok(adapter,messages)
        def cloud_complete(adapter,messages,schema=None,**kw):
            seen.append(('cloud',adapter.model))
            raise ProviderRejected('Antigravity 429 terminal',{'http_status':429,'error_code':'resource_exhausted'})
        def policy(sha,mapping,*,bench=()):
            return _make_policy(sha,mapping,bench=bench,allow_cloud=True)
        with tempfile.TemporaryDirectory() as temp, \
             patch.object(mod,'_make_policy',side_effect=policy), \
             patch.object(AntigravityMcpAdapter,'complete',autospec=True,side_effect=cloud_complete):
            report,_,ida=runner._run_bench_scenario(Path(temp),
                {'planner':lm,'analyst':lm,'analyst-review':lm,'critic':ag},
                [ol],local_complete)
        self.assertEqual(report['durable_state'],'completed',report.get('reason'))
        self.assertEqual(ida.query.call_count,1)
        self.assertEqual(seen,[('cloud',MODEL),('backup','backup-available')])
        fb=[x for x in report['evidence'] if x['kind']=='role_explicit_fallback']
        self.assertEqual(len(fb),1)
        self.assertEqual(fb[0]['payload']['category'],'quota_exhausted')

if __name__=='__main__': unittest.main()
