"""No model calls: scripted SDK packets, real local SIGKILL and SDK serializer."""
import copy,json,os,subprocess,sys,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from rea_sdk_reasoning_experiment import SDKReasoningExperiment,artifact_hash,check_prediction
from rea_inference import InferenceUnresolved,InferenceNotSent
from rea_inference_receipts import NegativeInference
from rea_task_store import RecoveryRequired
from rea_usage_measurement import reasoning_measurement,sdk_usage
from test_model_capabilities import profile
from test_native_roles import value
from native_phase4_live import role_schema
from sdk_combined_live import run_case


def fixture(root):
    root=Path(root);target=root/'owned.elf';target.write_bytes(b'Known fixture, not executed')
    sdk=root/'index.cjs';sdk.write_text('// never executed fixture')
    p=profile();info=dict(identifier=p['model'],modelKey='model-key',instanceReference='specific-instance',
        contextLength=16384,quantization=dict(name='Q4_K_M',bits=4),path='owned/model.gguf')
    pin=dict(target=str(target),digest=artifact_hash(target),source=[dict(fact='Known ELF result'),dict(fact='Independent verdict')],
        profile=p,sdk_entry=str(sdk),sdk_origin='ws://127.0.0.1:1234',sdk_inventory=dict(type='inventory',
        sdk=dict(version='2.0.0',entry_sha256=artifact_hash(sdk),package_sha256='b'*64),snapshot=dict(info=info,load={},prediction={})),
        bridge_sha256=artifact_hash(Path(__file__).resolve().parents[1]/'app/rea_sdk_bridge.cjs'),server=dict(version='fixture',artifacts={}),
        limits=dict(local=1,cloud=0,native_dispatch=0,retry=0,repair=0,max_output_tokens=4096,reasoningBudget=1024))
    (root/'experiment.json').write_text(json.dumps(pin));return pin


def config(schema):
    vals={'llm.prediction.reasoning.enableThinking':True,'llm.prediction.reasoning.budgetTokens':{'checked':True,'value':1024},
        'llm.prediction.maxPredictedTokens':{'checked':True,'value':4096},'llm.prediction.structured':{'type':'json','jsonSchema':schema},
        'llm.prediction.tools':{'type':'none'},'llm.prediction.toolChoice':{'type':'generic','mode':'none'}}
    return dict(fields=[dict(key=k,value=v) for k,v in vals.items()])


def packets(pin,mode='ok',schema=None):
    schema=schema or role_schema(); v=value()
    if mode=='admission':v['claims'][0]['arguments']=[1]
    if mode=='refs':v['evidence_refs']=[1,2,999]
    if mode=='engine':v['actions']=[dict(operation='radare_decompile',procedure='transform')]
    text=json.dumps(v)
    if mode=='fenced':text='```json\n'+text+'\n```'
    if mode=='schema':text='{"other":true}'
    if mode=='nomessage':text=''
    inventory=pin['sdk_inventory'];cfg=config(schema)
    events=[dict(type='ready',sdk=inventory['sdk'],snapshot=inventory['snapshot']),
        dict(type='issued',channel='predict',body=dict(modelSpecifier={'type':'instanceReference','instanceReference':'specific-instance'},
            predictionConfigStack=dict(layers=[dict(layerName='apiOverride',config=cfg)])))]
    frags=[dict(content='reasoning',tokensCount=4,reasoningType='reasoning',isStructural=False),
        dict(content=text,tokensCount=6,reasoningType='none',isStructural=False)]
    events.extend(dict(type='fragment',fragment=f) for f in frags)
    terminal=dict(type='terminal',content='reasoning'+text,reasoningContent='reasoning',nonReasoningContent=text,
        stats=dict(stopReason='eosFound',promptTokensCount=10,predictedTokensCount=10,totalTokensCount=20),
        modelInfo=copy.deepcopy(inventory['snapshot']['info']),predictionConfig=cfg,
        loadConfig=dict(fields=[dict(key='llm.load.contextLength',value=16384)]),roundIndex=0,dispatches=1)
    if mode=='wrong_instance':terminal['modelInfo']['instanceReference']='new-instance'
    if mode=='wrong_model':terminal['modelInfo']['modelKey']='new-model'
    if mode=='missing_usage':terminal['stats'].pop('predictedTokensCount')
    if mode=='bad_usage':terminal['stats']['totalTokensCount']=1
    if mode=='cutoff':terminal['stats']['stopReason']='maxPredictedTokensReached'
    if mode=='mismatch':terminal['nonReasoningContent']='foreign'
    if mode=='changed_config':terminal['predictionConfig']=copy.deepcopy(cfg);terminal['predictionConfig']['fields'][0]['value']=False
    if mode=='unknown':return events[:2]
    if mode=='not_sent':return [dict(type='error',sent=False,message='fixture pre-dispatch failure')]
    events.append(terminal)
    if mode=='after_terminal':events.append(dict(type='fragment',fragment=frags[0]))
    return events


class Tests(unittest.TestCase):
    def direct(self,mode='ok'):
        with tempfile.TemporaryDirectory() as d:
            pin=fixture(Path(d));a=SDKReasoningExperiment(pin)
            with patch('rea_sdk_reasoning_experiment.bridge_events',return_value=iter(packets(pin,mode))):
                return a.complete([dict(role='system',content='real-role fixture'),dict(role='user',content='known evidence')],role_schema())
    def durable(self,mode):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);pin=fixture(root)
            with patch('rea_sdk_reasoning_experiment.bridge_events',return_value=iter(packets(pin,mode))) as b:first=run_case(root)
            self.assertEqual(b.call_count,1)
            for _ in range(2):
                with patch('rea_sdk_reasoning_experiment.bridge_events',side_effect=AssertionError('No SDK/network on replay')):
                    again=run_case(root,True)
                self.assertEqual(first,again)
            return first
    def test_positive_durable_and_two_offline_completed_resumes(self):
        r=self.durable('ok');self.assertEqual(r['status'],'decision_accepted');self.assertEqual(r['snapshot']['state'],'completed')
    def test_reasoning_estimate_not_exact_or_zero_and_not_double_counted(self):
        r=self.durable('ok');u=r['usage'];self.assertIsNone(u['actual_usage']['reasoning_tokens'])
        self.assertEqual(u['actual_usage']['total_tokens'],20);self.assertEqual(u['actual_usage']['output_tokens'],10)
        self.assertEqual(u['measurements'][0]['measurement']['reasoning']['value'],4)
        self.assertEqual(r['snapshot']['consumed']['model_calls'],1);self.assertEqual(r['snapshot']['consumed']['tokens'],20480)
    def test_fenced_whole_message_rejected_and_negative_receipt_replayed(self):self.assertEqual(self.durable('fenced')['status'],'terminal_rejected')
    def test_schema_rejection_negative(self):self.assertEqual(self.durable('schema')['status'],'terminal_rejected')
    def test_no_final_message_negative(self):self.assertEqual(self.durable('nomessage')['status'],'terminal_rejected')
    def test_cutoff_terminal_preserves_usage_without_success(self):self.assertEqual(self.durable('cutoff')['status'],'terminal_rejected')
    def test_wrong_input_rejected_by_existing_admission(self):self.assertEqual(self.durable('admission')['status'],'terminal_rejected')
    def test_foreign_evidence_rejected(self):self.assertEqual(self.durable('refs')['status'],'terminal_rejected')
    def test_unauthorized_engine_rejected(self):self.assertEqual(self.durable('engine')['status'],'terminal_rejected')
    def test_missing_usage_unknown_never_resent(self):self.assertEqual(self.durable('missing_usage')['status'],'unknown')
    def test_contradictory_usage_unknown(self):self.assertEqual(self.durable('bad_usage')['status'],'unknown')
    def test_missing_terminal_unknown(self):self.assertEqual(self.durable('unknown')['status'],'unknown')
    def test_wrong_instance_unknown(self):self.assertEqual(self.durable('wrong_instance')['status'],'unknown')
    def test_wrong_model_unknown(self):self.assertEqual(self.durable('wrong_model')['status'],'unknown')
    def test_changed_effective_reasoning_config_unknown(self):self.assertEqual(self.durable('changed_config')['status'],'unknown')
    def test_stream_terminal_mismatch_unknown(self):self.assertEqual(self.durable('mismatch')['status'],'unknown')
    def test_post_terminal_packet_unknown(self):self.assertEqual(self.durable('after_terminal')['status'],'unknown')
    def test_proven_pre_dispatch_failure_not_sent(self):self.assertEqual(self.durable('not_sent')['status'],'not_sent')
    def test_missing_reasoning_measurement_remains_unavailable(self):
        u,m=sdk_usage(dict(promptTokensCount=1,predictedTokensCount=2,totalTokensCount=3),[])
        self.assertIsNone(u['output_tokens_details']['reasoning_tokens']);self.assertEqual(m['reasoning']['state'],'unavailable')
    def test_approximate_zero_not_promoted_to_exact(self):
        u,m=sdk_usage(dict(promptTokensCount=1,predictedTokensCount=2,totalTokensCount=3),[dict(reasoningType='none',tokensCount=2)])
        self.assertEqual(m['reasoning']['value'],0);self.assertIsNone(reasoning_measurement(dict(usage=u,usage_measurement=m))[0])
    def test_false_exact_measurement_refused(self):
        u,m=sdk_usage(dict(promptTokensCount=1,predictedTokensCount=2,totalTokensCount=3),[])
        u['output_tokens_details']['reasoning_tokens']=0
        with self.assertRaises(InferenceUnresolved):reasoning_measurement(dict(usage=u,usage_measurement=m))
    def test_serialization_pins_full_schema_and_all_options(self):
        with tempfile.TemporaryDirectory() as d:
            a=SDKReasoningExperiment(fixture(Path(d)));schema=role_schema();before=copy.deepcopy(schema)
            p=a.serialize([dict(role='system',content='policy'),dict(role='user',content='evidence')],schema)
            self.assertEqual(p['options']['structured']['jsonSchema'],schema);self.assertEqual(schema,before)
            self.assertEqual(p['options']['reasoningBudget'],1024);self.assertTrue(p['options']['enableThinking'])
            self.assertEqual(p['options']['rawTools'],dict(type='none'))
    def test_actual_installed_sdk_serialization_without_network(self):
        sdk=Path.home()/'.lmstudio/extensions/plugins/lmstudio/js-code-sandbox/node_modules/@lmstudio/sdk/dist/index.cjs'
        if not sdk.is_file():self.skipTest('Installed SDK 2 copy unavailable; no installation')
        script="""const {LMStudioClient}=require(process.argv[1]);const bridge=require(process.argv[2]);
const c=new LMStudioClient({baseUrl:'ws://127.0.0.1:1'});const m=c.llm.createDynamicHandleFromInstanceReference('fixture-only');
m.port.createChannel=(name,body)=>{console.log(JSON.stringify({name,body}));return {send(){},onError:{subscribeOnce(){}}}};
const fs=require('node:fs');m.respond([{role:'user',content:'fixture'}],bridge.options(JSON.parse(fs.readFileSync(0,'utf8'))));process.stdout.write('',()=>process.exit(0));"""
        p=subprocess.run(['node','-e',script,str(sdk),str(Path(__file__).resolve().parents[1]/'app/rea_sdk_bridge.cjs')],
            input=json.dumps(role_schema()),text=True,capture_output=True,timeout=15,check=True)
        body=json.loads(p.stdout);self.assertEqual(body['name'],'predict');check_prediction(body['body']['predictionConfigStack']['layers'][-1]['config'],role_schema())
    def test_identity_or_second_fresh_request_never_reissued(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);pin=fixture(root)
            with patch('rea_sdk_reasoning_experiment.bridge_events',return_value=iter(packets(pin))):run_case(root)
            with self.assertRaises(FileExistsError):run_case(root)
            pin['profile']['context']=4096;(root/'experiment.json').write_text(json.dumps(pin))
            with self.assertRaises((RecoveryRequired,ValueError)):run_case(root,True)
    def test_changed_instance_or_quantization_catalog_binding_denied(self):
        for key,replacement in [('contextLength',8192),('quantization',dict(name='Q8_0',bits=8)),('identifier','other')]:
            with tempfile.TemporaryDirectory() as d:
                pin=fixture(Path(d));pin['sdk_inventory']['snapshot']['info'][key]=replacement
                with self.assertRaises(ValueError):SDKReasoningExperiment(pin)
    def test_sdk_second_call_is_denied_before_dispatch(self):
        with tempfile.TemporaryDirectory() as d:
            pin=fixture(Path(d));a=SDKReasoningExperiment(pin);msgs=[dict(role='system',content='policy'),dict(role='user',content='evidence')]
            with patch('rea_sdk_reasoning_experiment.bridge_events',side_effect=lambda *x:iter(packets(pin))) as b:
                a.complete(msgs,role_schema())
                with self.assertRaises(RecoveryRequired):a.complete(msgs,role_schema())
                self.assertEqual(b.call_count,1)
    def test_boolean_or_negative_exact_usage_refused(self):
        for n in (True,-1,None):
            with self.assertRaises(InferenceUnresolved):sdk_usage(dict(promptTokensCount=n,predictedTokensCount=2,totalTokensCount=3),[])
    def test_changed_usage_measurement_contract_rejected(self):
        u,m=sdk_usage(dict(promptTokensCount=1,predictedTokensCount=2,totalTokensCount=3),[]);m['schema']='foreign/1'
        with self.assertRaises(InferenceUnresolved):reasoning_measurement(dict(usage=u,usage_measurement=m))
    def crash(self,phase):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);fixture(root)
            child=subprocess.Popen([sys.executable,'-B',__file__,'--worker',str(root),phase],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                end=time.monotonic()+15
                while not (root/'ready').exists():
                    if child.poll() is not None:self.fail(child.communicate()[1].decode())
                    if time.monotonic()>end:self.fail('Fixture SIGKILL gate timeout')
                    time.sleep(.02)
                child.kill();child.wait(timeout=5)
            finally:
                if child.poll() is None:child.kill();child.wait()
                child.stdout.close();child.stderr.close()
            # Replay is deliberately offline; ledger recovery is exercised below.
            with patch('rea_sdk_reasoning_experiment.bridge_events',side_effect=AssertionError('No resend')):
                first=run_case(root,True);second=run_case(root,True)
            self.assertEqual(first,second);self.assertEqual((root/'issued').read_text(),'1')
            self.assertEqual(first['snapshot']['consumed']['model_calls'],1)
            if phase=='inflight':self.assertEqual(first['status'],'unknown')
            else:self.assertEqual(first['status'],'decision_accepted')
    def test_sigkill_inflight_unknown_two_offline_diagnostics(self):self.crash('inflight')
    def test_sigkill_after_receipt_two_offline_completed_replays(self):self.crash('receipt')
    def test_sigkill_terminal_witness_recovers_negative_not_success(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);fixture(root)
            child=subprocess.Popen([sys.executable,'-B',__file__,'--worker',str(root),'terminal'],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                end=time.monotonic()+15
                while not (root/'ready').exists():
                    if child.poll() is not None:self.fail(child.communicate()[1].decode())
                    if time.monotonic()>end:self.fail('Terminal gate timeout')
                    time.sleep(.02)
                child.kill();child.wait(timeout=5)
            finally:
                if child.poll() is None:child.kill();child.wait()
                child.stdout.close();child.stderr.close()
            from rea_orchestrator import EvidenceStore
            from rea_task_store import TaskStore
            from rea_inference_receipts import recover,usage_summary
            from rea_operations import Invocation
            from types import SimpleNamespace
            store=EvidenceStore(root/'state.sqlite');j=TaskStore(store);run=(root/'run-id').read_text()
            key,row=next(iter(j.tasks(run).items()));inv=Invocation.parse(row['spec']['invocation']) if hasattr(Invocation,'parse') else Invocation('routing.inference.v2',row['spec']['invocation']['parameters'])
            result=recover(SimpleNamespace(store=store,run_id=run),inv,row)
            self.assertEqual(result['result']['status'],'terminal_not_accepted');self.assertFalse(result['result']['decision_accepted'])
            self.assertIsNone(usage_summary(j,run)['actual_usage']['reasoning_tokens']);store.close()


def worker(root,phase):
    root=Path(root);pin=json.loads((root/'experiment.json').read_text())
    def hold():
        (root/'ready').write_text('1')
        while True:time.sleep(.02)
    def events(*args):
        for e in packets(pin):
            if e['type']=='issued':
                (root/'issued').write_text('1');yield e
                if phase=='inflight':hold()
            else:yield e
    from rea_run_coordinator import RunCoordinator
    old=RunCoordinator.close
    once=RunCoordinator.once
    def save(c,key,callback,*args,**kwargs):
        result=once(c,key,callback,*args,**kwargs)
        if phase=='terminal' and key.endswith('/terminal'):hold()
        return result
    def close(c,*args,**kwargs):
        result=old(c,*args,**kwargs)
        if phase=='receipt' and kwargs.get('completed'):hold()
        return result
    with patch('rea_sdk_reasoning_experiment.bridge_events',events),patch.object(RunCoordinator,'close',close),patch.object(RunCoordinator,'once',save):run_case(root)

if __name__=='__main__':
    if len(sys.argv)>1:worker(sys.argv[2],sys.argv[3])
    else:unittest.main()
