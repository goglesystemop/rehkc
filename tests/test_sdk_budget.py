"""128 budget boundary observations are fixtures, never live cap proof."""
import copy,json,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from rea_sdk_reasoning_experiment import SDKReasoningExperiment,budget_observation,check_prediction
from rea_inference import InferenceUnresolved
from rea_task_store import RecoveryRequired
from test_sdk_reasoning import fixture,packets
from sdk_combined_live import run_case
from native_phase4_live import role_schema


def setup(root):
    pin=fixture(root);pin['reasoning_budget']=128;pin['limits']['reasoningBudget']=128
    (root/'experiment.json').write_text(json.dumps(pin));return pin


def boundary_packets(pin,mode='ok',estimate=128):
    events=packets(pin,'unknown' if mode=='truncated' else 'nomessage' if mode=='nomessage' else 'missing_usage' if mode=='usage' else 'cutoff' if mode=='cutoff' else 'ok')
    for e in events:
        if e['type']=='issued':cfg=e['body']['predictionConfigStack']['layers'][-1]['config']
        elif e['type']=='terminal':cfg=e['predictionConfig']
        else:cfg=None
        if cfg:
            for f in cfg['fields']:
                if f['key']=='llm.prediction.reasoning.budgetTokens':f['value']['value']=128
        if e['type']=='fragment' and e['fragment']['reasoningType']=='reasoning':e['fragment']['tokensCount']=estimate
        if e['type']=='terminal':
            # Fixture provider totals are independent of approximate fragments.
            e['stats'].update(promptTokensCount=10,totalTokensCount=210)
            if mode!='usage':e['stats']['predictedTokensCount']=200
            if mode=='forged_cause':e['stats']['reasoningBudgetExhausted']=True
    if mode!='truncated':
        index=next(i for i,e in enumerate(events) if e['type']=='fragment' and e['fragment']['reasoningType']=='none')
        events.insert(index,dict(type='fragment',fragment=dict(content='fixture-end',tokensCount=0,reasoningType='reasoningEndTag',isStructural=True)))
        events[-1]['content']='reasoningfixture-end'+events[-1]['nonReasoningContent']
    return events


class Tests(unittest.TestCase):
    def trial(self,mode='ok',estimate=128):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);pin=setup(root);events=boundary_packets(pin,mode,estimate)
            with patch('rea_sdk_reasoning_experiment.bridge_events',return_value=iter(events)) as b:first=run_case(root)
            self.assertEqual(b.call_count,1)
            for _ in range(2):
                with patch('rea_sdk_reasoning_experiment.bridge_events',side_effect=AssertionError('No redispatch')):again=run_case(root,True)
                self.assertEqual(first,again)
            return first,budget_observation(events,128)
    def test_128_closure_final_json_receipt_but_no_causal_cap_proof(self):
        r,o=self.trial();self.assertTrue(r['decision_accepted']);self.assertTrue(o['parameter_accepted'])
        self.assertEqual(o['approximate_reasoning_tokens'],128);self.assertEqual(o['reasoning_end_markers'],1)
        self.assertTrue(o['final_message_present']);self.assertEqual(o['enforcement'],'not_verified')
        self.assertFalse(o['direct_cap_exhaustion_evidence']);self.assertIsNone(r['usage']['actual_usage']['reasoning_tokens'])
    def test_under_limit_spontaneous_completion_not_proof(self):self.assertEqual(self.trial(estimate=17)[1]['enforcement'],'not_verified')
    def test_estimate_over_limit_is_not_exact_token_violation(self):
        r,o=self.trial(estimate=130);self.assertTrue(r['decision_accepted']);self.assertIsNone(o['exact_reasoning_tokens'])
        self.assertFalse(o['direct_cap_exhaustion_evidence'])
    def test_reasoning_close_without_final_json_negative_not_hidden(self):
        r,o=self.trial('nomessage');self.assertEqual(r['status'],'terminal_rejected');self.assertFalse(o['final_message_present'])
        self.assertEqual(r['usage']['actual_usage']['total_tokens'],210)
    def test_whole_generation_cutoff_not_a_reasoning_cap_event(self):
        r,o=self.trial('cutoff');self.assertEqual(r['status'],'terminal_rejected')
        self.assertEqual(o['generation_stop_reason'],'maxPredictedTokensReached');self.assertFalse(o['direct_cap_exhaustion_evidence'])
    def test_truncated_terminal_unknown_never_reissued(self):
        r,o=self.trial('truncated');self.assertEqual(r['status'],'unknown');self.assertFalse(o['parameter_accepted'])
        self.assertEqual(r['usage']['verified_terminal_count'],0)
    def test_missing_exact_provider_usage_unknown(self):
        r,o=self.trial('usage');self.assertEqual(r['status'],'unknown');self.assertFalse(r['decision_accepted'])
    def test_undeclared_cap_flag_is_not_trusted(self):
        r,o=self.trial('forged_cause');self.assertFalse(o['direct_cap_exhaustion_evidence'])
    def test_default_identity_and_1024_wire_unchanged(self):
        with tempfile.TemporaryDirectory() as d:
            pin=fixture(Path(d));a=SDKReasoningExperiment(pin)
            self.assertEqual(a.identity['schema'],'rea.sdk-reasoning-experiment/1')
            self.assertEqual(a.identity['reasoning_requested'],dict(enableThinking=True,reasoningBudget=1024))
    def test_only_budget_option_differs_from_previous_request(self):
        with tempfile.TemporaryDirectory() as d:
            pin=fixture(Path(d));messages=[dict(role='system',content='same policy'),dict(role='user',content='same evidence')]
            a=SDKReasoningExperiment(pin);p=a.serialize(messages,role_schema())
            pin['reasoning_budget']=128;b=SDKReasoningExperiment(pin);q=b.serialize(messages,role_schema())
            p['options']['reasoningBudget']=128;self.assertEqual(p,q)
            self.assertNotEqual(a.identity,b.identity)
    def test_invalid_budget_fails_before_transport(self):
        for n in (True,0,127,129,4096,'128',None):
            with tempfile.TemporaryDirectory() as d:
                pin=setup(Path(d));pin['reasoning_budget']=n
                with self.assertRaises(ValueError):SDKReasoningExperiment(pin)
    def test_budget_mutation_cannot_change_frozen_adapter(self):
        with tempfile.TemporaryDirectory() as d:
            a=SDKReasoningExperiment(setup(Path(d)));a.reasoning_budget=1024
            with self.assertRaises(RecoveryRequired):a.serialize([dict(role='system',content='p'),dict(role='user',content='e')],role_schema())
    def test_resume_budget_change_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);pin=setup(root)
            with patch('rea_sdk_reasoning_experiment.bridge_events',return_value=iter(boundary_packets(pin))):run_case(root)
            pin['reasoning_budget']=1024;pin['limits']['reasoningBudget']=1024;(root/'experiment.json').write_text(json.dumps(pin))
            with patch('rea_sdk_reasoning_experiment.bridge_events') as b,self.assertRaises(RecoveryRequired):run_case(root,True)
            b.assert_not_called()
    def test_real_sdk_128_serialization_offline(self):
        sdk=Path.home()/'.lmstudio/extensions/plugins/lmstudio/js-code-sandbox/node_modules/@lmstudio/sdk/dist/index.cjs'
        if not sdk.is_file():self.skipTest('SDK not installed; no download')
        script="""const {LMStudioClient}=require(process.argv[1]);const b=require(process.argv[2]);
const c=new LMStudioClient({baseUrl:'ws://127.0.0.1:1'});const m=c.llm.createDynamicHandleFromInstanceReference('fixture');
m.port.createChannel=(name,body)=>{console.log(JSON.stringify(body));return {send(){},onError:{subscribeOnce(){}}}};
m.respond([{role:'user',content:'fixture'}],b.options(JSON.parse(require('node:fs').readFileSync(0,'utf8')),128));process.stdout.write('',()=>process.exit(0));"""
        r=subprocess.run(['node','-e',script,str(sdk),str(Path(__file__).resolve().parents[1]/'app/rea_sdk_bridge.cjs')],input=json.dumps(role_schema()),text=True,capture_output=True,timeout=10,check=True)
        check_prediction(json.loads(r.stdout)['predictionConfigStack']['layers'][-1]['config'],role_schema(),128)

if __name__=='__main__':unittest.main()
