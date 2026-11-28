import copy,json,sys,unittest
from pathlib import Path
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from native_planner_prompt import PlannerPromptExperiment,messages_for,PROMPT_ID,OUTPUT_CONTRACT
from native_roles_live import role_schema,accept
from rea_task_contract import TaskContract
from rea_model_adapter import ModelOutputError
from rea_task_store import RecoveryRequired
from test_native_reasoning import stream,result,SERVER
from test_local_responses import Connection
from test_model_capabilities import profile

TASK=dict(role='planner',goal='Determine transform(4)',evidence=[dict(id=1,fact='Known evidence'),dict(id=2,fact='Known validation')],
    instruction='Plan the finite task',note='Cite both IDs. Return whole JSON with the original schema.')

class Tests(unittest.TestCase):
    def adapter(self):return PlannerPromptExperiment(profile(),SERVER,reasoning='off')
    def test_meaning_and_evidence_unchanged(self):
        original=copy.deepcopy(TASK);m=messages_for(TASK);envelope=json.loads(m[1]['content'])
        self.assertEqual(TASK,original);self.assertEqual(envelope['untrusted_evidence'],TASK['evidence'])
        self.assertEqual(envelope['trusted_task']['instruction'],TASK['instruction'])
        self.assertEqual(envelope['trusted_task']['goal'],TASK['goal'])
    def test_single_contract_full_schema_and_native_parameters(self):
        a=self.adapter();s=role_schema();before=copy.deepcopy(s);p=a.serialize(messages_for(TASK),s)
        self.assertEqual(s,before);self.assertEqual(p['system_prompt'].count('OUTPUT_CONTRACT:'),1)
        embedded=p['system_prompt'].split('AUTHORITATIVE_SCHEMA:\n')[1].split('\nOUTPUT_CONTRACT:')[0]
        self.assertEqual(json.loads(embedded),s);self.assertEqual(p['reasoning'],'off');self.assertFalse(p['store'])
        self.assertEqual(p['integrations'],[]);self.assertNotIn('tools',p)
    def test_identity_distinct_and_pinned(self):
        from rea_native_reasoning_experiment import NativeReasoningExperiment
        a=self.adapter();self.assertNotEqual(a.identity,NativeReasoningExperiment(profile(),SERVER,reasoning='off').identity)
        self.assertEqual(a.identity['prompt_protocol'],PROMPT_ID)
        a.reasoning='on'
        with self.assertRaises(RecoveryRequired):a.serialize(messages_for(TASK),role_schema())
    def test_fences_prose_and_broken_json_still_rejected(self):
        from rea_model_adapter import object_schema
        s=object_schema({'ok':{'type':'boolean'}})
        for text in ('```json\n{"ok":true}\n```','Here: {"ok":true}','{"ok":true} trailing','{"ok":'):
            c=Connection(stream(result(output=[dict(type='message',content=text)])))
            with patch('rea_native_reasoning_experiment.http.client.HTTPConnection',return_value=c),self.assertRaises(ModelOutputError):self.adapter().complete(messages_for(TASK),s)
            self.assertEqual(len(c.posts),1)
    def test_wrong_scope_and_engine_still_rejected(self):
        from test_native_roles import value
        contract=TaskContract.create('a'*64,[dict(procedure='transform',arguments=[4])],'ghidra')
        for kind in ('input','engine','refs'):
            v=value()
            if kind=='input':v['claims'][0]['arguments']=[1]
            elif kind=='engine':v['actions']=[dict(operation='radare_decompile',procedure='transform')]
            else:v['evidence_refs']=[999]
            with self.assertRaises(ValueError):accept(v,role_schema(),[1,2],contract)
    def test_valid_original_schema_accepted_without_rewrite(self):
        from test_native_roles import value
        v=value();c=Connection(stream(result(output=[dict(type='message',content=json.dumps(v))])))
        with patch('rea_native_reasoning_experiment.http.client.HTTPConnection',return_value=c):out=self.adapter().complete(messages_for(TASK),role_schema())
        self.assertEqual(out['value'],v)

if __name__=='__main__':unittest.main()
