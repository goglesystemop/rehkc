import copy,json,sys,unittest,tempfile
from pathlib import Path
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from native_phase4_prompt import RolePromptExperiment,role_messages,PROMPT_ID,INSTRUCTIONS
from native_phase4_live import role_schema,accept,allowed_case,ROLES
from native_planner_prompt import OUTPUT_CONTRACT
from rea_task_contract import TaskContract
from rea_model_adapter import ModelOutputError
from rea_task_store import RecoveryRequired
from rea_llm_orchestration import DECISION_SCHEMA
from test_native_reasoning import stream,result,SERVER
from test_local_responses import Connection
from test_model_capabilities import profile
from test_native_roles import value

class Tests(unittest.TestCase):
    def setUp(self):
        self.contract=TaskContract.create('a'*64,[dict(procedure='transform',arguments=[4])],'ghidra')
        self.pin=dict(digest='a'*64,source=[dict(fact='ELF evidence'),dict(fact='ELF validator'),dict(fact='Actual prior Planner decision')])
    def adapter(self,role):return RolePromptExperiment(profile(),SERVER,role=role,reasoning='on')
    def test_original_schema_and_no_forced_actions_or_claims(self):
        self.assertEqual(role_schema(),DECISION_SCHEMA);self.assertEqual(role_schema()['properties']['actions']['maxItems'],2)
    def test_role_instructions_and_data_separation(self):
        for role in ROLES:
            m=role_messages(role,self.pin,self.contract,[1,2,3]);e=json.loads(m[1]['content'])
            self.assertTrue(e['trusted_task']['instruction'].startswith(INSTRUCTIONS[role]))
            self.assertEqual(e['trusted_task']['task_contract']['document'],self.contract.document)
            self.assertEqual([x['fact'] for x in e['untrusted_evidence']],[x['fact'] for x in self.pin['source']])
    def test_serializer_single_contract_schema_and_reasoning(self):
        for role in ROLES:
            p=self.adapter(role).serialize(role_messages(role,self.pin,self.contract,[1,2,3]),role_schema())
            self.assertEqual(p['reasoning'],'on');self.assertFalse(p['store']);self.assertEqual(p['integrations'],[])
            self.assertEqual(p['system_prompt'].count('OUTPUT_CONTRACT:'),1)
            self.assertEqual(json.loads(p['system_prompt'].split('AUTHORITATIVE_SCHEMA:\n')[1].split('\nOUTPUT_CONTRACT:')[0]),role_schema())
    def test_role_identity_is_distinct_and_immutable(self):
        a=self.adapter('analyst');self.assertNotEqual(a.identity,self.adapter('critic').identity)
        self.assertEqual(a.identity['prompt_protocol'],PROMPT_ID);a.role='critic'
        with self.assertRaises(RecoveryRequired):a.serialize(role_messages('critic',self.pin,self.contract,[1,2,3]),role_schema())
    def test_fenced_prose_and_malformed_outputs_not_repaired(self):
        for text in ('```json\n{}\n```','Here is {}','{bad}'):
            c=Connection(stream(result(output=[dict(type='message',content=text)])))
            with patch('rea_native_reasoning_experiment.http.client.HTTPConnection',return_value=c),self.assertRaises(ModelOutputError):
                self.adapter('analyst').complete(role_messages('analyst',self.pin,self.contract,[1,2,3]),role_schema())
            self.assertEqual(len(c.posts),1)
    def test_full_admission_rejects_scope_engine_and_refs(self):
        for mutation in ('input','engine','ref'):
            v=value()
            if mutation=='input':v['claims'][0]['arguments']=[1]
            elif mutation=='engine':v['actions']=[dict(operation='radare_decompile',procedure='transform')]
            else:v['evidence_refs']=[999]
            with self.assertRaises(ValueError):accept(v,role_schema(),[1,2],self.contract)
    def test_valid_proposal_is_not_forced_empty(self):
        v=value();v['actions']=[dict(operation='ghidra_decompile',procedure='transform')]
        accept(v,role_schema(),[1,2],self.contract)
    def test_critic_scope_is_finite_without_forcing_sufficient(self):
        m=role_messages('critic',self.pin,self.contract,[1,2,3]);t=json.loads(m[1]['content'])['trusted_task']
        self.assertFalse(t['critic_scope']['goal_verified']);self.assertIn('If insufficient',t['instruction'])
    def test_failure_stops_next_role_and_duplicate_case(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            with self.assertRaises(ValueError):allowed_case(root,'critic',False)
            p=root/'case-analyst';p.mkdir();(p/'case.json').write_text('{}');(p/'first.json').write_text('{}');(p/'failure.json').write_text('{}')
            with self.assertRaises(ValueError):allowed_case(root,'critic',False)
            with self.assertRaises(ValueError):allowed_case(root,'analyst',False)

if __name__=='__main__':unittest.main()
