"""Recorded rejected schema, authoritative admission, and actual parser fixtures."""
import copy
import json
from pathlib import Path
import sys
import unittest
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from rea_wire_schema import project,digest
from rea_model_adapter import validate,ModelOutputError
from rea_decision_repair import validate_decision,DecisionRejected
from rea_task_contract import TaskContract
from rea_llm_orchestration import decision_schema
from test_direct_oauth import Connection,stream,envelope
from rea_cloud_adapter import ChatGPTModelAdapter,CloudConsent
from cloud_fixtures import Store
from unittest.mock import patch

RECORDED=json.loads((Path(__file__).parent/'fixtures/oauth-rejected-schema.json').read_text())

def decision():
    return dict(rationale='Finite fixture',evidence_refs=[1],hypotheses=[],actions=[],assessment='insufficient',claims=[])

class WireTests(unittest.TestCase):
    def test_recorded_schema_is_not_mutated_and_constraints_are_accounted_for(self):
        before=copy.deepcopy(RECORDED);wire,meta=project(RECORDED)
        self.assertEqual(RECORDED,before);self.assertEqual(meta['authoritative_sha256'],digest(before))
        self.assertEqual(wire['required'],before['required']);self.assertFalse(wire['additionalProperties'])
        self.assertEqual(set(wire['properties']),set(before['properties']))
        self.assertTrue(any(d['keyword']=='enum' and d['value']==[[3]] for d in meta['deferred']))
        self.assertTrue(any(d['keyword']=='maxItems' and d['value']==0 for d in meta['deferred']))

    def test_wire_superset_never_replaces_authoritative_scope(self):
        wire,_=project(RECORDED);value=decision()
        claim=dict(kind='function_return',abi='sysv_amd64_int32_1arg',procedure='checksum',arguments=[4],expected_return=22,evidence_refs=[1])
        value['claims']=[claim];validate(value,wire)
        with self.assertRaises(ValueError):validate(value,RECORDED)

    def test_closure_action_and_unauthorized_tool_still_rejected(self):
        for op in ('ghidra_decompile','shell'):
            value=decision();value['actions']=[dict(operation=op,procedure='checksum')]
            with self.assertRaises(DecisionRejected):validate_decision(value,RECORDED,[1],[])

    def test_roles_keep_shape_required_and_critical_policy(self):
        contract=TaskContract.create('a'*64,[dict(procedure='checksum',arguments=[3])],'ghidra',('radare2',))
        for role in ('planner','analyst','critic'):
            original=contract.decision_schema(decision_schema());wire,meta=project(original)
            value=decision();validate_decision(value,original,[1],[],contract)
            self.assertEqual(wire['required'],original['required'])
            for args,proc in (([1],'checksum'),([3],'classify')):
                bad=decision();bad['claims']=[dict(kind='function_return',abi='sysv_amd64_int32_1arg',procedure=proc,arguments=args,expected_return=18,evidence_refs=[1])]
                with self.assertRaises(DecisionRejected):validate_decision(bad,original,[1],[],contract)
            for engine,accepted in (('ghidra_decompile',True),('radare_decompile',True),('retdec_decompile',False)):
                try:contract.action(dict(operation=engine,procedure='checksum'));observed=True
                except Exception:observed=False
                self.assertEqual(observed,accepted)

    def test_full_authoritative_validation_after_real_parser_not_wire_acceptance(self):
        value=decision();value['claims']=[dict(kind='function_return',abi='sysv_amd64_int32_1arg',procedure='checksum',arguments=[1],expected_return=10,evidence_refs=[1])]
        adapter=ChatGPTModelAdapter('test',CloudConsent('a'*64,True,False,True),store=Store(),context=16384)
        conn=Connection(stream(arguments=json.dumps(value)))
        with patch('rea_chatgpt.http.client.HTTPSConnection',return_value=conn),self.assertRaises(ModelOutputError):
            adapter.complete(envelope(),RECORDED)
        payload=json.loads(conn.posts[0][2]);tool=payload['tools'][0]['tools'][0]
        self.assertFalse(tool['strict']);self.assertEqual(tool['name'],'submit_decision')
        body=json.loads(payload['input'][0]['content'])
        self.assertTrue(body['authoritative_schema_constraints'])

    def test_missing_and_broken_output_not_repaired_by_projection(self):
        for value in ({},dict(decision(),evidence_refs=[999])):
            with self.assertRaises(DecisionRejected):validate_decision(value,RECORDED,[1],[])

    def test_unknown_schema_feature_fails_closed(self):
        with self.assertRaises(ValueError):project(dict(RECORDED,not_a_supported_keyword=True))

if __name__=='__main__':unittest.main()
