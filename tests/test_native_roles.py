"""Original role schema acceptance; all HTTP is scripted."""
import copy,json,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from native_roles_live import role_schema,accept,allowed_case,ROLES
from rea_llm_orchestration import DECISION_SCHEMA
from rea_task_contract import TaskContract
from rea_native_reasoning_experiment import NativeReasoningExperiment
from test_native_reasoning import stream,result,SERVER
from test_local_responses import Connection
from test_model_capabilities import profile

def value():
    return dict(rationale='Supplied finite evidence',hypotheses=[],actions=[],assessment='sufficient',evidence_refs=[1,2],
        claims=[dict(kind='function_return',abi='sysv_amd64_int32_1arg',procedure='transform',arguments=[4],expected_return=19,evidence_refs=[1,2])])

class Tests(unittest.TestCase):
    def setUp(self):self.contract=TaskContract.create('a'*64,[dict(procedure='transform',arguments=[4])],'ghidra')
    def test_all_four_roles_have_same_original_schema_no_fixture_narrowing(self):
        for role in ('planner','analyst','analyst-review','critic'):
            self.assertEqual(role_schema(),DECISION_SCHEMA)
        self.assertEqual(role_schema()['properties']['actions']['maxItems'],2)
        self.assertNotIn('enum',role_schema()['properties']['claims']['items']['properties']['expected_return'])
    def test_original_schema_is_not_mutated_by_admission(self):
        schema=role_schema();before=copy.deepcopy(schema);accept(value(),schema,[1,2],self.contract);self.assertEqual(schema,before)
    def test_four_role_native_json_acceptance_with_real_schema(self):
        for role in ('planner','analyst','analyst-review','critic'):
            a=NativeReasoningExperiment(profile(),SERVER,reasoning='off' if role=='planner' else 'on')
            c=Connection(stream(result(output=[dict(type='message',content=json.dumps(value()))])))
            with patch('rea_native_reasoning_experiment.http.client.HTTPConnection',return_value=c):
                out=a.complete([dict(role='system',content='Role '+role),dict(role='user',content='Fixture')],role_schema())
            accept(out['value'],role_schema(),[1,2],self.contract)
    def test_wrong_scope_engine_or_evidence_rejected_without_execution(self):
        for mutation in ('procedure','arguments','engine','refs','missing','causal'):
            v=value()
            if mutation=='procedure':v['claims'][0]['procedure']='other'
            elif mutation=='arguments':v['claims'][0]['arguments']=[1]
            elif mutation=='engine':v['actions']=[dict(operation='radare_decompile',procedure='transform')]
            elif mutation=='refs':v['evidence_refs']=[1,2,999]
            elif mutation=='missing':del v['rationale']
            else:v['evidence_refs']=[1]
            with self.subTest(mutation=mutation),self.assertRaises(ValueError):accept(v,role_schema(),[1,2],self.contract)
    def test_valid_ghidra_proposal_retained_not_forced_to_empty(self):
        v=value();v['actions']=[dict(operation='ghidra_decompile',procedure='transform')]
        accept(v,role_schema(),[1,2],self.contract);self.assertEqual(len(v['actions']),1)
    def test_second_or_third_role_blocked_after_failure(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for role in ('analyst','critic'):
                with self.assertRaises(ValueError):allowed_case(root,role,False)
            p=root/'case-planner';p.mkdir();(p/'first.json').write_text('{}');(p/'failure.json').write_text('{}')
            with self.assertRaises(ValueError):allowed_case(root,'analyst',False)
    def test_existing_case_never_automatically_reissued(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'case-planner';p.mkdir();(p/'case.json').write_text('{}')
            with self.assertRaises(ValueError):allowed_case(d,'planner',False)
    def test_role_budget_three_assignments_only(self):self.assertEqual(ROLES,dict(planner='off',analyst='on',critic='on'))

    def test_rejected_format_receipt_replayed_without_new_http(self):
        from test_native_reasoning import durable
        from rea_model_adapter import ModelOutputError
        from rea_orchestrator import EvidenceStore
        from rea_task_store import TaskStore
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);(root/'target').write_bytes(b'owned fixture')
            bad=Connection(stream(result(output=[dict(type='message',content='```json\n{"ok":true}\n```')])))
            with self.assertRaises(ModelOutputError):durable(root,c=bad)
            run=(root/'run-id').read_text();previous=None
            for _ in range(2):
                c=Connection(stream())
                with self.assertRaises(ModelOutputError):durable(root,run,c)
                self.assertEqual(c.posts,[])
                store=EvidenceStore(root/'state.sqlite');j=TaskStore(store)
                rows=store.read(run,j.run(run)['target'])
                self.assertEqual(j.run(run)['consumed']['model_calls'],1)
                if previous is not None:self.assertEqual(rows,previous)
                previous=rows;store.close()

if __name__=='__main__':unittest.main()
