"""W3-D bounded DSL, evidence binding and model-view regression tests."""
import copy
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_agent_tools import validate_action
from rea_lab_frida import EXPECTED, FUNCTION, SCRIPT_V2_SHA256, trace_document
from rea_llm_orchestration import LlmAnalysis
from rea_operations import fingerprint
from rea_semantic import (CANDIDATE, SCOPE, STATIC, correlate, differential, evaluate, fixture_export,
                          signed32, static_expression)
from rea_semantic_fixture import CASES, HOLDOUT, MAX, MIN, SHA256, verify_holdout

GOOD=dict(a_factor=3,b_factor=1,constant=0)
OP='b'*64
RUN='hybrid-run'


class DslTests(unittest.TestCase):
    def test_wrap_and_signed_presentation(self):
        self.assertEqual(evaluate(GOOD,MIN,0),MIN)
        self.assertEqual(evaluate(GOOD,MAX,MAX),-4)
        self.assertEqual(evaluate(GOOD,-3,4),-5)
        self.assertEqual(evaluate(GOOD,1,MAX),MIN+2)
        self.assertEqual(signed32(2**32),0)

    def test_no_extra_code_fields_bad_integers_or_wrong_width(self):
        for changes in ({'python':'print(7)'},{'a_factor':True},{'a_factor':2**32},{'constant':-1}):
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                evaluate(dict(GOOD,**changes),0,0)
        with self.assertRaises(ValueError):
            evaluate(GOOD,MAX+1,0)
        with self.assertRaises(ValueError):
            validate_action({'operation':HOLDOUT,'cases':[[1,2]]})
        validate_action({'operation':CANDIDATE,**GOOD})

    def test_only_reviewed_instruction_sequence_is_supported(self):
        self.assertEqual(static_expression(bytes.fromhex('8d044901d0c3')),GOOD)
        with self.assertRaises(ValueError):
            static_expression(bytes.fromhex('8d044901d0cc'))
        with self.assertRaises(ValueError):
            fixture_export(b'MZ unknown')

    def test_discovery_alias_is_rejected_by_held_out_even_inputs(self):
        negative=dict(GOOD,a_factor=3+2**31,constant=2**31)
        rows=[[a,b,signed32(3*a+b)] for a,b in CASES]
        self.assertEqual(differential(negative,EXPECTED)['status'],'tested_equivalent')
        comparison=differential(negative,rows)
        self.assertEqual(comparison['status'],'counterexample')
        self.assertEqual(comparison['mismatches'][0]['inputs'],[0,0])
        self.assertEqual(differential(GOOD,[])['status'],'insufficient')

    def test_holdout_receipt_requires_exact_order_and_s32_results(self):
        data=dict(schema='rea.fixture-holdout/1',operation_id=OP,target_sha256=SHA256,exit_code=0,
            method='owned-stdio-without-instrumentation',inputs_sha256=fingerprint(CASES),
            cases=[[a,b,signed32(3*a+b)] for a,b in CASES])
        verify_holdout(data,OP)
        for change in ('order','width','operation'):
            bad=copy.deepcopy(data)
            if change=='order':bad['cases'].reverse()
            if change=='width':bad['cases'][0][2]=MAX+1
            if change=='operation':bad['operation_id']='wrong'
            with self.subTest(change=change),self.assertRaises(ValueError):
                verify_holdout(bad,OP)


class CorrelationTests(unittest.TestCase):
    def setUp(self):
        self.export=dict(symbol=FUNCTION,ordinal=1,rva=4096,preferred_base=0x140000000,
                         image_size=24576,entry_bytes='8d044901d0c3')
        payload=dict(engine='ghidra',target_sha256=SHA256,export=self.export,run_id=RUN,rva=4096,
            entry_va=0x140001000,image_base=0x140000000,version='fixture',machine='linux',
            session='ephemeral',hypothesis=GOOD,toolchain='fixture')
        payload['result_sha256']=fingerprint(payload)
        self.static=dict(id=10,payload=dict(result=payload))
        process=dict(pid=18)
        calls=[dict(sequence=i,a=a,b=b,result=result,time_ns=i) for i,(a,b,result) in enumerate(EXPECTED,1)]
        trace=trace_document(OP,process,calls,SHA256)
        result=dict(trace=trace,trace_sha256=fingerprint(trace),target=process,job_id='c'*32,
             fixture_results=[7,24,35],post_detach_result=45,
             hook=dict(symbol=FUNCTION,module='input.exe',rva=4096,base='0x180000000',
                       address='0x180001000',size=24576),
             script_sha256=SCRIPT_V2_SHA256,script_version='2',frida_version='17.5.1',
             coverage=dict(events=3,dropped=0,truncated=False,timed_out=False,script_errors=0),
             attach_utc=1,detach_utc=2,cleanup=dict(script_unloaded=True,session_detached=True,
                   detached_reason='application-requested',process_exit_code=0,process_exit_verified=True,
                   post_detach_events=0))
        service=dict(sid='fixture')
        receipt=dict(target_sha256=SHA256,run_id=RUN,state='completed',operation='analysis.frida_attach_trace',
             task_id='frida',operation_id=OP,worker_session='worker-session',execution=dict(service=service),
             machine_id='windows',worker_id='worker')
        self.dynamic=dict(id=12,parents=[11],payload=dict(result=result,
            provenance=dict(target_sha256=SHA256,service=service,
              operation_identity=dict(run=RUN,task='frida',operation_id=OP,worker_session='worker-session'))))
        self.receipt=dict(id=11,payload=dict(receipt=receipt,receipt_sha256=fingerprint(receipt)))

    def link(self):
        return correlate(self.static,self.dynamic,self.receipt,self.export,RUN)

    def test_same_export_via_address_delta_with_different_image_bases(self):
        result=self.link()
        self.assertTrue(result['dynamic']['rebased'])
        self.assertEqual(result['dynamic']['rva'],4096)
        self.assertEqual(result['static_discovery_comparison']['status'],'tested_equivalent')

    def test_symbol_equality_does_not_make_bad_rva_valid(self):
        hook=self.dynamic['payload']['result']['hook']
        hook.update(rva=8192,address='0x180002000')
        with self.assertRaisesRegex(ValueError,'mapping disagree'):
            self.link()

    def test_malformed_runtime_address_is_refused(self):
        self.dynamic['payload']['result']['hook']['address']='0x180001001'
        with self.assertRaisesRegex(ValueError,'base and RVA'):
            self.link()

    def test_static_rehashed_wrong_session_target_or_rva_rejected(self):
        for key,value in (('run_id','other'),('target_sha256','other'),('entry_va',0x140001010)):
            with self.subTest(key=key):
                original=self.static['payload']['result']
                changed=dict(original,**{key:value})
                changed.pop('result_sha256')
                changed['result_sha256']=fingerprint(changed)
                self.static['payload']['result']=changed
                with self.assertRaisesRegex(ValueError,'Stale static'):
                    self.link()
                self.static['payload']['result']=original

    def test_tampered_receipt_bad_trace_or_wrong_service_rejected(self):
        receipt=self.receipt['payload']
        receipt['receipt_sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'dynamic receipt'):
            self.link()
        receipt['receipt_sha256']=fingerprint(receipt['receipt'])
        result=self.dynamic['payload']['result']
        result['trace']['events'][0]['data']['result']=8
        with self.assertRaisesRegex(ValueError,'trace digest'):
            self.link()
        result['trace']['events'][0]['data']['result']=7
        self.dynamic['payload']['provenance']['service']={'sid':'different'}
        with self.assertRaisesRegex(ValueError,'dynamic receipt'):
            self.link()


class FrozenCandidateTests(unittest.TestCase):
    def test_changed_proposal_cannot_use_previously_frozen_candidate(self):
        from rea_hybrid_analysis import validate_candidate
        from rea_task_store import RecoveryRequired
        link=dict(id=8,kind='function_correlation',payload=dict(discovery=[list(row) for row in EXPECTED]))
        frozen=dict(id=9,kind='semantic_candidate',parents=[8],payload=dict(
            schema='rea.affine-u32/1',source='static',expression=GOOD,expression_sha256=fingerprint(GOOD),
            discovery=differential(GOOD,EXPECTED)))
        store=SimpleNamespace(read=lambda run,digest,kind=None: [e for e in (link,frozen) if kind is None or e['kind']==kind])
        master=SimpleNamespace(run_id=RUN,digest=SHA256,path=Path('fixture'),store=store,check=lambda:None)
        coordinator=SimpleNamespace(master=master,execute=lambda *a,**kw:9)
        lab=SimpleNamespace(execute=lambda *a: self.fail('Oracle must not run'))
        with self.assertRaisesRegex(RecoveryRequired,'Frozen semantic candidate changed'):
            validate_candidate(coordinator,lab,8,dict(GOOD,constant=1),8,'static')


class ModelViewTests(unittest.TestCase):
    def test_holdout_rows_and_candidate_operation_not_visible_to_planner(self):
        observations=[
            dict(id=1,agent='oracle',kind='tool_result',payload=dict(action={'operation':HOLDOUT})),
            dict(id=2,agent='oracle',kind='fixture_holdout_observation',payload=dict(secret='never show')),
            dict(id=3,agent='validator',kind='semantic_differential',payload=dict(
                status='counterexample',candidate=dict(status='counterexample',cases=1,mismatches=['hidden']),
                negative_control=dict(holdout={'status':'counterexample'}),coverage='limited')),
        ]
        master=SimpleNamespace(run_id=RUN,digest=SHA256,store=SimpleNamespace(read=lambda *args:observations))
        tools=SimpleNamespace(input_scope=SCOPE,capabilities={'operations':{'analysis.'+STATIC:{},
            'analysis.frida_attach_trace':{}}})
        agent=LlmAnalysis(master,object(),tools,'verify')
        model_rows=agent.snapshot()
        self.assertEqual([x['id'] for x in model_rows],[3])
        self.assertNotIn('hidden',model_rows[0]['data_excerpt'])
        actions=agent.schema['properties']['actions']['items']['anyOf']
        self.assertEqual({n for row in actions for n in row['properties']['operation']['enum']},
                         {STATIC,'frida_attach_trace'})


class ResumeProofTests(unittest.TestCase):
    def test_completed_local_receipts_survive_two_resumes_without_new_work(self):
        import tempfile
        from hybrid_resume_proof import snapshot
        from rea_durable_analysis import registry_for, local_authority
        from rea_orchestrator import EvidenceStore
        from rea_operations import Invocation
        from rea_run_coordinator import RunCoordinator
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);target=root/'inert';target.write_bytes(b'known inert bytes')
            db=root/'evidence.sqlite';store=EvidenceStore(db);registry=registry_for()
            authority=local_authority(registry)
            try:
                with RunCoordinator(target,store,registry,authority) as run:
                    run_id=run.run_id
                    result=run.execute('headers',Invocation('core.headers'),
                        handler=lambda ctx,params:ctx.publish('fixture_observation',{'inert':True}))
                before=snapshot(db,run_id)
                for _ in range(2):
                    with RunCoordinator(target,store,registry,authority,run_id=run_id) as resumed:
                        actual=resumed.execute('headers',Invocation('core.headers'),
                            handler=lambda *args:self.fail('Completed work repeated'))
                        self.assertEqual(actual,result)
                    self.assertEqual(before,snapshot(db,run_id))
                # New observation is detected even when existing task receipts are intact.
                store.append(run_id,run.master.digest,'test','unexpected',{})
                self.assertNotEqual(before,snapshot(db,run_id))
            finally:store.close()

    def test_native_proof_rejects_replay_truncation_and_missing_completion(self):
        from hybrid_resume_proof import native_snapshot
        value=dict(truncated=False,operations=[
            dict(status=dict(id='frida',state='completed'),observations=[{}],
                 events=[dict(event='native_dispatch'),dict(event='frida_attached')]),
            dict(status=dict(id='holdout',state='completed'),observations=[{}],
                 events=[dict(event='native_dispatch')])])
        self.assertEqual(native_snapshot(value)['attaches'],1)
        for change in ('dispatch','attach','truncated','state','missing'):
            bad=copy.deepcopy(value)
            if change in ('dispatch','attach'):
                bad['operations'][0]['events'].append(dict(event='native_dispatch' if change=='dispatch' else 'frida_attached'))
            elif change=='truncated':bad['truncated']=True
            elif change=='state':bad['operations'][0]['status']['state']='unknown'
            else:bad['operations'].pop()
            with self.subTest(change=change),self.assertRaises(AssertionError):native_snapshot(bad)


if __name__=='__main__':
    unittest.main()
