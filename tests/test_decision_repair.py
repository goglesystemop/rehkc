"""Decision contracts + real SIGKILL/SQLite recovery, with explicitly simulated inference/tools."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'app'))
from rea_durable_analysis import registry_for, local_authority
from rea_llm_orchestration import LlmAnalysis
from rea_model_adapter import LocalModelAdapter, ModelOutputError, object_schema
from rea_operations import Invocation, Operation
from rea_orchestrator import EvidenceStore, MasterOrchestrator, AnalysisStopped
from rea_run_coordinator import RunCoordinator, local_discovery
from rea_task_store import RecoveryRequired, BudgetExhausted


def reply(refs=(1,), **changes):
    value=dict(rationale='Contract fixture', evidence_refs=list(refs), hypotheses=[],
               actions=[], assessment='insufficient')
    value.update(changes)
    return dict(value=value, model='fixture', transport={'provider':'fixture'}, usage={})


class RepairTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.target=self.root/'known';self.target.write_bytes(b'known inert data')
        self.store=EvidenceStore(self.root/'state.sqlite');self.addCleanup(self.store.close)
        self.model=LocalModelAdapter('lmstudio','http://127.0.0.1:1234','fixture')
        self.master=MasterOrchestrator(self.target,self.store)
        self.ref=self.master.record('headers','header_observation',{})
        self.loop=LlmAnalysis(self.master,self.model,None,'inspect')

    def rows(self,kind):return self.store.read(self.master.run_id,self.master.digest,kind)

    def durable(self,**budgets):
        reg=registry_for(model=self.model)
        c=RunCoordinator(self.target,self.store,reg,local_authority(reg),budgets=budgets,
                         configuration={'model':self.model.identity},window_seconds=20)
        self.addCleanup(c.close);self.master=c.master
        self.ref=self.master.record('headers','header_observation',{})
        self.loop=LlmAnalysis(self.master,self.model,None,'inspect')
        return c

    def test_missing_causal_reference_repaired_without_inventing_citation(self):
        other=self.master.record('critic','agent_decision',{'decision':{}})
        with patch.object(self.model,'complete',side_effect=[reply(),reply((other,))]) as call:
            value,ident=self.loop.decide('planner','replan',required_refs=(other,))
        self.assertEqual(value['evidence_refs'],[other]);self.assertEqual(call.call_count,2)
        prompt=json.loads(call.call_args.args[0][-1]['content'])
        self.assertEqual(prompt['decision_repair']['required_evidence_refs'],[other])
        self.assertEqual(self.rows('model_failure')[0]['payload']['rejected_response']['value']['evidence_refs'],[1])
        self.assertEqual(self.rows('model_repair_outcome')[0]['payload']['decision_id'],ident)

    def test_unknown_reference_is_rejected_then_regenerated_by_model(self):
        with patch.object(self.model,'complete',side_effect=[reply((999,)),reply((self.ref,))]) as call:
            value,_=self.loop.decide('planner','plan')
        self.assertEqual(value['evidence_refs'],[self.ref]);self.assertEqual(call.call_count,2)
        self.assertEqual(len(self.rows('agent_decision')),1)

    def test_schema_error_repaired(self):
        bad=reply();del bad['value']['rationale']
        with patch.object(self.model,'complete',side_effect=[bad,reply((self.ref,))]) as call:
            self.assertIsNotNone(self.loop.decide('planner','plan')[0])
        self.assertEqual(call.call_count,2)

    def test_typed_json_format_failure_repaired(self):
        error=ModelOutputError('bad JSON',{'content':'{"rationale":', 'model':'fixture'})
        with patch.object(self.model,'complete',side_effect=[error,reply((self.ref,))]) as call:
            self.assertIsNotNone(self.loop.decide('planner','plan')[0])
        self.assertEqual(call.call_count,2)

    def test_second_invalid_response_stops_and_persists_both_rejections(self):
        with patch.object(self.model,'complete',return_value=reply((999,))) as call:
            self.assertIsNone(self.loop.decide('planner','plan')[0])
        self.assertEqual(call.call_count,2);self.assertEqual(len(self.rows('model_failure')),2)
        self.assertFalse(self.rows('agent_decision'));self.assertEqual(len(self.rows('model_repair_attempt')),1)

    def test_authority_and_command_violations_never_repaired(self):
        for action in ({'operation':'shell','procedure':'id'},
                       {'operation':'ghidra_decompile','procedure':'main;id'},
                       {'operation':'functions','procedure':'','command':'id'}):
            with self.subTest(action=action),patch.object(self.model,'complete',return_value=reply(actions=[action])) as call:
                self.assertIsNone(self.loop.decide('planner','plan')[0]);self.assertEqual(call.call_count,1)
        self.assertFalse(self.rows('model_repair_attempt'));self.assertFalse(self.rows('agent_decision'))

    def test_scope_expansion_is_not_a_schema_repair(self):
        action={'operation':'functions','procedure':''}
        with patch.object(self.model,'complete',return_value=reply(actions=[action])) as call:
            self.assertIsNone(self.loop.decide('critic','review',allowed_actions=[])[0])
        self.assertEqual(call.call_count,1)

    def test_unsafe_broken_output_not_repaired(self):
        for raw in ('{"shell":"id",', '{"actions":[{"operation":"shell",',
                    '{"actions":[{"operation":"ghidra_decompile","procedure":"main;id"},'):
            with self.subTest(raw=raw),patch.object(self.model,'complete',side_effect=ModelOutputError('bad',{'content':raw})) as call:
                self.assertIsNone(self.loop.decide('planner','plan')[0]);self.assertEqual(call.call_count,1)

    def test_plain_transport_or_budget_errors_do_not_trigger_repair(self):
        for error in (ConnectionError('offline'),ValueError('Model call/token reservation budget exhausted')):
            with self.subTest(error=error),patch.object(self.model,'complete',side_effect=error) as call:
                self.assertIsNone(self.loop.decide('planner','plan')[0]);self.assertEqual(call.call_count,1)

    def test_cancellation_does_not_trigger_repair(self):
        def cancel(*a,**kw):self.master.stop.set();kw['check']()
        with patch.object(self.model,'complete',side_effect=cancel) as call,self.assertRaises(AnalysisStopped):
            self.loop.decide('planner','plan')
        self.assertEqual(call.call_count,1);self.assertFalse(self.rows('model_repair_attempt'))

    def test_model_identity_mutation_stops_before_repair(self):
        def mutate(*a,**kw):self.model.model='changed';return reply((999,))
        with patch.object(self.model,'complete',side_effect=mutate) as call,self.assertRaises(RecoveryRequired):
            self.loop.decide('planner','plan')
        self.assertEqual(call.call_count,1);self.assertFalse(self.rows('model_repair_attempt'))

    def test_target_mutation_stops_before_repair(self):
        def mutate(*a,**kw):self.target.write_bytes(b'changed');return reply((999,))
        with patch.object(self.model,'complete',side_effect=mutate) as call,self.assertRaises(AnalysisStopped):
            self.loop.decide('planner','plan')
        self.assertEqual(call.call_count,1);self.assertFalse(self.rows('model_repair_attempt'))

    def test_returned_local_model_identity_mismatch_not_repaired(self):
        response=reply();response.update(model='other-model',transport=self.model.identity)
        with patch.object(self.model,'complete',return_value=response) as call,self.assertRaises(RecoveryRequired):
            self.loop.decide('planner','plan')
        self.assertEqual(call.call_count,1);self.assertFalse(self.rows('agent_decision'))

    def test_invalid_output_from_changed_model_not_repaired(self):
        error=ModelOutputError('bad JSON',dict(content='{"rationale":',model='other-model',transport=self.model.identity))
        with patch.object(self.model,'complete',side_effect=error) as call,self.assertRaises(RecoveryRequired):
            self.loop.decide('planner','plan')
        self.assertEqual(call.call_count,1);self.assertFalse(self.rows('model_repair_attempt'))

    def test_invalid_decisions_never_dispatch_tools_in_scheduler(self):
        from types import SimpleNamespace
        self.target.write_bytes(b'\x7fELF'+b'\0'*60+b'known sample')
        self.master=MasterOrchestrator(self.target,self.store)
        calls=[]
        def execute(*args):calls.append(args);raise AssertionError('Invalid decision reached a tool')
        tools=SimpleNamespace(ida=None,sandbox=None,execute=execute)
        loop=LlmAnalysis(self.master,self.model,tools,'inspect')
        with patch.object(self.model,'complete',return_value=reply((999,),actions=[
                {'operation':'ghidra_decompile','procedure':'main'}])):
            result=loop.run()
        self.assertEqual(calls,[]);self.assertEqual(result['status'],'partial')
        self.assertFalse(result['goal_verified']);self.assertFalse(self.rows('tool_result'))

    def test_nested_forbidden_field_not_treated_as_fixable_extra_field(self):
        response=reply(extra={'shell':'id'})
        with patch.object(self.model,'complete',return_value=response) as call:
            self.assertIsNone(self.loop.decide('planner','plan')[0])
        self.assertEqual(call.call_count,1)

    def test_deadline_after_first_response_prevents_repair(self):
        def expire(*a,**kw):self.master.deadline=time.monotonic()-1;return reply((999,))
        with patch.object(self.model,'complete',side_effect=expire) as call,self.assertRaises(AnalysisStopped):
            self.loop.decide('planner','plan')
        self.assertEqual(call.call_count,1);self.assertFalse(self.rows('model_repair_attempt'))

    def test_corrupted_response_checkpoint_prevents_model_dispatch(self):
        c=self.durable(tokens=1000000)
        with patch.object(self.model,'complete',side_effect=[reply((999,)),reply((self.ref,))]):
            self.loop.decide('planner','plan')
        c.journal.db.execute("UPDATE durable_checkpoints SET payload='{}' WHERE key LIKE '%outcome-1'")
        c.journal.db.commit()
        with patch.object(self.model,'complete') as call,self.assertRaises((ValueError,RecoveryRequired)):
            c.journal.load_checkpoint(c.run_id,'decision-response/decision/planner/0/outcome-1')
        call.assert_not_called()

    def test_repair_uses_persistent_calls_and_tokens(self):
        c=self.durable(tokens=1000000)
        with patch.object(self.model,'complete',side_effect=[reply((999,)),reply((self.ref,))]):
            self.assertIsNotNone(self.loop.decide('planner','plan')[0])
        used=c.journal.run(c.run_id)['consumed']
        self.assertEqual(used['model_calls'],2)
        self.assertEqual(used['tokens'],4*(self.model.context+self.model.output_tokens))

    def test_insufficient_call_budget_prevents_repair_transport(self):
        c=self.durable(model_calls=1,tokens=1000000)
        with patch.object(self.model,'complete',return_value=reply((999,))) as call,self.assertRaises(BudgetExhausted):
            self.loop.decide('planner','plan')
        self.assertEqual(call.call_count,1);self.assertEqual(c.journal.run(c.run_id)['consumed']['model_calls'],1)
        self.assertEqual(self.rows('model_repair_outcome')[0]['payload']['state'],'blocked')

    def test_insufficient_token_budget_does_not_partially_charge_repair(self):
        charge=2*(self.model.context+self.model.output_tokens)
        c=self.durable(tokens=charge)
        with patch.object(self.model,'complete',return_value=reply((999,))) as call,self.assertRaises(BudgetExhausted):
            self.loop.decide('planner','plan')
        self.assertEqual(call.call_count,1);self.assertEqual(c.journal.run(c.run_id)['consumed']['model_calls'],1)
        self.assertEqual(c.journal.run(c.run_id)['consumed']['tokens'],charge)

    def test_atomic_checkpoint_and_reservation_rollback_and_replay(self):
        c=self.durable(tokens=1000000)
        def fail():raise ValueError('rollback')
        with self.assertRaises(ValueError):c.once('charge',fail,charges={'model_calls':1})
        self.assertEqual(c.journal.run(c.run_id)['consumed']['model_calls'],0)
        self.assertEqual(c.once('charge',lambda:123,charges={'model_calls':1}),123)
        self.assertEqual(c.once('charge',fail,charges={'model_calls':1}),123)
        self.assertEqual(c.journal.run(c.run_id)['consumed']['model_calls'],1)


def crash_worker(root,run,gate):
    store=EvidenceStore(root/'state.sqlite')
    model=LocalModelAdapter('lmstudio','http://127.0.0.1:1234','fixture')
    reg=registry_for(model=model)
    def fixture(ctx,params):
        with (root/'fixture-dispatch').open('a') as f:f.write('dispatch\n')
        return {'evidence':ctx.publish('fixture_result',{'simulated_tool':True})}
    reg.register(Operation('test.fixture','1',object_schema({}),fixture,discover=local_discovery))
    c=RunCoordinator(root/'known',store,reg,local_authority(reg),run_id=run,
        configuration={'model':model.identity},window_seconds=20,budgets={'tokens':1000000})
    (root/'run-id').write_text(c.run_id)
    original=c.once
    def wait():
        (root/'ready').write_text('ready')
        while True:time.sleep(.02)
    def once(key,cb,**kw):
        value=original(key,cb,**kw)
        if gate in ('outcome-0','outcome-1') and key.endswith('/'+gate):wait()
        return value
    c.once=once
    ref=c.once('seed',lambda:c.master.record('headers','header_observation',{}))
    def complete(messages,schema,**kw):
        inp=json.loads(messages[-1]['content']);repair='decision_repair' in inp
        with (root/'model-calls').open('a') as f:f.write(('repair' if repair else 'initial')+'\n')
        if gate=='repair-pending' and repair:wait()
        return reply((ref,) if repair else (999,))
    with patch.object(model,'complete',side_effect=complete):
        result=LlmAnalysis(c.master,model,None,'inspect').decide('planner','plan')
    if result[0] is not None:
        c.execute('fixture',Invocation('test.fixture'))
        if gate=='fixture-done':wait()
    c.close(completed=True);store.close()


class KillRecoveryTests(unittest.TestCase):
    def run_scenario(self,gate):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);(root/'known').write_bytes(b'known inert fixture');env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1')
            def start(run,where):return subprocess.Popen([sys.executable,'-B',__file__,'--worker',str(root),run,where],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            child=start('-',gate)
            try:
                until=time.monotonic()+12
                while not (root/'ready').exists():
                    if child.poll() is not None:self.fail(child.communicate()[1].decode())
                    if time.monotonic()>until:self.fail('crash gate deadline')
                    time.sleep(.02)
                run=(root/'run-id').read_text();child.kill();child.wait(timeout=5)
            finally:
                if child.poll() is None:child.kill();child.wait()
                child.stdout.close();child.stderr.close()
            resumed=start(run,'none');_,error=resumed.communicate(timeout=15);self.assertEqual(resumed.returncode,0,error.decode())
            store=EvidenceStore(root/'state.sqlite')
            from rea_task_store import TaskStore
            rows=store.read(run,TaskStore(store).run(run)['target']);before=[e['id'] for e in rows]
            used=TaskStore(store).run(run)['consumed']['model_calls'];store.close()
            repeated=start(run,'none');_,error=repeated.communicate(timeout=15);self.assertEqual(repeated.returncode,0,error.decode())
            store=EvidenceStore(root/'state.sqlite');after=store.read(run,TaskStore(store).run(run)['target']);store.close()
            self.assertEqual(before,[e['id'] for e in after]);self.assertEqual(used,2)
            self.assertEqual((root/'model-calls').read_text(),'initial\nrepair\n')
            if gate=='repair-pending':
                self.assertFalse((root/'fixture-dispatch').exists())
                self.assertEqual([e['payload']['state'] for e in rows if e['kind']=='model_repair_outcome'],['unknown'])
            else:
                self.assertEqual((root/'fixture-dispatch').read_text(),'dispatch\n')
                self.assertEqual(len([e for e in rows if e['kind']=='agent_decision']),1)
                self.assertEqual(len([e for e in rows if e['kind']=='model_repair_attempt']),1)

    def test_kill_after_initial_rejection_resumes_only_repair(self):self.run_scenario('outcome-0')
    def test_kill_after_completed_repair_never_repeats_response(self):self.run_scenario('outcome-1')
    def test_kill_after_completed_tool_never_repeats_dispatch(self):self.run_scenario('fixture-done')
    def test_kill_during_repair_is_unknown_and_never_redispatched(self):self.run_scenario('repair-pending')


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--worker':
        crash_worker(Path(sys.argv[2]),None if sys.argv[3]=='-' else sys.argv[3],sys.argv[4])
    else:unittest.main()
