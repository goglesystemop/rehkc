"""Scripted first-call loss, real SIGKILL/journal replay; no model service."""
from contextlib import closing
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from rea_durable_analysis import registry_for,local_authority
from rea_llm_orchestration import LlmAnalysis
from rea_model_adapter import LocalModelAdapter
from rea_orchestrator import EvidenceStore
from rea_run_coordinator import RunCoordinator
from rea_task_store import TaskStore,RecoveryRequired


def setup(root,role,run=None):
    store=EvidenceStore(root/'state.sqlite')
    model=LocalModelAdapter('lmstudio','http://127.0.0.1:1234','scripted')
    registry=registry_for(model=model)
    c=RunCoordinator(root/'known',store,registry,local_authority(registry),run_id=run,
        configuration=dict(model=model.identity,role=role),window_seconds=30,budgets={'tokens':1048576})
    loop=LlmAnalysis(c.master,model,None,'Inspect fixture without executing it')
    ref=c.once('fixture',lambda:c.master.record('operator','header_observation',dict(fixture=True)))
    return store,model,c,loop,ref


def worker(root,role,run,gate):
    store,model,c,loop,ref=setup(root,role,run)
    (root/'run-id').write_text(c.run_id)
    def hold():
        (root/'ready').write_text('ready')
        while True:time.sleep(.02)
    original=c.once
    def once(key,callback,**kw):
        result=original(key,callback,**kw)
        if ((gate=='outcome' and key.endswith('/outcome-0')) or
            (gate=='issued' and key.endswith('/issued-initial-1')) or
            (gate=='input' and key.endswith('/input'))):hold()
        return result
    c.once=once
    def response(messages,schema,**kw):
        with (root/'dispatch').open('a') as f:f.write(role+'\n')
        if gate=='inflight':hold()
        return dict(value=dict(rationale='Scripted valid reply',evidence_refs=[ref],hypotheses=[],actions=[],
                              assessment='insufficient',claims=[]),model='scripted',transport={},usage={})
    with patch.object(model,'complete',side_effect=response):value,ident=loop.decide(role,'Inspect shared evidence',allowed_actions=[],required_refs=(ref,))
    (root/'result.json').write_text(json.dumps(dict(value=value,id=ident)))
    c.close();store.close()


class RoleLossTests(unittest.TestCase):
    def scenario(self,role,gate):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'known').write_bytes(b'known benign fixture bytes')
            def start(run,g):return subprocess.Popen([sys.executable,'-B',__file__,'--worker',str(root),role,run,g],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            p=start('-',gate)
            try:
                end=time.monotonic()+15
                while not (root/'ready').exists():
                    if p.poll() is not None:self.fail(p.communicate()[1].decode())
                    if time.monotonic()>end:self.fail('Test worker gate timeout')
                    time.sleep(.02)
                run=(root/'run-id').read_text();p.kill();p.wait(timeout=5)
            finally:
                if p.poll() is None:p.kill();p.wait()
                p.stdout.close();p.stderr.close()
            snapshots=[]
            for _ in range(2):
                p=start(run,'none');_,err=p.communicate(timeout=15);self.assertEqual(p.returncode,0,err.decode())
                with closing(EvidenceStore(root/'state.sqlite')) as evidence:
                    journal=TaskStore(evidence);rows=evidence.read(run,journal.run(run)['target'])
                    snapshots.append(rows)
                    calls=journal.run(run)['consumed']['model_calls']
                    task=journal.tasks(run)['decision/'+role+'/0'];self.assertEqual(task['state'],'completed')
            self.assertEqual(snapshots[0],snapshots[1])
            dispatch=(root/'dispatch').read_text().splitlines() if (root/'dispatch').exists() else []
            self.assertEqual(len(dispatch),0 if gate=='issued' else 1,'Lost response was regenerated')
            result=json.loads((root/'result.json').read_text())
            if gate in ('inflight','issued'):
                self.assertIsNone(result['value'])
                failures=[r['payload'] for r in snapshots[-1] if r['kind']=='model_failure']
                self.assertEqual(failures[-1]['reason'],'model_response_unknown')
                self.assertFalse(failures[-1]['retryable_transport_failure'])
            else:self.assertIsNotNone(result['value'])
            self.assertEqual(calls,1)
    def test_lost_initial_planner_response_not_regenerated(self):self.scenario('planner','inflight')
    def test_lost_initial_analysis_response_not_regenerated(self):self.scenario('analyst','inflight')
    def test_lost_ordinary_critic_response_not_regenerated(self):self.scenario('critic','inflight')
    def test_lost_analyst_review_response_not_regenerated(self):self.scenario('analyst-review','inflight')
    def test_planner_accepted_outcome_without_parent_receipt_replayed(self):self.scenario('planner','outcome')
    def test_analysis_accepted_outcome_without_parent_receipt_replayed(self):self.scenario('analyst','outcome')
    def test_issued_before_dispatch_is_conservatively_unknown(self):self.scenario('planner','issued')
    def test_not_yet_issued_can_dispatch_first_call_on_resume(self):self.scenario('analyst','input')
    def test_recorded_transport_failure_keeps_existing_bounded_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'known').write_bytes(b'benign fixture')
            store,model,c,loop,ref=setup(root,'planner');run=c.run_id
            with patch.object(model,'complete',side_effect=ConnectionError('Explicitly recorded fixture outage')):
                with self.assertRaises(RecoveryRequired):loop.decide('planner','Inspect',allowed_actions=[],required_refs=(ref,))
            c.close();store.close()
            store,model,c,loop,ref=setup(root,'planner',run)
            value=dict(rationale='Scripted recovery',evidence_refs=[ref],hypotheses=[],actions=[],assessment='insufficient',claims=[])
            try:
                with patch.object(model,'complete',return_value=dict(value=value,model='scripted',transport={},usage={})) as call:
                    result,_=loop.decide('planner','Inspect',allowed_actions=[],required_refs=(ref,))
                self.assertEqual(result,value);self.assertEqual(call.call_count,1)
                self.assertEqual(c.journal.run(run)['consumed']['model_calls'],2)
            finally:c.close();store.close()
    def test_metered_analysis_unknown_cannot_redispatch_or_switch(self):
        from test_decision_routing import setup as routed,ACTION
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);target=root/'known';target.write_bytes(b'benign fixture')
            c,store,loop,primary,alternatives,policy=routed(target,root,primary_modes={'analyst':'unknown'})
            run=c.run_id
            try:
                with self.assertRaises(RecoveryRequired):loop.decide('analyst','Analyze',allowed_actions=[ACTION])
                self.assertFalse(alternatives)
            finally:c.close();store.close()
            c,store,loop,primary,alternatives,policy=routed(target,root,resume=run,primary_modes={'analyst':'unknown'})
            try:
                with self.assertRaises(RecoveryRequired):loop.decide('analyst','Analyze',allowed_actions=[ACTION])
                self.assertEqual(primary.calls,0);self.assertFalse(alternatives)
            finally:c.close();store.close()


if __name__=='__main__':
    if '--worker' in sys.argv:worker(Path(sys.argv[2]),sys.argv[3],None if sys.argv[4]=='-' else sys.argv[4],sys.argv[5])
    else:unittest.main()
