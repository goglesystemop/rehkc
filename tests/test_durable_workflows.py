"""Real killed-process/static-agent recovery and explicitly simulated model/native loops."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_durable_analysis import registry_for,local_authority
from rea_run_coordinator import RunCoordinator
from rea_orchestrator import EvidenceStore
from rea_llm_orchestration import LlmAnalysis
from rea_model_adapter import LocalModelAdapter
from test_critic_followup import FixtureTools,PSEUDO,GHIDRA,XREF


class ProcessRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        self.target=self.root/'known.elf'
        source=self.root/'known.c';source.write_text('/* Known benign source; NEVER executed by this test. */\nint affine(int x){return 3*x+7;}\nint main(void){return affine(2)!=13;}\n')
        compiler=shutil.which('cc')
        if not compiler:self.skipTest('C compiler unavailable for real known-source ELF')
        subprocess.run([compiler,'-O0','-g',str(source),'-o',str(self.target)],check=True,capture_output=True)
        self.digest=hashlib.sha256(self.target.read_bytes()).hexdigest()
        self.worker=Path(__file__).with_name('durable_crash_worker.py');self.children=[]

    def tearDown(self):
        for p in self.children:
            if p.poll() is None:p.kill()
            p.wait(timeout=5)
            if p.stdout is not None:p.stdout.close()
            if p.stderr is not None:p.stderr.close()
        self.tmp.cleanup()

    def start(self,*args):
        p=subprocess.Popen([sys.executable,str(self.worker),str(self.root),*args],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        self.children.append(p);return p

    def crash(self,*args):
        p=self.start(*args);deadline=time.monotonic()+10
        while not (self.root/'ready').exists():
            if p.poll() is not None:self.fail(p.communicate()[1].decode())
            if time.monotonic()>deadline:self.fail('worker did not reach controlled crash point')
            time.sleep(.02)
        run=(self.root/'run-id').read_text()
        store=EvidenceStore(self.root/'state.sqlite')
        try:before=store.read(run,self.digest)
        finally:store.close()
        p.kill();p.wait(timeout=5);self.assertEqual(p.returncode,-9)
        return run,before

    def resume(self,run,*args):
        p=self.start('--resume',run,*args);stdout,stderr=p.communicate(timeout=10)
        self.assertEqual(p.returncode,0,stderr.decode())
        return json.loads((self.root/'result.json').read_text())

    def test_real_sigkill_during_local_analysis_recovers_without_repeating_completed_steps(self):
        run,before=self.crash();result=self.resume(run)
        self.assertEqual(result['status'],'completed')
        self.assertEqual(hashlib.sha256(self.target.read_bytes()).hexdigest(),self.digest)
        store=EvidenceStore(self.root/'state.sqlite')
        try:
            from rea_task_store import TaskStore
            journal=TaskStore(store);tasks=journal.tasks(run)
            self.assertEqual([x['attempts'] for k,x in tasks.items() if k.startswith('stage-000')],[1,1,1])
            self.assertEqual(tasks['stage-001/controlled']['attempts'],2)
            after=store.read(run,self.digest);byid={e['id']:e for e in after}
            self.assertTrue(all(byid[e['id']]==e for e in before))
            attempts=store.db.execute('SELECT state FROM durable_attempts WHERE run=? AND task=? ORDER BY attempt',(run,'stage-001/controlled')).fetchall()
            self.assertEqual(attempts,[('unknown',),('completed',)])
            self.assertEqual(journal.run(run)['state'],'completed')
        finally:store.close()

    def test_real_sigkill_after_receipt_before_next_checkpoint_does_not_reexecute(self):
        run,before=self.crash('--after-receipt');result=self.resume(run,'--after-receipt')
        self.assertEqual(result['status'],'completed')
        store=EvidenceStore(self.root/'state.sqlite')
        try:
            from rea_task_store import TaskStore
            tasks=TaskStore(store).tasks(run)
            self.assertTrue(all(x['attempts']==1 for x in tasks.values()))
            self.assertEqual(len([e for e in store.read(run,self.digest,'header_observation')]),1)
        finally:store.close()

    def test_real_kill_after_fixture_side_effect_never_blindly_repeats(self):
        run,before=self.crash('--side-effect');result=self.resume(run,'--side-effect')
        self.assertEqual(result['status'],'waiting')
        self.assertEqual((self.root/'effect-count').read_text(),'attempt\n')
        store=EvidenceStore(self.root/'state.sqlite')
        try:
            from rea_task_store import TaskStore
            journal=TaskStore(store);row=journal.tasks(run)['stage-001/controlled']
            self.assertEqual(row['state'],'approval_required');self.assertEqual(row['attempts'],1)
            self.assertEqual(journal.run(run)['state'],'approval_required')
        finally:store.close()

    def test_real_kill_before_claim_starts_each_operation_once_on_resume(self):
        run,before=self.crash('--before-claim');result=self.resume(run,'--before-claim')
        self.assertEqual(result['status'],'completed')
        store=EvidenceStore(self.root/'state.sqlite')
        try:
            from rea_task_store import TaskStore
            self.assertTrue(all(t['attempts']==1 for t in TaskStore(store).tasks(run).values()))
        finally:store.close()


class ModelWorkflowRecoveryTests(unittest.TestCase):
    """Scripted transport/native tools: control-flow proofs, NOT live LLM/IDA/Ghidra."""
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        self.target=self.root/'known';self.target.write_bytes(b'known inert fixture')
        self.store=EvidenceStore(self.root/'evidence.sqlite');self.coordinators=[];self.requests=[];self.review_count=0

    def tearDown(self):
        for c in reversed(self.coordinators):c.close()
        self.store.close();self.tmp.cleanup()

    def make(self,run=None,rounds=1):
        from types import SimpleNamespace
        model=LocalModelAdapter('lmstudio','http://127.0.0.1:1234','simulated',context=16384)
        tools=FixtureTools();tools.ida=SimpleNamespace(dirty=self.root/'simulated-quarantine',targets={hashlib.sha256(self.target.read_bytes()).hexdigest():'simulated'})
        registry=registry_for(tools,model)
        c=RunCoordinator(self.target,self.store,registry,local_authority(registry),run_id=run,
            configuration={'goal':'Inspect fixture','model':model.identity,'rounds':rounds},window_seconds=20,budgets={'tokens':1048576})
        self.coordinators.append(c)
        return c,model,tools,LlmAnalysis(c.master,model,tools,'Inspect fixture',rounds=rounds)

    def response(self,messages,schema,**kwargs):
        inp=json.loads(messages[-1]['content']);self.requests.append(inp)
        constraints=inp.get('decision_constraints',{});required=constraints.get('required_evidence_refs',[])
        refs=list(dict.fromkeys([*required,*[e['id'] for e in inp['evidence']][-2:]]))
        actions=[PSEUDO,GHIDRA] if inp['role'] in ('planner','analyst') else []
        if constraints.get('allowed_actions') is not None:actions=constraints['allowed_actions'][:1]
        if inp['role']=='critic':
            self.review_count+=1;actions=[XREF] if self.review_count==1 else []
            if self.review_count==1:refs=[e['id'] for e in inp['evidence'] if e['kind']=='tool_result'][-2:]
        return dict(value=dict(rationale='Explicit simulated decision',evidence_refs=refs,hypotheses=[],actions=actions,
                              assessment='insufficient'),model='simulated',transport={'provider':'simulated'},usage={})

    def test_completed_model_decisions_tools_and_critic_followup_are_replayed_from_receipts(self):
        c,m,t,loop=self.make()
        with patch.object(m,'complete',side_effect=self.response):first=loop.run()
        self.assertEqual(first['budget']['followup_state'],'reviewed',first.get('reason'))
        self.assertEqual(len(self.requests),7);self.assertEqual(len(t.actions),3)
        self.assertEqual(first['critic_assessment']['assessment'],'insufficient')
        refs=[e['id'] for e in first['evidence'] if e['kind']=='agent_decision']
        c.close(completed=True)
        d,n,u,resumed=self.make(c.run_id)
        with patch.object(n,'complete',side_effect=AssertionError('model called for a completed decision')):
            again=resumed.run()
        self.assertEqual(again['budget']['followup_state'],'reviewed',again.get('reason'))
        self.assertEqual(again['critic_assessment'],first['critic_assessment']);self.assertEqual(u.actions,[])
        self.assertEqual([e['id'] for e in again['evidence'] if e['kind']=='agent_decision'],refs)
        self.assertEqual(again['model_decisions'],7);self.assertFalse(again['goal_verified'])

    def test_interrupted_model_call_reuses_completed_static_evidence_and_persistent_budgets(self):
        c,m,t,loop=self.make()
        # Simulate process interruption after deterministic bootstrap, before any model reply.
        from rea_durable_analysis import static_tasks
        c.master.run(static_tasks());c.close()
        d,n,u,resumed=self.make(c.run_id)
        with patch.object(n,'complete',side_effect=self.response):result=resumed.run()
        self.assertEqual(result['budget']['followup_state'],'reviewed')
        self.assertEqual(len(self.store.read(c.run_id,c.master.digest,'header_observation')),1)
        self.assertTrue(all(row['attempts']==1 for key,row in d.journal.tasks(c.run_id).items() if key.startswith('stage-000')))
        self.assertGreater(d.journal.run(c.run_id)['consumed']['active_ms'],20000)

    def test_model_service_outage_keeps_static_receipts_and_recovers_within_persistent_budget(self):
        c,m,t,loop=self.make()
        with patch.object(m,'complete',side_effect=ConnectionError('simulated model service crash')):first=loop.run()
        self.assertEqual(first['model_failures'],1);self.assertFalse(first['goal_verified'])
        self.assertEqual(first['status'],'paused');c.close()
        d,n,u,resumed=self.make(c.run_id)
        with patch.object(n,'complete',side_effect=self.response):again=resumed.run()
        self.assertEqual(again['model_failures'],1);self.assertEqual(again['budget']['followup_state'],'reviewed')
        self.assertEqual(d.journal.run(c.run_id)['consumed']['model_calls'],8)
        self.assertEqual(len(self.store.read(c.run_id,c.master.digest,'header_observation')),1)

    def test_repeated_model_outage_stops_after_two_attempts(self):
        run=None
        for _ in range(2):
            c,m,t,loop=self.make(run)
            with patch.object(m,'complete',side_effect=ConnectionError('simulated offline')):result=loop.run()
            self.assertEqual(result['status'],'paused');run=c.run_id;c.close()
        d,n,u,resumed=self.make(run)
        with patch.object(n,'complete',side_effect=AssertionError('retry budget bypassed')):result=resumed.run()
        self.assertEqual(result['status'],'paused');self.assertEqual(d.journal.run(run)['consumed']['model_calls'],2)

    def test_resume_after_tool_receipts_only_executes_new_critic_strategy(self):
        from rea_task_store import RecoveryRequired
        c,m,t,loop=self.make();native=c.master.run;calls=[]
        def interrupted(tasks):
            result=native(tasks);calls.append(1)
            if len(calls)==2:raise RecoveryRequired('injected stop after native receipts')
            return result
        c.master.run=interrupted
        with patch.object(m,'complete',side_effect=self.response):first=loop.run()
        self.assertEqual(first['status'],'paused');self.assertEqual(len(t.actions),2)
        old_decisions=self.store.read(c.run_id,c.master.digest,'agent_decision');c.close()
        d,n,u,resumed=self.make(c.run_id)
        with patch.object(n,'complete',side_effect=self.response):again=resumed.run()
        self.assertEqual(again['budget']['followup_state'],'reviewed',again.get('reason'))
        self.assertEqual(u.actions,[XREF]);self.assertEqual(len(self.requests),7)
        self.assertTrue(all(e in self.store.read(c.run_id,c.master.digest,'agent_decision') for e in old_decisions))

    def test_interrupted_review_uses_saved_decision_without_second_inference(self):
        from rea_task_store import RecoveryRequired
        c,m,t,loop=self.make();native=c.journal.finish;cut=[]
        def interrupted(run,task,*args):
            if task=='stage-002/critic' and not cut:
                cut.append(True);raise RecoveryRequired('injected review receipt interruption')
            return native(run,task,*args)
        with patch.object(c.journal,'finish',side_effect=interrupted),patch.object(m,'complete',side_effect=self.response):first=loop.run()
        self.assertEqual(first['status'],'paused');c.close()
        d,n,u,resumed=self.make(c.run_id)
        with patch.object(n,'complete',side_effect=self.response):again=resumed.run()
        self.assertEqual(again['budget']['followup_state'],'reviewed',again.get('reason'))
        self.assertEqual(len(self.requests),7);self.assertEqual(u.actions,[XREF])

    def test_two_rounds_and_single_followup_remain_bounded_and_resumable(self):
        c,m,t,loop=self.make(rounds=2)
        reviews=[]
        disasm={'operation':'ida_disassemble','procedure':'0x401000'}
        functions={'operation':'ida_functions','procedure':''}
        def response(messages,schema,**kwargs):
            result=self.response(messages,schema,**kwargs);inp=json.loads(messages[-1]['content'])
            if inp['role'] in ('planner','analyst') and not inp.get('decision_constraints',{}).get('allowed_actions'):
                if ['ida_pseudocode','0x401000'] in inp['already_attempted']:result['value']['actions']=[XREF,disasm]
            if inp['role']=='critic':
                reviews.append(True)
                result['value']['actions']=[XREF] if len(reviews)==1 else [functions] if len(reviews)==2 else []
                if len(reviews)==2:result['value']['evidence_refs']=[e['id'] for e in inp['evidence'] if e['kind']=='tool_result'][-2:]
            return result
        with patch.object(m,'complete',side_effect=response):first=loop.run()
        self.assertEqual(first['budget']['normal_rounds_completed'],2,first.get('reason'))
        self.assertEqual(first['budget']['followup_state'],'reviewed',first.get('reason'))
        self.assertEqual(first['budget']['tool_calls'],5);self.assertEqual(len(self.requests),11)
        self.assertEqual(len(t.actions),5);self.assertEqual(len({json.dumps(a,sort_keys=True) for a in t.actions}),5)
        c.close(completed=True);d,n,u,resumed=self.make(c.run_id,rounds=2)
        with patch.object(n,'complete',side_effect=AssertionError('sealed workflow inferred again')):again=resumed.run()
        self.assertEqual(again['critic_assessment']['assessment'],'insufficient');self.assertEqual(u.actions,[])


if __name__=='__main__':unittest.main()
