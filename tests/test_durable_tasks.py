"""Real SQLite/thread/process recovery; model and remote side effects explicitly simulated."""
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_operations import Authority,Invocation,Operation,OperationRegistry
from rea_model_adapter import object_schema
from rea_orchestrator import EvidenceStore,Task,Context
from rea_task_store import TaskStore,RecoveryRequired,OwnershipLost,BudgetExhausted,process_identity
from rea_run_coordinator import RunCoordinator,local_discovery,local_read_recovery
from rea_durable_analysis import registry_for,local_authority,static_tasks,analyze_durable


class DurableTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        self.target=self.root/'known.elf';self.target.write_bytes(b'\x7fELF'+bytes(60)+b'known harmless text\0')
        self.store=EvidenceStore(self.root/'evidence.sqlite');self.opened=[]

    def tearDown(self):
        for c in reversed(self.opened):c.close()
        self.store.close();self.tmp.cleanup()

    def coordinator(self,registry=None,**kwargs):
        registry=registry or registry_for()
        c=RunCoordinator(self.target,self.store,registry,local_authority(registry),window_seconds=5,**kwargs)
        self.opened.append(c);return c

    def custom(self,handler=lambda ctx,p:None,**kwargs):
        r=OperationRegistry()
        r.register(Operation('test.operation','1',object_schema({}),handler,discover=local_discovery,**kwargs))
        return r

    def test_static_specialists_resume_without_reexecution(self):
        c=self.coordinator();report=c.master.run(static_tasks());run=c.run_id
        self.assertEqual(report['status'],'completed');old=self.store.read(run,c.master.digest)
        c.close(completed=True)
        d=self.coordinator(run_id=run)
        with patch('rea_orchestration.StaticAnalysis',side_effect=AssertionError('completed work replayed')):
            again=d.master.run(static_tasks())
        self.assertEqual(again['status'],'completed');self.assertEqual(old,again['evidence'])
        self.assertTrue(all(x['attempts']==1 for x in d.journal.tasks(run).values()))

    def test_atomic_receipt_rollback_leaves_no_false_completion(self):
        c=self.coordinator();inv=Invocation('core.headers')
        c.journal.add(c.run_id,'step',c.specification(inv));c.journal.claim(c.run_id,'step',c.owner,c.fence)
        before=self.store.read(c.run_id,c.master.digest)
        with patch.object(c.journal,'_event',side_effect=RuntimeError('crash before transaction commit')):
            with self.assertRaises(RuntimeError):c.journal.finish(c.run_id,'step',c.owner,c.fence,{},[])
        self.assertEqual(c.journal.tasks(c.run_id)['step']['state'],'running')
        self.assertEqual(before,self.store.read(c.run_id,c.master.digest))

    def test_checkpoint_corruption_fails_closed(self):
        c=self.coordinator();run=c.run_id
        c.journal.checkpoint(run,'state',{'done':True},c.owner,c.fence);c.close()
        self.store.db.execute("UPDATE durable_checkpoints SET payload='{}' WHERE run=?",(run,));self.store.db.commit()
        with self.assertRaises(RecoveryRequired):self.coordinator(run_id=run)

    def test_target_hash_change_rejects_resume(self):
        c=self.coordinator();run=c.run_id;c.close();self.target.write_bytes(b'different target')
        with self.assertRaises(RecoveryRequired):self.coordinator(run_id=run)

    def test_tool_version_change_rejects_resume(self):
        r=self.custom();c=self.coordinator(r);run=c.run_id;c.close()
        other=OperationRegistry();other.register(replace(r.operations['test.operation'],version='2'))
        with self.assertRaises(RecoveryRequired):self.coordinator(other,run_id=run)

    def test_same_process_cannot_steal_run_after_expired_heartbeat(self):
        c=self.coordinator();self.store.db.execute('UPDATE durable_runs SET heartbeat=0 WHERE id=?',(c.run_id,));self.store.db.commit()
        with self.assertRaises(OwnershipLost):self.coordinator(run_id=c.run_id)

    def test_foreign_host_owner_is_not_declared_dead(self):
        c=self.coordinator();c.close();owner=process_identity();owner['host']='unreachable-other-host'
        self.store.db.execute('UPDATE durable_runs SET owner=? WHERE id=?',(json.dumps(owner),c.run_id));self.store.db.commit()
        with self.assertRaises(OwnershipLost):self.coordinator(run_id=c.run_id)

    def test_two_connections_claim_only_one_attempt(self):
        c=self.coordinator();c.journal.add(c.run_id,'one',c.specification(Invocation('core.headers')))
        second=EvidenceStore(self.root/'evidence.sqlite');journal=TaskStore(second);barrier=threading.Barrier(2);out=[]
        def worker(j):
            barrier.wait();out.append(j.claim(c.run_id,'one',c.owner,c.fence))
        a=threading.Thread(target=worker,args=(c.journal,));b=threading.Thread(target=worker,args=(journal,))
        try:a.start();b.start();a.join();b.join();self.assertEqual(sorted(out),[False,True])
        finally:second.close()

    def test_stale_owner_cannot_publish_or_complete(self):
        c=self.coordinator();c.journal.add(c.run_id,'one',c.specification(Invocation('core.headers')))
        c.journal.claim(c.run_id,'one',c.owner,c.fence)
        self.store.db.execute('UPDATE durable_runs SET fence=fence+1 WHERE id=?',(c.run_id,));self.store.db.commit()
        try:
            with self.assertRaises(OwnershipLost):c.master.record('old','observation',{})
            with self.assertRaises(OwnershipLost):c.journal.finish(c.run_id,'one',c.owner,c.fence,{},[])
        finally:
            self.store.db.execute('UPDATE durable_runs SET fence=fence-1 WHERE id=?',(c.run_id,));self.store.db.commit()

    def test_duplicate_idempotency_key_and_changed_parameters_rejected(self):
        c=self.coordinator();inv=Invocation('core.headers',idempotency_key='same')
        c.journal.add(c.run_id,'a',c.specification(inv))
        with self.assertRaises(ValueError):c.journal.add(c.run_id,'b',c.specification(inv))
        with self.assertRaises(RecoveryRequired):c.journal.add(c.run_id,'a',c.specification(Invocation('core.strings',idempotency_key='same')))

    def test_dependency_check_cannot_be_bypassed_via_execute(self):
        c=self.coordinator()
        with self.assertRaises(RecoveryRequired):c.execute('dependent',Invocation('core.validator'),dependencies=('not-done',))
        self.assertEqual(c.journal.tasks(c.run_id)['dependent']['attempts'],0)

    def test_concurrent_resource_held_across_runs_and_unknown_outcome(self):
        r=self.custom(resource='shared-native',effect='temporary')
        a=self.coordinator(r);b=self.coordinator(r)
        a.journal.add(a.run_id,'a',a.specification(Invocation('test.operation')))
        b.journal.add(b.run_id,'b',b.specification(Invocation('test.operation')))
        self.assertTrue(a.journal.claim(a.run_id,'a',a.owner,a.fence))
        a.journal.fail(a.run_id,'a',a.owner,a.fence,ConnectionError('lost remote response'))
        self.assertFalse(b.journal.claim(b.run_id,'b',b.owner,b.fence))
        self.assertEqual(a.journal.tasks(a.run_id)['a']['state'],'unknown')

    def test_uncertain_side_effect_not_retried_even_if_operator_approves(self):
        calls=[]
        def handler(ctx,p):calls.append(1);raise ConnectionError('response lost')
        r=self.custom(handler,effect='persistent');c=self.coordinator(r);run=c.run_id
        with self.assertRaises(ConnectionError):c.execute('install',Invocation('test.operation'))
        c.close();d=self.coordinator(r,run_id=run);d.journal.approve(run,'install','review plan')
        with self.assertRaises(RecoveryRequired):d.execute('install',Invocation('test.operation'))
        self.assertEqual(calls,[1]);self.assertEqual(d.journal.tasks(run)['install']['state'],'approval_required')

    def test_independent_receipt_can_reconcile_without_reexecuting(self):
        calls=[]
        def handler(ctx,p):calls.append(1);raise ConnectionError('lost response')
        def recover(m,inv,row):
            ref=m.record('independent-verifier','reconciliation',{'verified':True,'simulation':True})
            return dict(state='complete',reason='independent fixture state check',result={'installed':True},evidence_refs=[ref])
        r=self.custom(handler,effect='persistent',recover=recover);c=self.coordinator(r);run=c.run_id
        with self.assertRaises(ConnectionError):c.execute('install',Invocation('test.operation'))
        c.close();d=self.coordinator(r,run_id=run)
        self.assertEqual(d.execute('install',Invocation('test.operation')),{'installed':True})
        self.assertEqual(calls,[1]);self.assertEqual(d.journal.tasks(run)['install']['attempts'],1)

    def test_unverified_reconciliation_cannot_fabricate_completion(self):
        def recover(m,i,r):return dict(state='complete',reason='claimed',result={},evidence_refs=[])
        r=self.custom(lambda c,p:(_ for _ in ()).throw(ConnectionError()),recover=recover)
        c=self.coordinator(r)
        with self.assertRaises(ConnectionError):c.execute('a',Invocation('test.operation'))
        with self.assertRaises(RecoveryRequired):c.execute('a',Invocation('test.operation'))
        self.assertNotEqual(c.journal.tasks(c.run_id)['a']['state'],'completed')

    def test_routine_authorized_operation_does_not_require_per_step_approval(self):
        calls=[];c=self.coordinator(self.custom(lambda c,p:calls.append(1),effect='persistent'))
        c.execute('a',Invocation('test.operation'));c.execute('a',Invocation('test.operation'))
        self.assertEqual(calls,[1])

    def test_destructive_operation_requires_concrete_approval(self):
        calls=[];c=self.coordinator(self.custom(lambda c,p:calls.append(1),effect='destructive'))
        with self.assertRaises(RecoveryRequired):c.execute('delete',Invocation('test.operation'))
        self.assertFalse(calls);c.journal.approve(c.run_id,'delete','Authorized test fixture deletion')
        c.execute('delete',Invocation('test.operation'));self.assertEqual(calls,[1])

    def test_authority_cannot_be_expanded_by_approval(self):
        c=self.coordinator(self.custom())
        with self.assertRaises(RecoveryRequired):c.execute('a',Invocation('test.operation',machine='other-machine'))
        c.journal.approve(c.run_id,'a','still outside scope')
        with self.assertRaises(RecoveryRequired):c.execute('a',Invocation('test.operation',machine='other-machine'))

    def test_parameter_scopes_and_privilege_checked(self):
        op=Operation('file.read','1',object_schema({'path':{'type':'string'}}),None,privilege='root')
        authority=Authority('operator',{'lab-a':{'operations':['file.read'],'privileges':['user'],
            'parameter_schemas':{'file.read':object_schema({'path':{'type':'string','pattern':r'/approved/[a-z]+'}})}}})
        self.assertFalse(authority.permits(Invocation('file.read',{'path':'/approved/a'},'lab-a'),op))
        authority.grants['lab-a']['privileges'].append('root')
        self.assertTrue(authority.permits(Invocation('file.read',{'path':'/approved/a'},'lab-a'),op))
        self.assertFalse(authority.permits(Invocation('file.read',{'path':'/etc/shadow'},'lab-a'),op))

    def test_registry_mutation_during_run_rejected(self):
        r=self.custom();c=self.coordinator(r);r.operations['test.operation'].schema['extra']=True
        with self.assertRaises(RecoveryRequired):c.execute('a',Invocation('test.operation'))

    def test_budget_and_attempt_history_survive_resume(self):
        r=self.custom();c=self.coordinator(r,budgets={'model_calls':1,'tokens':12});run=c.run_id
        c.execute('a',Invocation('test.operation'),charges={'model_calls':1,'tokens':12});c.close()
        d=self.coordinator(r,run_id=run)
        with self.assertRaises(BudgetExhausted):d.execute('b',Invocation('test.operation'),charges={'model_calls':1})
        self.assertEqual(d.journal.run(run)['consumed']['tokens'],12)
        self.assertEqual(d.journal.run(run)['consumed']['model_calls'],1)

    def test_retry_budget_prevents_infinite_recovery(self):
        r=self.custom(lambda c,p:(_ for _ in ()).throw(MemoryError('injected memory exhaustion')),recover=local_read_recovery)
        c=self.coordinator(r)
        for _ in range(2):
            with self.assertRaises(MemoryError):c.execute('a',Invocation('test.operation'))
        with self.assertRaises(RecoveryRequired):c.execute('a',Invocation('test.operation'))
        self.assertEqual(c.journal.tasks(c.run_id)['a']['attempts'],2)

    def test_deterministic_failure_is_not_automatically_retried(self):
        r=self.custom(lambda c,p:(_ for _ in ()).throw(ValueError('malformed data')),recover=local_read_recovery)
        c=self.coordinator(r)
        with self.assertRaises(ValueError):c.execute('a',Invocation('test.operation'))
        with self.assertRaises(RecoveryRequired):c.execute('a',Invocation('test.operation'))
        self.assertEqual(c.journal.tasks(c.run_id)['a']['attempts'],1)

    def test_interrupted_local_compute_can_retry_on_resume(self):
        attempts = []

        def compute(ctx, _):
            attempts.append(ctx.master.run_id)
            if len(attempts) == 1:
                raise KeyboardInterrupt()
            return 'correlated'

        registry = self.custom(compute, effect='compute', recover=local_read_recovery)
        invocation = Invocation('test.operation')
        first = self.coordinator(registry)
        with self.assertRaises(KeyboardInterrupt):
            first.execute('correlation', invocation)
        self.assertEqual(first.journal.tasks(first.run_id)['correlation']['state'], 'failed')
        first.close()

        resumed = self.coordinator(registry, run_id=first.run_id)
        self.assertEqual(resumed.execute('correlation', invocation), 'correlated')
        row = resumed.journal.tasks(resumed.run_id)['correlation']
        self.assertEqual((row['state'], row['attempts']), ('completed', 2))
        self.assertEqual(attempts, [first.run_id, first.run_id])

    def test_pause_and_resource_discovery_mismatch(self):
        c=self.coordinator();c.journal.set_state(c.run_id,'paused','operator pause')
        with self.assertRaises(RecoveryRequired):c.master.check()
        c.close()
        r=self.custom();r.operations['test.operation']=replace(r.operations['test.operation'],discover=lambda m,i:{'ready':False})
        d=self.coordinator(r)
        with self.assertRaises(RecoveryRequired):d.execute('a',Invocation('test.operation'))
        self.assertEqual(d.journal.tasks(d.run_id)['a']['attempts'],0)

    def test_evidence_hash_corruption_rejects_resume(self):
        c=self.coordinator();c.master.run(static_tasks());run=c.run_id;c.close()
        self.store.db.execute("UPDATE evidence SET payload='{}' WHERE id=(SELECT min(id) FROM evidence WHERE run=?)",(run,));self.store.db.commit()
        with self.assertRaises(ValueError):self.coordinator(run_id=run)

    def test_prior_unrelated_evidence_is_not_modified(self):
        self.store.append('prior','a'*64,'other','observation',{'old':True})
        before=self.store.read('prior','a'*64)
        c=self.coordinator();c.master.run(static_tasks())
        self.assertEqual(before,self.store.read('prior','a'*64))

    def test_control_checkpoint_atomic_and_replayed(self):
        c=self.coordinator();calls=[]
        def callback():calls.append(1);return c.master.record('control','observation',{'safe':True})
        first=c.once('control-1',callback);self.assertEqual(c.once('control-1',callback),first)
        self.assertEqual(calls,[1]);run=c.run_id;c.close();d=self.coordinator(run_id=run)
        self.assertEqual(d.once('control-1',callback),first)

    def test_foreign_evidence_rejected_before_any_side_effect(self):
        ref=self.store.append('other','f'*64,'external','observation',{})
        calls=[];c=self.coordinator(self.custom(lambda ctx,p:calls.append(True),effect='persistent'))
        with self.assertRaises(RecoveryRequired):c.execute('a',Invocation('test.operation',evidence_refs=(ref,)))
        self.assertFalse(calls);self.assertEqual(c.journal.tasks(c.run_id)['a']['attempts'],0)

    def test_operator_budget_extension_is_audited_and_preserves_usage(self):
        c=self.coordinator();c.journal.reserve(c.run_id,c.owner,c.fence,tokens=10)
        before=c.journal.run(c.run_id)
        c.journal.extend_budget(c.run_id,{'tokens':25},'Known additional validation requires 25 tokens')
        after=c.journal.run(c.run_id)
        self.assertEqual(after['consumed'],before['consumed']);self.assertEqual(after['budgets']['tokens'],before['budgets']['tokens']+25)
        with self.assertRaises(ValueError):c.journal.extend_budget(c.run_id,{'tokens':-10},'invalid')

    def test_graceful_release_of_incomplete_attempt_keeps_unknown_reservation(self):
        r=self.custom(resource='external',effect='temporary');c=self.coordinator(r)
        c.journal.add(c.run_id,'a',c.specification(Invocation('test.operation')));c.journal.claim(c.run_id,'a',c.owner,c.fence)
        run=c.run_id;c.close()
        self.assertEqual(c.journal.tasks(run)['a']['state'],'unknown')
        d=self.coordinator(r,run_id=run)
        with self.assertRaises(RecoveryRequired):d.execute('a',Invocation('test.operation'))
        self.assertTrue(self.store.db.execute('SELECT 1 FROM durable_resources WHERE run=?',(run,)).fetchone())

    def test_paused_run_cannot_claim_even_if_owner_is_valid(self):
        c=self.coordinator();c.journal.add(c.run_id,'a',c.specification(Invocation('core.headers')))
        c.journal.set_state(c.run_id,'paused','operator pause')
        with self.assertRaises(RecoveryRequired):c.journal.claim(c.run_id,'a',c.owner,c.fence)
        self.assertEqual(c.journal.tasks(c.run_id)['a']['attempts'],0)

    def test_real_local_deadline_can_resume_a_bounded_read(self):
        flag=self.root/'first-attempt'
        def work(ctx,p):
            if not flag.exists():
                flag.write_text('interrupted read')
                while True:ctx.check();time.sleep(.005)
            ctx.publish('observation',{'recovered':True})
        r=self.custom(work,recover=local_read_recovery)
        # Allow SQLite fsync/startup under load, but still exercise a real bounded deadline.
        c=RunCoordinator(self.target,self.store,r,local_authority(r),window_seconds=.5);self.opened.append(c)
        with self.assertRaises(RuntimeError):c.execute('a',Invocation('test.operation'))
        c.close();d=self.coordinator(r,run_id=c.run_id)
        d.execute('a',Invocation('test.operation'))
        self.assertEqual(d.journal.tasks(c.run_id)['a']['state'],'completed')
        self.assertEqual(d.journal.tasks(c.run_id)['a']['attempts'],2)


if __name__=='__main__':unittest.main()
