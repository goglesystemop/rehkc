"""Portable contracts. Synthetic trace/OS proofs are explicitly test doubles."""
from concurrent.futures import Future
import json
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from rea_x64dbg_trace import parse_trace,branch,watchpoint,unwind
from rea_operations import Operation,OperationRegistry,fingerprint
from rea_model_adapter import object_schema
from rea_lab_worker import LabService,operation_id
from rea_lab_store import LabStore
from rea_task_store import RecoveryRequired,OwnershipLost


def native_record(*,ip=0x140001020,opcode=b'\xc3',tid=12):
    header=json.dumps(dict(ver=1,arch='x64',compression='')).encode()
    registers=[0]*172;registers[16]=ip
    return b'TRAC'+struct.pack('<I',len(header))+header+bytes((0,172,0,0x80|len(opcode)))+struct.pack('<I',tid)+opcode+bytes(172)+struct.pack('<'+'Q'*172,*registers)


class TraceContracts(unittest.TestCase):
    def test_native_full_context_parsed_independently(self):
        v=parse_trace(native_record(),0x140000000,SimpleNamespace(read=lambda a,b,c:b'\xc3'))
        self.assertEqual(v['count'],1);self.assertEqual(v['instructions'][0]['rva'],0x1020)
        self.assertEqual(v['instructions'][0]['branch']['kind'],'return')

    def test_corrupt_truncated_quota_module_or_thread_refused(self):
        raw=native_record();image=SimpleNamespace(read=lambda a,b,c:b'\xc3')
        for r in (b'',raw[:-1],raw[:8],native_record(tid=0),raw.replace(b'x64',b'x32')):
            with self.subTest(raw=len(r)),self.assertRaises((ValueError,struct.error)):
                parse_trace(r,0x140000000,image)
        with self.assertRaises(ValueError):parse_trace(raw,0x140000000,SimpleNamespace(read=lambda a,b,c:b'\x90'))
        with self.assertRaises(ValueError):parse_trace(raw,0x140000000,image,byte_limit=10)
        record=raw[8+struct.unpack_from('<I',raw,4)[0]:]
        with self.assertRaises(ValueError):parse_trace(raw+record,0x140000000,image,maximum=1)

    def test_branches_taken_and_not_taken(self):
        self.assertTrue(branch(b'\x75\xf5',0x104c,0x1043,{})['taken'])
        self.assertFalse(branch(b'\x75\xf5',0x104c,0x104e,{})['taken'])
        self.assertEqual(branch(b'\xe8\x07\0\0\0',0x1004,0x1010,{})['target'],0x1010)

    def test_valid_prefix_budget_is_partial_not_a_corrupt_file(self):
        from rea_x64dbg_trace import classify_coverage
        self.assertEqual(classify_coverage(64,64,returned=False)['reason'],'instruction_budget')
        self.assertTrue(classify_coverage(64,64,returned=False)['truncated'])
        self.assertFalse(classify_coverage(272,320,returned=True)['truncated'])
        for count,limit,closed in ((63,64,True),(65,64,True),(64,64,False)):
            with self.assertRaises(ValueError):classify_coverage(count,limit,returned=False,closed=closed)

    def test_watchpoint_sizes_alignment_and_types_fail_closed(self):
        for size in (1,2,4,8):self.assertEqual(watchpoint(0x2000,size,'r')['bytes'],size)
        for size,addr,kind in ((3,0x2000,'w'),(4,0x2001,'w'),(4,0x2000,'read'),(8,0,'w')):
            with self.assertRaises(ValueError):watchpoint(addr,size,kind)

    def test_unwind_failure_is_unresolved_not_guessed(self):
        def fail(r):raise ValueError('Unsupported metadata')
        result=unwind(SimpleNamespace(unwind_allocation=fail),0x140000000,0x140001020,0x100000,lambda p:0)
        self.assertEqual(result['trusted_frames'],0);self.assertFalse(result['complete'])
        self.assertIn('Unsupported',result['unresolved'])

    def test_no_model_memory_command_or_pid(self):
        from rea_agent_tools import validate_action
        from rea_x64dbg_advanced import OPERATION
        validate_action(dict(operation=OPERATION))
        for key in ('pid','script','rva','command','memory_write','job_name'):
            with self.assertRaises(ValueError):validate_action(dict(operation=OPERATION,**{key:'anything'}))


class ReconciliationContracts(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        target=self.root/'input';target.write_bytes(b'known inert unit data');self.sha=fingerprint(b'known inert unit data'.hex())
        import hashlib
        self.sha=hashlib.sha256(target.read_bytes()).hexdigest()
        key=self.root/'key';key.write_text('a'*64);key.chmod(0o600)
        self.store=LabStore(self.root/'state')
        reg=OperationRegistry();reg.register(Operation('analysis.x64dbg_behavior_trace','1',object_schema({}),lambda c,p:None,resource='owned-x64dbg',discover=lambda m,i:dict(ready=True)))
        self.service=LabService(self.store,reg,{self.sha:target},{'operator':dict(token_file=str(key),realm='operator',targets=[self.sha],operations=list(reg.operations),resource_reconcile=True)},start_dispatcher=False)
        self.run='a'*32;self.holder='b'*64;self.fence=self.store.claim_run(self.run,self.sha,'operator',self.holder)
        self.args=dict(run=self.run,holder=self.holder,fence=self.fence)
        self.doc=self.document('old');self.service.command('operator','submit',dict(self.args,document=self.doc))
        self.ident=self.doc['operation_id'];self.key=self.store.machine_id+'/owned-x64dbg'
        self.store.start(self.ident,[self.key]);self.store.unknown(self.ident,'Synthetic interrupted native handler')
        self.proof=dict(operation=self.ident,old_session=self.store.session,resources=[self.key],no_in_flight=True,unknown_preserved=True)
        self.service.registry.resource_inspector=lambda ident:dict(self.proof)

    def tearDown(self):self.service.close();self.store.close();self.tmp.cleanup()
    def document(self,task):
        return dict(operation_id=operation_id(self.store.worker_id,self.run,task,'analysis.x64dbg_behavior_trace',self.sha,{}),run_id=self.run,task_id=task,target_sha256=self.sha,operation='analysis.x64dbg_behavior_trace',parameters={},manifest_sha256=self.service.manifest,machine_id=self.store.machine_id)
    def call(self,method,**kwargs):return self.service.command('operator',method,dict(self.args,operation_id=self.ident,**kwargs))
    def recover(self):
        proof=self.call('resource_inspect')['proof_sha256']
        self.call('resource_reconcile',proof_sha256=proof)
        return self.call('resource_release',proof_sha256=proof)

    def test_unknown_retained_no_receipt_new_generation_admitted(self):
        with self.assertRaises(RecoveryRequired):self.service.command('operator','submit',dict(self.args,document=self.document('new')))
        value=self.recover()
        self.assertEqual(self.store.operation(self.ident)['state'],'unknown');self.assertIsNone(self.store.operation(self.ident)['receipt'])
        with self.assertRaises(RecoveryRequired):self.store.fetch(self.ident)
        self.service.command('operator','submit',dict(self.args,document=self.document('new')))
        self.assertTrue(self.store.start(self.document('new')['operation_id'],[self.key]))
        with self.assertRaises(OwnershipLost):self.store.complete(self.ident,{'late':'fake result'})
        with self.assertRaises(OwnershipLost):self.store.observe(self.ident,'late',{})
        self.assertEqual(self.call('resource_release',proof_sha256=value['proof_sha256']),value)
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM lab_events WHERE event=?',('resource_released',)).fetchone()[0],1)

    def test_active_future_or_active_state_cannot_release(self):
        self.service.active[self.ident]=Future()
        with self.assertRaises(RecoveryRequired):self.call('resource_inspect')
        self.service.active.clear()
        with self.store.transaction():self.store.db.execute("UPDATE lab_operations SET state='running' WHERE id=?",(self.ident,))
        with self.assertRaises(RecoveryRequired):self.call('resource_inspect')

    def test_wrong_proof_wrong_realm_and_stale_fence(self):
        self.call('resource_inspect')
        with self.assertRaises(RecoveryRequired):self.call('resource_reconcile',proof_sha256='0'*64)
        with self.assertRaises(OwnershipLost):self.service.command('operator','resource_inspect',dict(self.args,operation_id=self.ident,fence=self.fence-1))
        self.service.clients['operator']['resource_reconcile']=False
        with self.assertRaises(PermissionError):self.call('resource_inspect')

    def test_phase_order_and_changed_ownership_refused(self):
        sha=fingerprint(self.proof)
        with self.assertRaises(RecoveryRequired):self.call('resource_release',proof_sha256=sha)
        self.call('resource_inspect');self.proof['old_session']='another'
        with self.assertRaises(RecoveryRequired):self.call('resource_reconcile',proof_sha256=sha)

    def test_same_old_operation_never_restarted_after_release(self):
        self.recover();result=self.service.command('operator','submit',dict(self.args,document=self.doc))
        self.assertEqual(result['state'],'unknown');self.assertFalse(self.store.start(self.ident,[self.key]))


    def native_journal(self):
        current=dict(pid=10,boot_guid='boot',created_filetime=10,sid='service',session_id=0)
        for role,pid in (('target',11),('debugger',12)):
            identity=dict(current,pid=pid,created_filetime=pid)
            intent=dict(job_name='Local\\REA-debug-'+str(pid)*16,executor=current,kill_on_close=True,noninherited=True,maximum_processes=1)
            source=dict(identity=identity,executor=current,job_name=intent['job_name'],job_id=str(pid),kill_on_close=True,held_handle_verified=True)
            self.store.event(self.ident,'x64dbg_'+role+'_started_intent',intent)
            self.store.event(self.ident,'x64dbg_'+role+'_started',source)
            self.store.event(self.ident,'x64dbg_job_closed',dict(identity=identity,executor=current,job_name=intent['job_name'],verified=True))
        return SimpleNamespace(identity=lambda:current,exited=lambda identity:True,job_absent=lambda name:True)

    def test_native_proof_requires_job_death_and_closed_handle_or_dead_executor(self):
        from rea_lab_reconciliation import inspect_debugger
        processes=self.native_journal()
        proof=inspect_debugger(self.store,self.ident,processes)
        self.assertEqual(len(proof['native']),2)
        processes.job_absent=lambda name:False
        with self.assertRaises(RecoveryRequired):inspect_debugger(self.store,self.ident,processes)
        processes.job_absent=lambda name:True;processes.exited=lambda identity:False
        with self.assertRaises(RecoveryRequired):inspect_debugger(self.store,self.ident,processes)

    def test_missing_ownership_or_wrong_boot_remains_reserved(self):
        from rea_lab_reconciliation import inspect_debugger
        processes=self.native_journal()
        with self.store.transaction():
            self.store.db.execute("DELETE FROM lab_events WHERE operation=? AND event='x64dbg_job_closed'",(self.ident,))
        with self.assertRaises(RecoveryRequired):inspect_debugger(self.store,self.ident,processes)
        processes.identity=lambda:dict(pid=20,boot_guid='other-boot',sid='service',session_id=0)
        with self.assertRaises(RecoveryRequired):inspect_debugger(self.store,self.ident,processes)
        self.assertEqual(self.store.db.execute('SELECT operation FROM lab_resources WHERE key=?',(self.key,)).fetchone()[0],self.ident)



class LocalResourceMirror(unittest.TestCase):
    def test_unknown_local_task_stays_unknown_while_new_task_can_proceed(self):
        from rea_orchestrator import EvidenceStore
        from rea_run_coordinator import RunCoordinator
        from rea_durable_analysis import local_authority
        from rea_operations import Invocation
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);target=root/'benign';target.write_bytes(b'known source fixture data')
            store=EvidenceStore(root/'evidence.sqlite');registry=OperationRegistry()
            registry.register(Operation('analysis.owned','1',object_schema({}),lambda c,p:None,effect='temporary',resource='owned-test',discover=lambda m,i:dict(ready=True)))
            coordinator=RunCoordinator(target,store,registry,local_authority(registry),window_seconds=30)
            inv=Invocation('analysis.owned')
            def cut(ctx,p):raise RecoveryRequired('Synthetic native interruption')
            try:
                with self.assertRaises(RecoveryRequired):coordinator.execute('old',inv,handler=cut)
                with self.assertRaises(RecoveryRequired):coordinator.execute('new',inv,handler=lambda c,p:42)
                journal=coordinator.journal;run=coordinator.run_id
                resources=journal.tasks(run)['old']['spec']['resources']
                with self.assertRaises(RecoveryRequired):journal.release_attested_resources(run,'old',coordinator.owner,coordinator.fence,{'synthetic':'proof'},['wrong-resource'])
                ref=journal.release_attested_resources(run,'old',coordinator.owner,coordinator.fence,{'synthetic':'proof'},resources)
                self.assertEqual(journal.release_attested_resources(run,'old',coordinator.owner,coordinator.fence,{'synthetic':'proof'},resources),ref)
                self.assertEqual(coordinator.execute('new',inv,handler=lambda c,p:42),42)
                self.assertEqual(journal.tasks(run)['old']['state'],'unknown')
                self.assertIsNone(journal.tasks(run)['old']['receipt'])
                with self.assertRaises(OwnershipLost):journal.finish(run,'old',coordinator.owner,coordinator.fence,'late',[])
                self.assertEqual(len(store.read(run,coordinator.master.digest,'lab_resource_release')),1)
            finally:coordinator.close();store.close()

    def test_advanced_critic_followup_is_novel_and_evidence_gated(self):
        from rea_llm_orchestration import LlmAnalysis,action_key
        from rea_model_adapter import LocalModelAdapter
        from rea_orchestrator import MasterOrchestrator,EvidenceStore
        from rea_x64dbg_advanced import OPERATION
        from rea_x64dbg import SCOPE
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);target=root/'data';target.write_bytes(b'inert source')
            store=EvidenceStore(root/'evidence.sqlite')
            try:
                master=MasterOrchestrator(target,store,timeout=30)
                model=LocalModelAdapter('lmstudio','http://127.0.0.1:1234','test-double')
                tools=SimpleNamespace(input_scope=SCOPE,debug_operation=OPERATION,ida=None,sandbox=None,capabilities={'operations':{'analysis.'+OPERATION:{}}})
                loop=LlmAnalysis(master,model,tools,'Observe memory and loop')
                ref=master.record('analyst','tool_result',dict(action={'operation':'ghidra_fixture'}))
                action={'operation':OPERATION};decision=dict(assessment='insufficient',actions=[action],evidence_refs=[ref])
                critic=master.record('critic','agent_decision',dict(decision=decision))
                self.assertEqual(loop.followup_candidates(decision,critic)[0],[action])
                loop.attempted.add(action_key(action));self.assertEqual(loop.followup_candidates(decision,critic)[0],[])
            finally:store.close()


if __name__=='__main__':unittest.main()
