"""Production client/import path against real local RPC; model/native fixtures simulated."""
import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app'),str(Path(__file__).parent)]
from rea_lab_store import LabStore
from rea_lab_worker import LabService,serve
from rea_lab_client import LabTools
from rea_operations import Operation,OperationRegistry,Invocation
from rea_model_adapter import LocalModelAdapter,object_schema
from rea_orchestrator import EvidenceStore,Context,Task
from rea_run_coordinator import RunCoordinator
from rea_durable_analysis import registry_for,local_authority,configuration_for
from rea_llm_orchestration import LlmAnalysis
from rea_task_store import RecoveryRequired
from test_critic_followup import FixtureTools,PSEUDO,GHIDRA,XREF


def discover(master,inv):return {'ready':True}


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='rea-lab-recovery-');self.root=Path(self.tmp.name)
        self.target=self.root/'known';self.target.write_bytes(b'known inert fixture');self.sha=hashlib.sha256(self.target.read_bytes()).hexdigest()
        key=self.root/'key';key.write_text('a'*64);key.chmod(0o600)
        self.store=LabStore(self.root/'worker');self.evidence=EvidenceStore(self.root/'client.sqlite');self.fixture=FixtureTools()
        registry=OperationRegistry()
        for name in ('ida_pseudocode','ghidra_decompile','ida_xrefs'):
            def work(ctx,params,name=name):
                proxy=copy.copy(ctx)
                proxy.publish=lambda kind,payload,parents=():ctx.publish(kind,payload,[p for p in parents if p is not None])
                return self.fixture.execute(proxy,dict(operation=name,**params))
            registry.register(Operation('analysis.'+name,'1',object_schema({'procedure':{'type':'string','maxLength':256}}),work,
                effect='temporary',resource='ghidra' if name=='ghidra_decompile' else 'ida',discover=discover))
        clients={'test':dict(token_file=str(key),realm='test',targets=[self.sha],operations=list(registry.operations))}
        self.service=LabService(self.store,registry,{self.sha:self.target},clients)
        endpoint='unix:'+str(self.root/'socket');self.server,self.cleanup=serve(self.service,endpoint)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        self.profile=dict(endpoint=endpoint,client_id='test',token_file=str(key),expected_worker_id=self.store.worker_id)
        self.clients=[];self.coordinators=[];self.requests=[];self.review_count=0

    def tearDown(self):
        for c in reversed(self.coordinators):c.close()
        for c in self.clients:c.close()
        self.server.shutdown();self.server.server_close();self.thread.join();self.cleanup();self.service.close();self.store.close();self.evidence.close();self.tmp.cleanup()

    def make(self,run=None):
        tools=LabTools(self.profile);self.clients.append(tools)
        model=LocalModelAdapter('lmstudio','http://127.0.0.1:1234','simulated',context=16384)
        registry=registry_for(tools,model)
        c=RunCoordinator(self.target,self.evidence,registry,local_authority(registry),run_id=run,
            configuration=configuration_for(tools,model,'Inspect fixture',rounds=1),window_seconds=30,budgets={'tokens':1048576})
        self.coordinators.append(c)
        return c,tools,model,LlmAnalysis(c.master,model,tools,'Inspect fixture',rounds=1)

    def response(self,messages,schema,**kwargs):
        inp=json.loads(messages[-1]['content']);self.requests.append(inp)
        constraints=inp.get('decision_constraints',{});required=constraints.get('required_evidence_refs',[])
        refs=list(dict.fromkeys([*required,*[e['id'] for e in inp['evidence']][-2:]]))
        actions=[PSEUDO,GHIDRA] if inp['role'] in ('planner','analyst') else []
        if constraints.get('allowed_actions') is not None:actions=constraints['allowed_actions'][:1]
        if inp['role']=='critic':
            self.review_count+=1;actions=[XREF] if self.review_count==1 else []
            if self.review_count==1:refs=[e['id'] for e in inp['evidence'] if e['kind']=='tool_result'][-2:]
        return dict(value=dict(rationale='Simulated decision, real durable client/import',evidence_refs=refs,hypotheses=[],actions=actions,
            assessment='insufficient'),model='simulated',transport={'provider':'simulated'},usage={})

    def test_real_rpc_complete_workflow_and_completed_resume(self):
        c,tools,model,loop=self.make()
        with patch.object(model,'complete',side_effect=self.response):first=loop.run()
        self.assertIn('budget',first,first.get('reason'))
        self.assertEqual(first['budget']['followup_state'],'reviewed',first.get('reason'))
        self.assertEqual(len(self.fixture.actions),3);self.assertEqual(len(self.requests),7)
        self.assertEqual(len(self.evidence.read(c.run_id,c.master.digest,'lab_completion_receipt')),3)
        c.close(completed=True);tools.close()
        d,t,n,resumed=self.make(c.run_id)
        with patch.object(n,'complete',side_effect=AssertionError('model replayed')):again=resumed.run()
        self.assertEqual(again['critic_assessment']['assessment'],'insufficient');self.assertEqual(len(self.fixture.actions),3)

    def interrupted(self,point):
        c,tools,model,loop=self.make();native_finish=c.journal.finish;cut=[]
        def finish(run,task,*args):
            if task=='stage-001/analysis-tool-0' and not cut:
                cut.append(True);raise RecoveryRequired('simulated crash after atomic import before task receipt')
            return native_finish(run,task,*args)
        if point=='before-import':
            native_record=tools.record_result
            def record(ctx,action,*args):
                if action==PSEUDO and not cut:cut.append(True);raise RecoveryRequired('simulated disconnect before import')
                return native_record(ctx,action,*args)
            context=patch.object(tools,'record_result',side_effect=record)
        else:context=patch.object(c.journal,'finish',side_effect=finish)
        with context,patch.object(model,'complete',side_effect=self.response):first=loop.run()
        self.assertEqual(first['status'],'paused',first.get('reason'))
        before=self.evidence.read(c.run_id,c.master.digest);c.close();tools.close()
        d,t,n,resumed=self.make(c.run_id)
        with patch.object(n,'complete',side_effect=self.response):again=resumed.run()
        self.assertIn('budget',again,again.get('reason'))
        self.assertEqual(again['budget']['followup_state'],'reviewed',again.get('reason'))
        self.assertEqual(len(self.fixture.actions),3);self.assertEqual(self.fixture.actions.count(PSEUDO),1)
        self.assertEqual(len(self.evidence.read(c.run_id,c.master.digest,'lab_completion_receipt')),3)
        after={e['id']:e for e in again['evidence']};self.assertTrue(all(after[e['id']]==e for e in before))
        self.assertEqual(d.journal.tasks(c.run_id)['stage-001/analysis-tool-0']['attempts'],1)
        return d,t,again

    def test_disconnect_before_import_recovers_without_native_repeat(self):self.interrupted('before-import')

    def test_crash_after_import_before_receipt_does_not_duplicate_evidence(self):self.interrupted('after-import')

    def test_missing_operation_does_not_submit_during_reconciliation(self):
        c,t,m,loop=self.make();inv=Invocation('analysis.ida_pseudocode',{'procedure':'0x401000'})
        c.journal.add(c.run_id,'unknown',c.specification(inv));c.journal.claim(c.run_id,'unknown',c.owner,c.fence)
        c.close();t.close();d,u,n,resumed=self.make(c.run_id)
        with self.assertRaises(RecoveryRequired):d.execute('unknown',inv)
        self.assertEqual(self.fixture.actions,[])

    def test_wrong_receipt_identity_rejected_before_import(self):
        c,t,m,loop=self.make();inv=Invocation('analysis.ida_pseudocode',{'procedure':'0x401000'});c.journal.add(c.run_id,'native',c.specification(inv))
        t.bind(c.master);doc=t.document(c.master,'native',inv);t._call('submit',document=doc);packet=t.wait(c.master,doc)
        for key,value in [('run_id','wrong'),('operation_id','wrong'),('worker_id','wrong')]:
            bad=copy.deepcopy(packet);bad['receipt'][key]=value
            with self.assertRaises(RecoveryRequired):t.validate_packet(doc,bad)
        self.assertFalse(self.evidence.read(c.run_id,c.master.digest,'lab_completion_receipt'))

    def test_atomic_import_rolls_back_on_failure(self):
        c,t,m,loop=self.make();inv=Invocation('analysis.ida_pseudocode',{'procedure':'0x401000'})
        c.journal.add(c.run_id,'native',c.specification(inv));c.journal.claim(c.run_id,'native',c.owner,c.fence)
        ctx=Context(c.master,'native');ctx.operation_identity={'task':'native'}
        t.bind(c.master);doc=t.document(c.master,'native',inv);t._call('submit',document=doc);packet=t.wait(c.master,doc)
        old=c.master.store.append
        parent=c.master.record('planner','agent_decision',{})
        def append(run,target,agent,kind,*args):
            if kind=='tool_result':raise RuntimeError('injected import commit gap')
            return old(run,target,agent,kind,*args)
        with patch.object(c.master.store,'append',side_effect=append),self.assertRaises(RuntimeError):t.record_result(ctx,PSEUDO,packet,parent,())
        self.assertEqual(len(c.master.store.read(c.run_id,c.master.digest)),1)

    def test_final_failed_receipt_imports_failure_not_success(self):
        from rea_lab_worker import NativeOperationFailed
        c,t,m,loop=self.make();parent=c.master.record('planner','agent_decision',{})
        with patch.object(self.fixture,'execute',side_effect=NativeOperationFailed('known final missing function')):
            result=c.master.run([loop.tool_task(PSEUDO,parent,0)])
        self.assertEqual(result['status'],'completed')
        self.assertEqual(len(self.evidence.read(c.run_id,c.master.digest,'tool_failure')),1)
        self.assertEqual(self.evidence.read(c.run_id,c.master.digest,'tool_result'),[])

    def test_running_native_is_followed_without_second_submit(self):
        c,t,m,loop=self.make();parent=c.master.record('planner','agent_decision',{});gate=threading.Event();entered=threading.Event()
        original=self.fixture.execute
        def slow(ctx,action):entered.set();gate.wait(2);return original(ctx,action)
        with patch.object(self.fixture,'execute',side_effect=slow):
            with patch.object(t,'wait',side_effect=RecoveryRequired('lost after accepted submit')):
                with self.assertRaises(RecoveryRequired):c.master.run([loop.tool_task(PSEUDO,parent,0)])
            self.assertTrue(entered.wait(1));c.close();t.close();d,u,n,resumed=self.make(c.run_id)
            release=threading.Timer(.1,gate.set);release.start()
            try:result=d.master.run([resumed.tool_task(PSEUDO,parent,0)])
            finally:gate.set();release.join()
        self.assertEqual(result['status'],'completed');self.assertEqual(self.fixture.actions,[PSEUDO])
        self.assertEqual(d.journal.tasks(c.run_id)['stage-000/analysis-tool-0']['attempts'],1)

    def test_corrupt_import_mapping_does_not_duplicate_evidence(self):
        c,t,m,loop=self.make();parent=c.master.record('planner','agent_decision',{});task=loop.tool_task(PSEUDO,parent,0)
        c.master.run([task]);inv=task.invocation;doc=t.document(c.master,'stage-000/analysis-tool-0',inv)
        packet=t._call('fetch',operation_id=doc['operation_id']);before=self.evidence.read(c.run_id,c.master.digest)
        c.journal.db.execute("UPDATE durable_imports SET document='{}'");c.journal.db.commit()
        ctx=Context(c.master,'analysis-tool-0');ctx.operation_identity={'task':'stage-000/analysis-tool-0'}
        with self.assertRaises(RecoveryRequired):t.record_result(ctx,PSEUDO,packet,parent,())
        self.assertEqual(before,self.evidence.read(c.run_id,c.master.digest))

    def test_changed_result_bytes_fail_before_import(self):
        c,t,m,loop=self.make();inv=Invocation('analysis.ida_pseudocode',{'procedure':'0x401000'})
        c.journal.add(c.run_id,'native',c.specification(inv));t.bind(c.master);doc=t.document(c.master,'native',inv)
        t._call('submit',document=doc);packet=t.wait(c.master,doc);packet['body']['result']['result']['text']='tampered'
        with self.assertRaises(RecoveryRequired):t.validate_packet(doc,packet)


if __name__=='__main__':unittest.main()
