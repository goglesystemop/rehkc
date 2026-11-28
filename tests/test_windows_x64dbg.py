"""Portable W5-A admission, branch and correlation regression contracts."""
from copy import deepcopy
from pathlib import Path
import sys
import tempfile
import unittest
from types import SimpleNamespace

sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from rea_agent_tools import validate_action
from rea_debug_analysis import correlate
from rea_x64dbg import (ARCHIVE_SHA256, ENTRY, FIXTURE_SHA256, JCC, LIMITS, OPERATION, RELEASE, SCOPE,
                        expected, stage, validate_receipt, verify_case, verify_result)


def case(a,b,base=0x140000000):
    branch=a<7
    rvas=[ENTRY,JCC,0x100b if branch else 0x1005]
    return dict(input=[a,b],result=expected(a,b),hit_count=1,tid=10,branch_rva=JCC,
        branch_taken=branch,branch_flags=0x80 if branch else 0,
        rvas=rvas,instruction_addresses=[base+r for r in rvas],
        registers=dict(rip=base+ENTRY,rsp=0x100080,rax=0,rcx=a,rdx=b,flags=0),
        memory=dict(address=0x100080,bytes=8,value=base+0x10bd,page=0x100000,
                    region_base=0x100000,region_end=0x101000,failed_reads=0))


class DebuggerContracts(unittest.TestCase):
    def test_wrong_archive_refused_before_any_install_write(self):
        with tempfile.TemporaryDirectory() as directory:
            archive=Path(directory)/'wrong.zip';archive.write_bytes(b'wrong official archive')
            with self.assertRaises(PermissionError):
                stage(archive,Path(directory)/'runtime',None)
            self.assertFalse((Path(directory)/'runtime').exists())

    def test_critic_debugger_followup_needs_progress_and_never_repeats(self):
        from rea_llm_orchestration import LlmAnalysis, action_key
        from rea_model_adapter import LocalModelAdapter
        from rea_orchestrator import EvidenceStore, MasterOrchestrator
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            target=root/'fixture';target.write_bytes(b'benign inert data')
            store=EvidenceStore(root/'evidence.sqlite')
            try:
                master=MasterOrchestrator(target,store,timeout=30)
                model=LocalModelAdapter('lmstudio','http://127.0.0.1:1234','fixture-only')
                tools=SimpleNamespace(input_scope=SCOPE,ida=None,sandbox=None,
                                      capabilities={'operations':{'analysis.'+OPERATION:{}}})
                loop=LlmAnalysis(master,model,tools,'Observe a branch')
                ref=master.record('analyst','tool_result',dict(action={'operation':'frida_attach_trace'}))
                action={'operation':OPERATION}
                decision=dict(assessment='insufficient',actions=[action],evidence_refs=[ref])
                critic=master.record('critic','agent_decision',{'decision':decision})
                self.assertEqual(loop.followup_candidates(decision,critic)[0],[action])
                self.assertEqual(loop.followup_candidates(decision,critic,ref)[0],[])
                loop.attempted.add(action_key(action))
                self.assertEqual(loop.followup_candidates(decision,critic)[0],[])
                loop.attempted.clear();loop.followup_used=True
                self.assertEqual(loop.followup_candidates(decision,critic)[0],[])
            finally:
                store.close()

    def test_model_has_only_typed_owned_operation(self):
        validate_action(dict(operation=OPERATION))
        for args in (dict(pid=4),dict(command='attach 4'),dict(script='x'),dict(rva=ENTRY),dict(memory_write=1)):
            with self.assertRaises(ValueError):
                validate_action(dict(operation=OPERATION,**args))

    def test_both_branch_paths_and_independent_oracle(self):
        for a,b in ((1,4),(7,3)):
            verify_case(case(a,b),0x140000000,a,b)
        self.assertEqual(expected(1,4),-1)
        self.assertEqual(expected(7,3),24)

    def test_wrong_inputs_registers_rva_flags_or_hit_refused(self):
        for field,value in (('input',[2,4]),('result',7),('tid',0),('hit_count',0),
                            ('branch_taken',False),('branch_flags',0),('branch_rva',0x1004),
                            ('rvas',[ENTRY,JCC,0x1005]),('instruction_addresses',[1,2,3])):
            with self.subTest(field=field), self.assertRaises(ValueError):
                verify_case(dict(case(1,4),**{field:value}),0x140000000,1,4)
        row=case(1,4);row['registers']['rcx']=3
        with self.assertRaises(ValueError):verify_case(row,0x140000000,1,4)

    def test_stack_reads_require_one_complete_private_page(self):
        for field,value in (('bytes',4),('failed_reads',1),('value',0),('address',0x100088),
                            ('region_end',0x100082),('page',0x200000)):
            row=case(1,4);row['memory'][field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):
                verify_case(row,0x140000000,1,4)

    def test_changed_base_refused(self):
        with self.assertRaises(ValueError):
            verify_case(case(1,4),0x150000000,1,4)

    def test_runtime_scope_trace_limits_and_cleanup(self):
        from rea_operations import fingerprint
        files={'headless.exe':'a'*64}
        row=dict(schema='rea.x64dbg-owned-debug/1',operation_id='b'*64,target_sha256=FIXTURE_SHA256,
            module=dict(name='input.exe',base=0x140000000,rva=ENTRY),limits=LIMITS,
            runtime=dict(backend='x64dbg-headless',release=RELEASE,archive_sha256=ARCHIVE_SHA256,
                         files_sha256=fingerprint(files),debugger_sha256=files['headless.exe'],plugins=[]),
            cases=[case(1,4),case(7,3)],coverage=dict(truncated=False,timed_out=False,steps=4),
            cleanup=dict(target_exit=0,debugger_exit=0,target_exit_verified=True,debugger_exit_verified=True))
        verify_result(row,'b'*64,files)
        for bad in (dict(row,target_sha256='0'*64),dict(row,operation_id='0'*64),
                    dict(row,runtime=dict(row['runtime'],release='wrong')),
                    dict(row,runtime=dict(row['runtime'],debugger_sha256='0'*64)),
                    dict(row,coverage=dict(truncated=True,timed_out=False,steps=4)),
                    dict(row,coverage=dict(truncated=False,timed_out=True,steps=4)),
                    dict(row,cleanup=dict(row['cleanup'],target_exit=91)),
                    dict(row,cleanup=dict(row['cleanup'],debugger_exit=1)),
                    dict(row,cleanup=dict(row['cleanup'],target_exit_verified=False))):
            with self.assertRaises(ValueError):verify_result(bad,'b'*64,files)

    def test_wrong_process_generation_service_or_artifact_chain_refused(self):
        from rea_operations import fingerprint
        from rea_task_store import RecoveryRequired
        files={'headless.exe':'a'*64}
        runtime=dict(backend='x64dbg-headless',release=RELEASE,archive_sha256=ARCHIVE_SHA256,
                     files_sha256=fingerprint(files),debugger_sha256=files['headless.exe'],plugins=[])
        def process(pid,path):
            return dict(identity=dict(schema='rea.windows-process/1',session_id=0,sid='service',
                boot_guid='boot',created_filetime=100+pid,pid=pid,image_path_sha256=path),job_id=str(pid))
        value=dict(schema='rea.x64dbg-owned-debug/1',operation_id='b'*64,target_sha256=FIXTURE_SHA256,
            module=dict(name='input.exe',base=0x140000000,rva=ENTRY),limits=LIMITS,runtime=runtime,
            cases=[case(1,4),case(7,3)],coverage=dict(truncated=False,timed_out=False,steps=4),
            target=process(10,'target'),debugger=process(11,'debugger'),
            cleanup=dict(target_exit=0,debugger_exit=0,target_exit_verified=True,debugger_exit_verified=True))
        service=dict(sid='service',role='executor',session_id=0)
        execution=dict(code_identity='code',configuration_sha256='config',service=service,
                       process={'boot_guid':'boot'})
        caps=dict(execution=execution,providers=dict(target_sha256=FIXTURE_SHA256,x64dbg=runtime,
            x64dbg_files=files,target_image_path_sha256='target',x64dbg_image_path_sha256='debugger'))
        receipt=dict(run_id='run',task_id='debug',operation_id='b'*64,worker_session='session',execution=execution)
        document=dict(operation_id='b'*64,parameters={})
        def body(result):
            event=dict(id=1,kind='x64dbg_instruction_observation',payload=dict(engine='x64dbg',operation=OPERATION,
                result=result,provenance=dict(operation_identity=dict(run='run',task='debug',operation_id='b'*64,
                    worker_session='session'),service=service)))
            return dict(observations=[event],result=dict(event['payload'],evidence_ref=1))
        validate_receipt(caps,document,receipt,body(value))
        for key,bad in (('pid',11),('sid','other-user'),('session_id',1),('created_filetime',0),
                        ('boot_guid','old-boot'),('image_path_sha256','another-image')):
            changed=deepcopy(value)
            changed['target']['identity'][key]=bad
            with self.subTest(key=key),self.assertRaises(RecoveryRequired):
                validate_receipt(caps,document,receipt,body(changed))
        with self.assertRaises(RecoveryRequired):
            validate_receipt(caps,dict(document,parameters={'pid':500}),receipt,body(value))

    def test_correlation_rejects_contradictions(self):
        from rea_operations import fingerprint
        static=dict(engine='ghidra',target_sha256=FIXTURE_SHA256,entry_va=0x140001000,image_base=0x140000000,
            rva=ENTRY,export=dict(entry_bytes='83f9077c068d044901d0c38d044929d0c3'),
            assembly='0x140001003: JL 0x14000100b',session={'mcp_pid':1})
        static['result_sha256']=fingerprint(static)
        frida=dict(hook=dict(rva=ENTRY,address='0x150001000',base='0x150000000'),
                   target=dict(pid=2),trace={'events':[{'data':dict(a=a,b=b,result=expected(a,b))}
                                                       for a,b in ((1,4),(7,3))]})
        debugger=dict(module=dict(base=0x140000000),cases=[case(1,4),case(7,3)],
                      debugger={'identity':dict(pid=3)},target={'identity':dict(pid=4)})
        self.assertEqual(correlate(static,frida,debugger)['status'],'consistent')
        bad=deepcopy(frida);bad['trace']['events'][0]['data']['result']=7
        self.assertEqual(correlate(static,bad,debugger)['status'],'conflict')
        self.assertEqual(correlate(dict(static,assembly=''),frida,debugger)['status'],'conflict')


if __name__=='__main__':
    unittest.main()
