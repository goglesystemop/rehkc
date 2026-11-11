"""Real ELF/objdump static checks + scripted agent policy + real SIGKILL recovery.

Compiled targets are NEVER executed. Formula oracles are test-owned Python math.
"""
import copy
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
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from rea_claims import ABI, CLAIM, collect, identity, verify
from rea_claim_machine import Unsupported, decode, elf_function, evaluate, signed
from rea_durable_analysis import registry_for,local_authority
from rea_llm_orchestration import LlmAnalysis
from rea_model_adapter import LocalModelAdapter, validate
from rea_operations import Invocation
from rea_orchestrator import EvidenceStore,MasterOrchestrator,Context,AnalysisStopped
from rea_run_coordinator import RunCoordinator
from rea_task_store import RecoveryRequired,TaskStore

SOURCE='''
__attribute__((noinline)) int transform(int x){return x*3+7;}
__attribute__((noinline)) int classify(int x){if(x<5)return -1;return x+9;}
__attribute__((noinline)) int checksum(int x){int s=0;for(int i=0;i<4;i++)s+=x+i;return s;}
__attribute__((noinline)) int unsupported(int x){__asm__ volatile("syscall" ::: "rcx", "r11", "memory");return x;}
int main(void){return 0;}
'''


def claim(procedure='checksum',argument=3,expected=15,refs=(1,)):
    return dict(kind='function_return',abi=ABI,procedure=procedure,arguments=[argument],
                expected_return=expected,evidence_refs=list(refs))


def seed(master,value,role='critic'):
    ref=master.record('fixture','header_observation',{'fixture':True})
    value=copy.deepcopy(value);value['evidence_refs']=[ref]
    source=master.record(role,'agent_decision',{'decision':dict(rationale='Contract fixture',
        hypotheses=[],actions=[],assessment='sufficient',evidence_refs=[ref],claims=[value])})
    return dict(source_decision=source,index=0,claim=value)


class ClaimTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which('cc') or not shutil.which('objdump'):raise unittest.SkipTest('ELF compiler/decoder absent')
        cls.tmp=tempfile.TemporaryDirectory();cls.root=Path(cls.tmp.name)
        (cls.root/'known.c').write_text(SOURCE)
        cls.targets=[]
        for optimization in ('-O0','-O2'):
            p=cls.root/optimization.removeprefix('-')
            subprocess.run(['cc',optimization,'-fwrapv','-fcf-protection=none','-no-pie','-o',str(p),str(cls.root/'known.c')],check=True,capture_output=True)
            cls.targets.append(p)
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup)
        self.work=Path(self.t.name);self.store=EvidenceStore(self.work/'state.sqlite');self.addCleanup(self.store.close)
        self.master=MasterOrchestrator(self.targets[0],self.store,timeout=30);self.ctx=Context(self.master,'independent-validator')
    def test_real_loop_15_refuted_18_verified_and_provenance_saved(self):
        a=verify(self.ctx,seed(self.master,claim()))
        b=verify(self.ctx,seed(self.master,claim(expected=18)))
        self.assertEqual((a['status'],a['observed_return']),('refuted',18))
        self.assertEqual(b['status'],'verified');self.assertEqual(a['function']['entry_address'],'0x'+format(elf_function(self.targets[0].read_bytes(),'checksum')['address'],'x'))
        row=self.ctx.evidence('claim_verdict')[0]
        self.assertIn(a['source_decision'],row['parents']);self.assertEqual(a['target_sha256'],self.master.digest)
        self.assertEqual(a['decoder'],identity());self.assertTrue(a['trace_sha256'])
    def test_real_o0_o2_binaries_match_separate_formula_oracles(self):
        for target in self.targets:
            for name,formula in [('transform',lambda x:signed(3*x+7)),
                                 ('classify',lambda x:-1 if x<5 else signed(x+9)),
                                 ('checksum',lambda x:signed(4*x+6))]:
                function=elf_function(target.read_bytes(),name)
                text=subprocess.check_output(['objdump','-d','-z','-w','-Mintel','--start-address='+hex(function['address']),
                    '--stop-address='+hex(function['address']+function['size']),str(target)],env=dict(os.environ,LC_ALL='C')).decode()
                instructions=decode(text,function)
                for x in (-(2**31),-10,-1,0,3,4,5,2**31-1):
                    with self.subTest(target=target.name,function=name,x=x):
                        self.assertEqual(evaluate(instructions,function['address'],x)['observed_return'],formula(x))
    def test_real_unsupported_syscall_does_not_run_target_or_guess_result(self):
        value=verify(self.ctx,seed(self.master,claim('unsupported',0,0)))
        self.assertEqual(value['status'],'unsupported');self.assertIsNone(value['observed_return'])
        self.assertIn('syscall',value['reason'])
    def test_missing_symbol_is_unsupported(self):
        self.assertEqual(verify(self.ctx,seed(self.master,claim('absent')))['status'],'unsupported')
    def test_tampered_claim_or_foreign_reference_refused(self):
        params=seed(self.master,claim());params['claim']['expected_return']=18
        with self.assertRaises(RecoveryRequired):verify(self.ctx,params)
        params=seed(self.master,claim());params['claim']['evidence_refs']=[999]
        with self.assertRaises(RecoveryRequired):verify(self.ctx,params)
    def test_changed_decoder_identity_refused(self):
        params=seed(self.master,claim());profile=identity();profile['decoder_sha256']='0'*64
        with self.assertRaises(RecoveryRequired):verify(self.ctx,params,profile)
    def test_missing_decoder_is_unsupported(self):
        profile=dict(method=identity()['method'],decoder_path=None,decoder_sha256=None)
        with patch('rea_claims.identity',return_value=profile):
            self.assertEqual(verify(self.ctx,seed(self.master,claim()),profile)['status'],'unsupported')
    def test_per_run_budget_stops_before_decoder(self):
        for i in range(16):self.master.record('fixture','claim_verdict',{'fixture':i})
        with patch('rea_analysis.StaticAnalysis.command',side_effect=AssertionError('budget bypass')):
            result=verify(self.ctx,seed(self.master,claim()))
        self.assertEqual(result['status'],'unsupported');self.assertIn('budget',result['reason'])
    def test_cancellation_is_not_converted_into_unsupported(self):
        params=seed(self.master,claim());self.master.stop.set()
        with self.assertRaises(AnalysisStopped):verify(self.ctx,params)
    def test_schema_forbids_boolean_args_shell_fields_and_wrong_abi(self):
        for bad in (dict(claim(),arguments=[True]),dict(claim(),command='id'),
                    dict(claim(),procedure='checksum;id'),dict(claim(),abi='windows'),dict(claim(),expected_return=2**31)):
            with self.subTest(bad=bad),self.assertRaises(ValueError):validate(bad,CLAIM)
    def test_claim_references_must_be_in_decision_references(self):
        from rea_decision_repair import validate_decision,DecisionRejected
        from rea_llm_orchestration import DECISION_SCHEMA
        value=dict(rationale='fixture',actions=[],hypotheses=[],assessment='sufficient',evidence_refs=[1],claims=[claim(refs=(2,))])
        with self.assertRaises(DecisionRejected):validate_decision(value,DECISION_SCHEMA,(),None)
    def test_decoder_rejects_missing_duplicate_and_mismatched_bytes(self):
        function=dict(address=0x1000,size=1,body=b'\xc3')
        for text in ('','1000: 90 ret','1000: c3 ret\n1000: c3 ret'):
            with self.subTest(text=text),self.assertRaises(Unsupported):decode(text,function)
    def test_machine_refuses_unknown_register_global_memory_call_and_flags(self):
        for op,args in [('mov','eax,esi'),('mov','eax,DWORD PTR [rax]'),('call','1000'),('je','1000')]:
            with self.subTest(op=op),self.assertRaises(Unsupported):evaluate({0x1000:(0x1001,op,args)},0x1000,3)
    def test_machine_step_budget_and_uninitialized_stack(self):
        with self.assertRaises(Unsupported):evaluate({0x1000:(0x1001,'jmp','1000')},0x1000,3)
        with self.assertRaises(Unsupported):evaluate({0x1000:(0x1001,'mov','eax,DWORD PTR [rbp-0x4]')},0x1000,3)
    def test_elf_header_and_extents_fail_closed(self):
        for raw in (b'MZ'+b'\0'*80,b'\x7fELF'+b'\0'*80):
            with self.assertRaises(Unsupported):elf_function(raw,'checksum')
        raw=bytearray(self.targets[0].read_bytes());raw[40:48]=(len(raw)+100).to_bytes(8,'little')
        with self.assertRaises(Unsupported):elf_function(raw,'checksum')
    def test_claim_collection_idempotent_and_final_summary_not_global_proof(self):
        from rea_claims import summarize
        params=seed(self.master,claim());model=LocalModelAdapter('lmstudio','http://127.0.0.1:1234','fixture')
        loop=LlmAnalysis(self.master,model,None,'inspect')
        a=collect(loop);b=collect(loop)
        self.assertEqual(a,b);self.assertEqual(a['refuted'],1);self.assertFalse(a['overall_goal_verified'])
        self.assertFalse(a['unstructured_text_verified']);self.assertEqual(len(self.ctx.evidence('claim_verdict')),1)
    def test_critic_rechecks_refutation_once_with_real_verifier_scripted_model(self):
        params=seed(self.master,claim());model=LocalModelAdapter('lmstudio','http://127.0.0.1:1234','fixture')
        loop=LlmAnalysis(self.master,model,None,'inspect');calls=[]
        def response(messages,schema,**kw):
            inp=json.loads(messages[-1]['content']);calls.append(inp)
            refs=inp['decision_constraints']['required_evidence_refs']
            correct=claim(expected=18,refs=refs)
            return dict(value=dict(rationale='Corrected from independent evidence to 18',evidence_refs=refs,
                actions=[],hypotheses=[],assessment='sufficient',claims=[correct]),model='fixture',transport={},usage={})
        old=self.ctx.evidence('agent_decision')[0]['payload']['decision']
        with patch.object(model,'complete',side_effect=response):
            corrected,ident=loop.claim_review(old,params['source_decision'])
            loop.claim_review(corrected,ident)
        self.assertEqual(len(calls),1);self.assertEqual(corrected['claims'][0]['expected_return'],18)
        self.assertEqual(collect(loop)['refuted'],1);self.assertEqual(collect(loop)['verified'],1)
    def test_no_claims_never_presented_as_verified(self):
        model=LocalModelAdapter('lmstudio','http://127.0.0.1:1234','fixture')
        summary=collect(LlmAnalysis(self.master,model,None,'inspect'))
        self.assertEqual(summary['verified'],0);self.assertFalse(summary['overall_goal_verified'])
    def test_small_context_keeps_latest_tool_observation_for_critic(self):
        tool=self.master.record('analysis','tool_result',dict(action={'operation':'ghidra_decompile','procedure':'checksum'},
            result={'engine':'ghidra','result':'for i=0..3 add i+x'},limitations=[]))
        for i in range(14):self.master.record('comparison','static_engine_comparison',{'padding':'x'*900,'index':i})
        model=LocalModelAdapter('lmstudio','http://127.0.0.1:1234','fixture',context=8192)
        loop=LlmAnalysis(self.master,model,None,'inspect');captured=[]
        def response(messages,schema,**kw):
            inp=json.loads(messages[-1]['content']);captured.append(inp)
            self.assertIn(tool,[e['id'] for e in inp['evidence']])
            self.assertLessEqual(len(json.dumps(messages).encode())+len(json.dumps(schema).encode()),model.context-model.output_tokens-256)
            return dict(value=dict(rationale='Observed fixture',evidence_refs=[tool],actions=[],hypotheses=[],assessment='insufficient'),
                model='fixture',transport={},usage={})
        with patch.object(model,'complete',side_effect=response):
            value,_=loop.decide('critic','Review direct observations')
        self.assertIsNotNone(value);self.assertEqual(len(captured),1)


def worker(root,run,gate):
    store=EvidenceStore(root/'state.sqlite');model=LocalModelAdapter('lmstudio','http://127.0.0.1:1234','fixture')
    reg=registry_for(model=model)
    c=RunCoordinator(root/'known.elf',store,reg,local_authority(reg),run_id=run,
        configuration={'model':model.identity},window_seconds=30)
    (root/'run-id').write_text(c.run_id)
    params=c.once('seed-claim',lambda:seed(c.master,claim()))
    from rea_analysis import StaticAnalysis
    real=StaticAnalysis.command
    def traced(self,*args,**kwargs):
        with (root/'decoder-dispatch').open('a') as f:f.write('decode\n')
        return real(self,*args,**kwargs)
    with patch.object(StaticAnalysis,'command',traced):
        value=c.execute('claim/fixed/0',Invocation('core.claim_verify',params,evidence_refs=(params['source_decision'],)))
    assert value['status']=='refuted' and value['observed_return']==18
    if gate:
        (root/'ready').write_text('ready')
        while True:time.sleep(.02)
    c.close(completed=True);store.close()


class RecoveryTests(unittest.TestCase):
    def test_real_sigkill_after_claim_receipt_never_repeats_decoder_or_evidence(self):
        if not shutil.which('cc') or not shutil.which('objdump'):self.skipTest('Compiler/decoder unavailable')
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);(root/'known.c').write_text(SOURCE)
            subprocess.run(['cc','-O0','-no-pie','-o',str(root/'known.elf'),str(root/'known.c')],check=True,capture_output=True)
            def start(run,gate):return subprocess.Popen([sys.executable,'-B',__file__,'--worker',str(root),run,gate],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            process=start('-','gate')
            try:
                until=time.monotonic()+15
                while not (root/'ready').exists():
                    if process.poll() is not None:self.fail(process.communicate()[1].decode())
                    if time.monotonic()>until:self.fail('worker gate deadline')
                    time.sleep(.02)
                run=(root/'run-id').read_text();process.kill();process.wait(timeout=5)
            finally:
                if process.poll() is None:process.kill();process.wait()
                process.stdout.close();process.stderr.close()
            for _ in range(2):
                p=start(run,'none');_,err=p.communicate(timeout=15);self.assertEqual(p.returncode,0,err.decode())
            self.assertEqual((root/'decoder-dispatch').read_text(),'decode\n')
            store=EvidenceStore(root/'state.sqlite')
            try:
                j=TaskStore(store);self.assertEqual(j.tasks(run)['claim/fixed/0']['attempts'],1)
                self.assertEqual(len(store.read(run,j.run(run)['target'],'claim_verdict')),1)
            finally:store.close()


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--worker':worker(Path(sys.argv[2]),None if sys.argv[3]=='-' else sys.argv[3],sys.argv[4]=='gate')
    else:unittest.main()
