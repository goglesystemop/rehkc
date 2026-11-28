"""Real SQLite/coordinator and compiled owned bytes; all providers are scripted.

No model server, target execution, Ghidra, cloud or existing evidence mutation.
"""
import copy,hashlib,json,os,subprocess,sys,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from rea_claim_machine import evaluate_calls,Unsupported,CALL_LIMITS,evaluate
from rea_claims import call_identity,ABI
from rea_context import POLICY
from rea_durable_analysis import registry_for,local_authority
from rea_llm_orchestration import LlmAnalysis
from rea_model_adapter import LocalModelAdapter,validate
from rea_multistage import WORKFLOW,PROJECTION,PHASES
from rea_operations import Invocation,fingerprint
from rea_orchestrator import EvidenceStore
from rea_role_models import RoleModels
from rea_run_coordinator import RunCoordinator
from rea_task_contract import TaskContract,MULTI_SCHEMA,ContractViolation
from rea_task_store import RecoveryRequired
from quote_oracle import expected
from sdk_combined_live import snapshot

PROCS=['normalize_units','base_charge','discount_charge','delivery_charge','loop_charge','quote_total']
INPUTS=[-2,6,12]


def program(lines,start=0x100):
    return {start+i:(start+i+1,*line.split(' ',1)) if ' ' in line else (start+i+1,line,'') for i,line in enumerate(lines)}


class MachineTests(unittest.TestCase):
    def run_code(self,lines,other=None,argument=4,**kw):
        return evaluate_calls({0x100:program(lines),**(other or {})},0x100,argument,**kw)
    def test_actual_direct_call_return_pc_and_saved_stack(self):
        r=self.run_code(['push rbp','mov rbp,rsp','call 200 <f>','pop rbp','ret'],{0x200:program(['mov eax,edi','add eax,0x3','ret'],0x200)})
        self.assertEqual(r['observed_return'],7);self.assertEqual(r['call_trace'][0]['return_pc'],'0x103')
    def test_legacy_still_rejects_call(self):
        with self.assertRaises(Unsupported):evaluate(program(['call 200','ret']),0x100,4)
    def test_misalignment_and_unenrolled_and_indirect_and_recursion(self):
        for code,other in [(['call 200','ret'],{0x200:program(['ret'],0x200)}),
            (['push rbp','call 200','ret'],{}),(['push rbp','call rax','ret'],{}),
            (['push rbp','call 100','ret'],{})]:
            with self.subTest(code=code),self.assertRaises(Unsupported):self.run_code(code,other)
    def test_callee_saved_corruption_rejected(self):
        for reg in ('ebx','ebp','r12d','r13d','r14d','r15d'):
            with self.subTest(reg=reg),self.assertRaises(Unsupported):
                self.run_code(['push rbp','call 200','pop rbp','ret'],{0x200:program(['mov '+reg+',0x1','mov eax,edi','ret'],0x200)})
    def test_callee_saved_roundtrip_and_caller_saved_actual_clobber(self):
        r=self.run_code(['push rbp','call 200','mov eax,ecx','pop rbp','ret'],
            {0x200:program(['push rbx','mov ebx,0x7','mov ecx,0x9','pop rbx','ret'],0x200)})
        self.assertEqual(r['observed_return'],9)
    def test_tampered_return_address_rejected(self):
        with self.assertRaises(Unsupported):self.run_code(['push rbp','call 200','pop rbp','ret'],
            {0x200:program(['mov QWORD PTR [rsp],0x100','ret'],0x200)})
    def test_signed_overflow_and_zero_extension(self):
        self.assertEqual(self.run_code(['mov eax,0x7fffffff','add eax,0x1','ret'])['observed_return'],-2147483648)
        self.assertEqual(self.run_code(['mov eax,0xffffffff','add eax,0x2','ret'])['observed_return'],1)
    def test_shift_and_sign_condition_are_exact_low_word_operations(self):
        self.assertEqual(self.run_code(['mov eax,edi','shl eax,0x3','ret'],argument=536870912)['observed_return'],0)
        self.assertEqual(self.run_code(['mov eax,edi','sar eax,0x1','ret'],argument=-3)['observed_return'],-2)
        code=['mov eax,0x0','cmp edi,0x0','jns 104','mov eax,0xffffffff','ret']
        self.assertEqual(self.run_code(code,argument=-3)['observed_return'],-1)
        self.assertEqual(self.run_code(code,argument=3)['observed_return'],0)
    def test_bounded_loop_and_signed_branch(self):
        code=['mov eax,0x0','mov ecx,0x0','add eax,edi','add ecx,0x1','cmp ecx,0x3','jl 102','ret']
        self.assertEqual(self.run_code(code,argument=-3)['observed_return'],-9)
    def test_unknown_memory_syscall_and_unknown_register_rejected(self):
        for line in ('syscall','mov eax,DWORD PTR [rax]','mov eax,esi','mov eax,DWORD PTR [rsp-0x8]'):
            with self.subTest(line=line),self.assertRaises(Unsupported):self.run_code([line,'ret'])
    def test_depth_step_stack_limits(self):
        for limits,code,other in [
            (dict(CALL_LIMITS,depth=1),['push rbp','call 200','ret'],{0x200:program(['ret'],0x200)}),
            (dict(CALL_LIMITS,steps=4),['jmp 100'],{}),
            (dict(CALL_LIMITS,stack=8),['push rbp','sub rsp,0x10','ret'],{})]:
            with self.subTest(limits=limits),self.assertRaises(Unsupported):self.run_code(code,other,limits=limits)
    def test_invalid_bounds_and_stack_restoration(self):
        for lines in (['push rbp','mov eax,edi','ret'],['pop rbp','ret'],['sub rsp,0x2000','ret']):
            with self.assertRaises(Unsupported):self.run_code(lines)
        with self.assertRaises(Unsupported):self.run_code(['ret'],limits=dict(CALL_LIMITS,steps=100000))
    def test_profile_limits_are_not_mutable_module_aliases(self):
        p=call_identity(PROCS);p['limits']['steps']=1
        self.assertEqual(call_identity(PROCS)['limits']['steps'],8192)


def compile_target(root):
    target=root/'quote.elf'
    if not target.exists():subprocess.run(['gcc','-O0','-fno-inline','-fno-ipa-stack-alignment','-fno-pie','-no-pie','-fwrapv','-fno-stack-protector',
        '-o',str(target),str(Path(__file__).parent/'fixtures/quote_benchmark.c')],check=True,capture_output=True)
    return target


def contract(target):
    return TaskContract.parse(dict(schema=MULTI_SCHEMA,target_sha256=hashlib.sha256(target.read_bytes()).hexdigest(),
        functions=[dict(procedure='quote_total',arguments=[x]) for x in INPUTS],observation_procedures=PROCS,
        required_engine='ghidra',alternative_engines=[]))


class Tools:
    ida=None;sandbox=None
    def __init__(self):self.calls=[]
    def execute(self,ctx,action):
        self.calls.append(action)
        if hasattr(self,'root'):
            with (self.root/'native.log').open('a') as f:f.write(action['procedure']+'\n')
        # Deliberately labelled fixture: no real Ghidra observations claimed.
        return dict(engine='ghidra',result=dict(normalized_result=getattr(self,'codes',{}).get(action['procedure'],
            'SCRIPTED pseudocode '+action['procedure']),provider=dict(id='ghidra',version='fixture')))
    def close(self):return True


def setup(root,run=None,*,handoff_v2=False,adjudication=False,capacity=False,notes_inline_for=(),goal=None,window_seconds=60,capacity_revision=None,numeric_attribution=None):
    if capacity:adjudication=True
    goal=goal or 'Determine quote_total for requested inputs, combining six functions.'
    target=compile_target(root);tc=contract(target);tools=Tools();tools.root=root
    m=LocalModelAdapter('lmstudio','http://127.0.0.1:1234','fixture',context=16384,output_tokens=1024)
    roles=RoleModels({r:(r,m) for r in PHASES},{r:1 for r in PHASES})
    from rea_claims import adjudication_policy
    policy=adjudication_policy() if adjudication else None
    from rea_context import CAPACITY_CERTIFICATE_V2,capacity_policy
    context=capacity_policy(notes_inline_for) if capacity else POLICY
    profile=call_identity(PROCS);reg=registry_for(tools,roles,claim_profile=profile,numerical_adjudication=policy,context_policy=context)
    from rea_quality_routing import register_routing_operations
    register_routing_operations(reg)
    config=dict(workflow=WORKFLOW,task_contract=tc.document,context_policy=POLICY,context_projection=PROJECTION,
        native_dispatch_limit=6,claim_validator=profile,role_models=roles.identity)
    if handoff_v2 or adjudication:
        from rea_multistage import HANDOFF_PROJECTION,prompt_pin
        config.update(context_projection=HANDOFF_PROJECTION,multistage_prompt=prompt_pin())
        tools.codes=json.loads((Path(__file__).parent/'fixtures/handoff-ghidra.json').read_text())['pseudocode']
    if adjudication:
        from rea_multistage import ADJUDICATION_PROJECTION,adjudication_prompt_pin
        config.update(context_projection=ADJUDICATION_PROJECTION,multistage_prompt=adjudication_prompt_pin(),numerical_adjudication=policy)
    if capacity:
        from rea_multistage import CAPACITY_PROJECTION,CAPACITY_PROMPT_ANALYST_ARITHMETIC,capacity_prompt_pin
        pin=capacity_prompt_pin(capacity_revision if capacity_revision is not None else CAPACITY_PROMPT_ANALYST_ARITHMETIC)
        config.update(context_policy=context,context_projection=CAPACITY_PROJECTION,multistage_prompt=pin,
            capacity_case=dict(goal=goal,digest=tc.document['target_sha256'],task_contract=tc.document,context_policy=context,
                context=16384,output=1024,evidence_id_limit=1024,role_models=roles.identity,multistage_prompt=pin,
                capacity_certificate_schema=CAPACITY_CERTIFICATE_V2))
        if numeric_attribution is not None:
            config['capacity_case']['numeric_attribution']=numeric_attribution
    store=EvidenceStore(root/'state.sqlite');c=RunCoordinator(target,store,reg,local_authority(reg),run_id=run,
        configuration=config,window_seconds=window_seconds,budgets=dict(model_calls=4,tokens=139264,active_ms=180000,attempts=64))
    roles.bind(c,lambda *a:None)
    return store,m,c,LlmAnalysis(c.master,roles,tools,goal),tools


def provider(model,log=None,wrong=False):
    def complete(messages,schema,**kw):
        body=json.loads(messages[-1]['content']);role=body['role'];model.calls+=1
        if log:
            with log.open('a') as f:f.write(role+'\n')
        refs=body['decision_constraints']['required_evidence_refs']
        if not refs:refs=[body['evidence'][0]['id']]
        value=dict(rationale='Scripted phase, never a real model.',hypotheses=[],evidence_refs=refs,assessment='sufficient',actions=[])
        if role=='planner':value['actions']=[dict(operation='ghidra_decompile',procedure=p) for p in PROCS]
        if role=='analyst':value['claims']=[dict(kind='function_return',abi=ABI,procedure='quote_total',arguments=[x],
            expected_return=expected(x)+(1 if wrong else 0),evidence_refs=refs[:6]) for x in INPUTS]
        return dict(value=value,model=model.model,transport=model.identity,usage=dict(input_tokens=10,output_tokens=30))
    return complete


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        self.store,self.m,self.c,self.loop,self.tools=setup(self.root)
        self.addCleanup(self.store.close);self.addCleanup(self.c.close)
    def test_observation_scope_does_not_become_six_numeric_obligations(self):
        tc=self.loop.contract;self.assertEqual(len(tc.document['functions']),3)
        tc.action(dict(operation='ghidra_decompile',procedure='base_charge'))
        for c in (dict(procedure='base_charge',arguments=[6]),dict(procedure='quote_total',arguments=[7])):
            with self.assertRaises(ContractViolation):tc.claim(c)
        with self.assertRaises(ContractViolation):tc.action(dict(operation='radare_decompile',procedure='base_charge'))
    def test_real_bytes_three_inputs_six_decodes_and_two_offline_replays(self):
        with patch.object(self.m,'complete',side_effect=provider(self.m)):
            result=self.loop.run()
        self.assertTrue(result.get('workflow_completed'),{k:v for k,v in result.items() if k!='evidence'})
        self.assertTrue(result['finite_task_contract']['satisfied']);self.assertFalse(result['goal_verified'])
        self.assertEqual(self.m.calls,4);self.assertEqual(len(self.tools.calls),6)
        decodes=self.store.read(self.c.run_id,self.c.master.digest,'binary_function_decode')
        self.assertEqual(len(decodes),6)
        verdicts=self.store.read(self.c.run_id,self.c.master.digest,'claim_verdict')
        self.assertEqual([e['payload']['observed_return'] for e in verdicts],[expected(x) for x in INPUTS])
        self.assertTrue(all(e['payload']['status']=='verified' for e in verdicts))
        from rea_claims import collect
        self.assertEqual(collect(self.loop)['method'],'elf-objdump-bounded-direct-call/2')
        frozen=[self.c.journal.load_checkpoint(self.c.run_id,'decision-response/decision/'+r+'/0/input')['result'] for r in PHASES]
        self.assertEqual(len({f['context_manifest']['high_water'] for f in frozen}),4)
        self.assertTrue(all(not e['truncated'] for f in frozen for e in f['inputs']['evidence']))
        self.assertEqual(frozen[0]['context_manifest']['evidence'][0]['excerpt']['projector'],PROJECTION)
        run=self.c.run_id;self.c.close(completed=True);before=snapshot(self.store,self.c.journal,run)
        for _ in range(2):
            s,m,c,loop,tools=setup(self.root,run)
            try:
                with patch.object(m,'complete',side_effect=AssertionError('offline model')),patch.object(tools,'execute',side_effect=AssertionError('offline native')):
                    self.assertEqual(loop.run(),result)
                c.close(completed=True);self.assertEqual(snapshot(s,c.journal,run),before)
            finally:c.close();s.close()
    def test_wrong_claims_refuted_without_turning_partial_into_success(self):
        with patch.object(self.m,'complete',side_effect=provider(self.m,wrong=True)):r=self.loop.run()
        self.assertTrue(r['workflow_completed']);self.assertFalse(r['finite_task_contract']['satisfied']);self.assertFalse(r['goal_verified'])
        self.assertEqual(len([e for e in self.store.read(self.c.run_id,self.c.master.digest,'claim_verdict') if e['payload']['status']=='refuted']),3)
    def test_invalid_planner_never_dispatches_and_no_repair(self):
        response=provider(self.m)
        def bad(*args,**kw):
            r=response(*args,**kw);r['value']['actions'][0]['operation']='radare_decompile';return r
        with patch.object(self.m,'complete',side_effect=bad):r=self.loop.run()
        self.assertEqual(r['status'],'paused');self.assertEqual(len(self.tools.calls),0);self.assertEqual(self.m.calls,1)
    def test_missing_planned_function_never_native_dispatches(self):
        response=provider(self.m)
        def bad(*args,**kw):
            r=response(*args,**kw);r['value']['actions'].pop();return r
        with patch.object(self.m,'complete',side_effect=bad):r=self.loop.run()
        self.assertEqual(r['status'],'paused');self.assertEqual(self.tools.calls,[])
    def test_scope_and_config_change_rejected_on_resume(self):
        with patch.object(self.m,'complete',side_effect=provider(self.m)):self.loop.run()
        self.c.close(completed=True)
        self.assertRaises(RecoveryRequired,lambda:RunCoordinator(self.c.master.path,self.store,self.c.registry,self.c.authority,
            run_id=self.c.run_id,configuration={},window_seconds=60))

    def test_full_projection_preserves_long_pseudocode_or_blocks_not_slices(self):
        from rea_multistage import project
        code='x'*20000
        rows=[dict(id=1,agent='fixture',kind='tool_result',payload=dict(action=dict(operation='ghidra_decompile',procedure='base_charge'),
            result=dict(engine='ghidra',result=dict(normalized_result=code)),limitations=[]))]
        result=project(rows)[0];self.assertFalse(result['truncated']);self.assertEqual(json.loads(result['data_excerpt'])['observation'],code)
        # Real context admission refuses this instead of returning a sliced input.
        ref=self.c.master.record('fixture','tool_result',rows[0]['payload'])
        with patch.object(self.m,'complete') as call,self.assertRaises(RecoveryRequired):self.loop.decide('analyst','Inspect',required_refs=(ref,))
        call.assert_not_called()

    def test_six_helper_observations_without_numeric_obligations_do_not_admit_claims(self):
        d=self.loop.contract.document;d['functions']=[];c=TaskContract.parse(d)
        with self.assertRaises(ContractViolation):c.claim(dict(procedure='base_charge',arguments=[0]))

    def test_native_count_cannot_exceed_six_and_wrong_engine_never_runs(self):
        with self.assertRaises(ContractViolation):self.loop.tool_task(dict(operation='retdec_decompile',procedure='quote_total'),1,0)
        self.assertEqual(self.tools.calls,[])

    def test_review_three_claims_and_lossless_relational_handoff(self):
        response=provider(self.m)
        def full(*args,**kw):
            r=response(*args,**kw)
            if json.loads(args[0][-1]['content'])['role']=='analyst-review':
                refs=r['value']['evidence_refs']
                r['value']['claims']=[dict(kind='function_return',abi=ABI,procedure='quote_total',arguments=[x],
                    expected_return=expected(x),evidence_refs=refs[:6]) for x in INPUTS]
            return r
        with patch.object(self.m,'complete',side_effect=full):r=self.loop.run()
        self.assertTrue(r.get('workflow_completed'),r.get('reason'))
        f=self.c.journal.load_checkpoint(self.c.run_id,'decision-response/decision/critic/0/input')['result']
        excerpts={e['id']:json.loads(e['data_excerpt']) for e in f['inputs']['evidence']}
        original={e['id']:e for e in self.store.read(self.c.run_id,self.c.master.digest)}
        for ident,p in excerpts.items():
            if 'claim_ref' in p:
                ref=p['claim_ref'];claim=excerpts[ref['decision']]['decision']['claims'][ref['index']]
                self.assertEqual(claim,original[ident]['payload']['claim'])
            for field,ref in p.get('shared_fields_ref',{}).items():
                self.assertEqual(excerpts[ref][field],original[ident]['payload'][field])
        self.assertEqual(len(self.store.read(self.c.run_id,self.c.master.digest,'binary_function_decode')),6)
        root=next(e['payload'] for e in self.store.read(self.c.run_id,self.c.master.digest,'binary_function_decode') if e['payload']['procedure']=='quote_total')
        calls=[ins for ins in root['instructions'].values() if ins[1]=='call'];self.assertEqual(len(calls),5)

    def test_new_verifier_schema_cannot_spoof_legacy_method(self):
        from rea_narrative import facts_from
        with patch.object(self.m,'complete',side_effect=provider(self.m)):r=self.loop.run()
        rows=self.store.read(self.c.run_id,self.c.master.digest,'claim_verdict')
        rows[0]['payload']['method']='elf-objdump-bounded-x86/1'
        with self.assertRaises(RecoveryRequired):facts_from(rows,self.c.master.digest)

    def test_wrong_narrative_is_audited_without_extra_correction_inference(self):
        response=provider(self.m)
        def wrong(*a,**kw):
            r=response(*a,**kw)
            if json.loads(a[0][1]['content'])['role']=='analyst':r['value']['rationale']='quote_total(6)=94.'
            return r
        with patch.object(self.m,'complete',side_effect=wrong):r=self.loop.run()
        self.assertTrue(r.get('workflow_completed'),r.get('reason'));self.assertEqual(self.m.calls,4)
        self.assertTrue(r['narrative']['issue_refs']);self.assertFalse(r['narrative']['raw_model_notes_verified'])
        f=self.c.journal.load_checkpoint(self.c.run_id,'decision-response/decision/critic/0/input')['result']
        ids={e['id'] for e in f['inputs']['evidence']}
        self.assertTrue(set(r['narrative']['issue_refs'])<=ids)

    def test_normal_factory_wire_and_shared_meter_are_used_for_all_four_roles(self):
        from test_model_capabilities import policy
        from rea_role_policy import make_roles
        from rea_multistage import execute
        root=self.root/'factory';root.mkdir();target=compile_target(root);tc=contract(target)
        p=policy();p['target_sha256']=tc.document['target_sha256']
        for row in p['roles'].values():row['calls']=1
        roles,prepare=make_roles(p,p['target_sha256']);tools=Tools()
        reg=registry_for(tools,roles,claim_profile=call_identity(PROCS))
        from rea_quality_routing import register_routing_operations
        register_routing_operations(reg)
        cfg=dict(workflow=WORKFLOW,task_contract=tc.document,context_policy=POLICY,context_projection=PROJECTION,
            native_dispatch_limit=6,claim_validator=call_identity(PROCS),role_models=roles.identity,role_policy=p)
        store=EvidenceStore(root/'state.sqlite');c=RunCoordinator(target,store,reg,local_authority(reg),configuration=cfg,
            window_seconds=60,budgets=dict(model_calls=4,tokens=139264,attempts=64))
        try:
            roles.bind(c,prepare);loop=LlmAnalysis(c.master,roles,tools,'Compute the three finite quote_total results')
            adapter=roles.expected('planner');calls=[]
            def request(path,payload,check=lambda:None,timeout=None):
                self.assertEqual(path,'/v1/chat/completions');self.assertEqual(payload['max_tokens'],1024)
                self.assertEqual(payload['model'],'instance-a');calls.append(json.loads(payload['messages'][1]['content'])['role'])
                # Invoke only the fixture's value producer; _complete handles
                # wire parsing, usage, finish reason and schema itself.
                before=adapter.calls
                r=provider(adapter)(payload['messages'],payload['response_format']['json_schema']['schema'])
                adapter.calls=before
                return dict(model=adapter.model,choices=[dict(message=dict(content=json.dumps(r['value'])),finish_reason='stop')],
                    usage=dict(prompt_tokens=25,completion_tokens=80,total_tokens=105))
            with patch('rea_role_policy.local_catalog',return_value=[dict(profile=p['profiles']['p'])]),patch.object(adapter,'request',side_effect=request):
                result=execute(loop)
            self.assertTrue(result['workflow_completed']);self.assertEqual(calls,list(PHASES))
            self.assertEqual(c.journal.run(c.run_id)['consumed']['model_calls'],4)
        finally:c.close();store.close()


def crash_worker(root,run,gate):
    s,m,c,loop,tools=setup(root,None if run=='-' else run)
    (root/'run-id').write_text(c.run_id)
    def hold():
        (root/'ready').write_text(gate)
        while True:time.sleep(.02)
    original=loop.decide
    def decision(role,*a,**kw):
        result=original(role,*a,**kw)
        if gate=='receipt' and role=='analyst':hold()
        return result
    loop.decide=decision
    original_once=c.once
    def once(key,callback,**kw):
        result=original_once(key,callback,**kw)
        if gate=='verdict' and key.startswith('direct-claim-verdict/'):hold()
        return result
    c.once=once
    original_response=provider(m,root/'model.log')
    def response(messages,schema,**kw):
        if gate=='inflight' and json.loads(messages[-1]['content'])['role']=='analyst':
            with (root/'model.log').open('a') as f:f.write('analyst\n')
            hold()
        return original_response(messages,schema,**kw)
    try:
        with patch.object(m,'complete',side_effect=response):result=loop.run()
        (root/('resumed.json' if run!='-' else 'first.json')).write_text(json.dumps({k:v for k,v in result.items() if k!='evidence'}))
        c.close(completed=bool(result.get('workflow_completed')))
    finally:c.close();s.close()


class CrashTests(unittest.TestCase):
    def test_sigkill_after_durable_decision_receipt_no_model_or_native_repetition(self):self.scenario('receipt')
    def test_sigkill_inflight_stays_unresolved_without_new_inference(self):self.scenario('inflight')
    def test_sigkill_after_verdict_commit_before_operation_receipt_is_idempotent(self):self.scenario('verdict')
    def scenario(self,gate):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);cmd=[sys.executable,'-B',__file__,'worker',str(root)]
            process=subprocess.Popen([*cmd,'-',gate],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
            try:
                end=time.monotonic()+30
                while not (root/'ready').exists() and process.poll() is None and time.monotonic()<end:time.sleep(.02)
                self.assertTrue((root/'ready').exists(),process.stderr.read().decode() if process.poll() is not None else 'worker timeout')
                process.kill();process.wait(timeout=5)
                before=(root/'model.log').read_text().splitlines();self.assertEqual(before,['planner','analyst'])
                self.assertEqual(len((root/'native.log').read_text().splitlines()),6)
                run=(root/'run-id').read_text()
                resumed=subprocess.run([*cmd,run,'none'],capture_output=True,timeout=30)
                self.assertEqual(resumed.returncode,0,resumed.stderr.decode())
                after=(root/'model.log').read_text().splitlines()
                self.assertEqual(after,['planner','analyst','analyst-review','critic'] if gate in ('receipt','verdict') else before)
                self.assertEqual(len((root/'native.log').read_text().splitlines()),6)
                result=json.loads((root/'resumed.json').read_text())
                if gate in ('receipt','verdict'):
                    self.assertTrue(result['workflow_completed']);self.assertFalse(result['goal_verified'])
                    import sqlite3
                    db=sqlite3.connect(root/'state.sqlite')
                    self.assertEqual(db.execute("SELECT count(*) FROM evidence WHERE kind='claim_verdict'").fetchone()[0],3);db.close()
                else:
                    self.assertEqual(result['status'],'paused')
                    import sqlite3
                    db=sqlite3.connect(root/'state.sqlite')
                    self.assertTrue(db.execute("SELECT count(*) FROM durable_tasks WHERE state='approval_required'").fetchone()[0]);db.close()
            finally:
                if process.poll() is None:process.kill();process.wait(timeout=5)
                process.stderr.close()


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='worker':crash_worker(Path(sys.argv[2]),sys.argv[3],sys.argv[4])
    else:unittest.main()
