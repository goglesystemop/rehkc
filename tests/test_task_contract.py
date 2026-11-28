"""Intent admission before dispatch; real ELF decoder, simulated model/engines.

No live model, tournament, installed desktop, VM or native Ghidra is contacted.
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

ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
from rea_agent_tools import AgentTools
from rea_claims import collect,verify
from rea_decision_repair import DecisionRejected,validate_decision
from rea_durable_analysis import registry_for,local_authority
from rea_llm_orchestration import LlmAnalysis
from rea_model_adapter import LocalModelAdapter
from rea_operations import Invocation,Authority,canonical
from rea_orchestrator import Context,EvidenceStore
from rea_run_coordinator import RunCoordinator
from rea_task_contract import TaskContract,ContractViolation,OPERATION_ENGINES
from rea_task_store import RecoveryRequired,BudgetExhausted
from test_claim_validation import SOURCE,claim


class Tools:
    ida=None;sandbox=None
    def __init__(self):self.calls=[];self.failure=None;self.result_override={}
    def execute(self,ctx,action):
        self.calls.append(copy.deepcopy(action))
        if self.failure:raise self.failure
        return dict(engine=OPERATION_ENGINES.get(action['operation'],'radare2'),
            target_sha256=ctx.master.digest,observation='Fixture, not live native analysis',**self.result_override)


def response(ref,actions=(),claims=()):
    return dict(value=dict(rationale='Scripted contract regression',evidence_refs=[ref],hypotheses=[],
        actions=list(actions),claims=list(claims),assessment='insufficient'),
        model='fixture',transport={'provider':'fixture'},usage={})


class ContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which('cc') or not shutil.which('objdump'):raise unittest.SkipTest('Compiler/decoder missing')
        cls.temp=tempfile.TemporaryDirectory();cls.root=Path(cls.temp.name)
        cls.target=cls.root/'known.elf';(cls.root/'known.c').write_text(SOURCE)
        subprocess.run(['cc','-O0','-no-pie','-o',str(cls.target),str(cls.root/'known.c')],check=True,capture_output=True)
    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.work=Path(self.tmp.name);self.generation=0
        self.open()
    def open(self,procedure='checksum',argument=3,engine='ghidra',alternatives=(),budgets=None):
        self.generation+=1
        if hasattr(self,'c'):self.c.close();self.store.close()
        self.tools=Tools();self.model=LocalModelAdapter('lmstudio','http://127.0.0.1:1234','fixture',context=16384)
        self.contract=TaskContract.create(hashlib.sha256(self.target.read_bytes()).hexdigest(),
            [dict(procedure=procedure,arguments=[argument])],engine,alternatives)
        self.store=EvidenceStore(self.work/f'{self.generation}.sqlite');self.addCleanup(self.store.close)
        self.reg=registry_for(self.tools,self.model);self.configuration=dict(model=self.model.identity,task_contract=self.contract.document)
        self.c=RunCoordinator(self.target,self.store,self.reg,local_authority(self.reg),configuration=self.configuration,
            budgets=budgets or dict(tokens=2000000,model_calls=20),window_seconds=30)
        self.addCleanup(self.c.close)
        self.loop=LlmAnalysis(self.c.master,self.model,self.tools,'Explain requested function only',rounds=1)
        from rea_analysis import StaticAnalysis
        self.ref=self.c.once('seed',lambda:self.c.master.record('fixture','header_observation',
            StaticAnalysis(self.target,self.c.master.check).preflight()))
    def rows(self,kind):return self.store.read(self.c.run_id,self.c.master.digest,kind)
    def reply(self,**kw):return response(self.ref,**kw)
    def value_claim(self,procedure='checksum',argument=3,expected=18):return claim(procedure,argument,expected,refs=[self.ref])
    def act(self,operation='ghidra_decompile',procedure='checksum'):return dict(operation=operation,procedure=procedure)
    def decide(self,role,values):
        with patch.object(self.model,'complete',side_effect=values) as calls:
            value,ident=self.loop.decide(role,'Follow the pinned task_contract')
        return value,ident,calls.call_count
    def dispatch(self,value,ident):
        task=self.loop.tool_task(value['actions'][0],ident,0)
        self.c.master.run([task])

    def test_correct_function_arguments_engine_and_real_byte_proof(self):
        value,ident,_=self.decide('analyst',[self.reply(actions=[self.act()],claims=[self.value_claim()])])
        self.dispatch(value,ident);proof=collect(self.loop)
        self.assertEqual(proof['verified'],1);self.assertEqual(len(self.tools.calls),1)
        row=self.rows('tool_result')[0]
        self.assertEqual(row['payload']['task_binding']['contract_sha256'],self.contract.digest)
        self.assertEqual(row['payload']['result']['target_sha256'],self.c.master.digest)
        self.assertIn(self.loop.contract_ref,row['parents'])
        state=self.loop.contract_coverage('test')
        self.assertTrue(state['satisfied']);self.assertFalse(state['goal_verified'])

    def test_classify_2_cannot_be_replaced_by_classify_4(self):
        self.open('classify',2)
        bad=self.reply(actions=[self.act(procedure='classify')],claims=[self.value_claim('classify',4,-1)])
        value,_,calls=self.decide('analyst',[bad,bad])
        self.assertIsNone(value);self.assertEqual(calls,2);self.assertFalse(self.tools.calls)
        self.assertFalse(self.rows('claim_verdict'));self.assertFalse(self.rows('agent_decision'))

    def test_checksum_3_cannot_be_replaced_by_checksum_1(self):
        bad=self.reply(actions=[self.act()],claims=[self.value_claim(argument=1,expected=10)])
        value,_,_=self.decide('analyst',[bad,bad])
        self.assertIsNone(value);self.assertFalse(self.tools.calls);self.assertFalse(self.rows('claim_verdict'))
        self.assertEqual(self.rows('model_failure')[0]['payload']['rejected_response']['value']['claims'][0]['arguments'],[1])

    def test_wrong_function_with_same_arguments_rejected(self):
        bad=self.reply(claims=[self.value_claim('transform',3,16)])
        self.assertIsNone(self.decide('critic',[bad,bad])[0]);self.assertFalse(self.tools.calls)

    def test_all_three_roles_share_the_same_scope(self):
        bad=self.reply(claims=[self.value_claim(argument=1,expected=10)])
        for role in ('planner','analyst','critic'):
            with self.subTest(role=role):self.assertIsNone(self.decide(role,[bad,bad])[0])
        self.assertFalse(self.rows('agent_decision'));self.assertFalse(self.tools.calls)

    def test_ghidra_required_radare_rejected_before_dispatch(self):
        bad=self.reply(actions=[self.act('radare_decompile')])
        self.assertIsNone(self.decide('planner',[bad,bad])[0]);self.assertFalse(self.tools.calls)
        self.assertIn('task_contract_engine_mismatch',self.rows('model_failure')[0]['payload']['reason'])

    def test_scope_repair_is_model_generated_and_provenance_retains_wrong_input(self):
        bad=self.reply(claims=[self.value_claim(argument=1,expected=10)])
        good=self.reply(actions=[self.act()],claims=[self.value_claim()])
        value,ident,calls=self.decide('analyst',[bad,good])
        self.assertEqual(calls,2);self.assertEqual(value['claims'][0]['arguments'],[3])
        self.assertFalse(self.tools.calls);self.dispatch(value,ident);collect(self.loop)
        self.assertEqual(len(self.tools.calls),1);self.assertEqual(len(self.rows('claim_verdict')),1)
        rejected=self.rows('model_failure')[0]['payload']['rejected_response']['value']['claims'][0]
        self.assertEqual(rejected['arguments'],[1]);self.assertEqual(rejected['expected_return'],10)
        self.assertEqual(self.rows('model_repair_outcome')[0]['payload']['state'],'accepted')

    def test_engine_repair_never_calls_the_rejected_engine(self):
        value,ident,calls=self.decide('planner',[
            self.reply(actions=[self.act('radare_decompile')]),self.reply(actions=[self.act()])])
        self.assertEqual(calls,2);self.assertFalse(self.tools.calls)
        self.dispatch(value,ident)
        self.assertEqual(self.tools.calls,[self.act()])

    def test_no_engine_requirement_preserves_free_selection(self):
        self.open(engine='')
        value,ident,_=self.decide('analyst',[self.reply(actions=[self.act('radare_decompile')],claims=[self.value_claim()])])
        self.dispatch(value,ident);collect(self.loop)
        self.assertEqual(self.tools.calls,[self.act('radare_decompile')]);self.assertTrue(self.loop.contract_coverage('test')['satisfied'])

    def test_explicit_alternative_policy_allows_and_labels_radare(self):
        self.open(alternatives=['radare2'])
        value,ident,_=self.decide('analyst',[self.reply(actions=[self.act('radare_decompile')])])
        self.dispatch(value,ident)
        self.assertTrue(self.rows('tool_result')[0]['payload']['task_binding']['authorized_alternative'])
        self.assertEqual(self.tools.calls,[self.act('radare_decompile')])

    def test_unavailable_ghidra_does_not_switch_to_other_engine(self):
        self.tools.failure=FileNotFoundError('Ghidra fixture unavailable')
        value,ident,_=self.decide('analyst',[self.reply(actions=[self.act()])])
        self.dispatch(value,ident)
        self.assertEqual(self.tools.calls,[self.act()]);self.assertFalse(self.rows('tool_result'))
        self.assertIn('Ghidra fixture unavailable',self.rows('tool_failure')[0]['payload']['reason'])
        self.assertFalse(self.loop.contract_coverage('test')['satisfied'])

    def test_tool_task_itself_denies_bypassed_invalid_action(self):
        with self.assertRaises(ContractViolation):self.loop.tool_task(self.act('radare_decompile'),self.ref,0)
        self.assertFalse(self.tools.calls);self.assertEqual(self.loop.tool_calls,0)

    def test_coordinator_admission_denies_bypassed_wrong_engine_before_handler(self):
        with patch.object(self.tools,'execute') as native,self.assertRaises(ContractViolation):
            self.c.execute('invalid',Invocation('analysis.radare_decompile',dict(procedure='checksum')))
        native.assert_not_called();self.assertNotIn('invalid',self.c.journal.tasks(self.c.run_id))
        self.assertFalse(self.rows('task_contract_rejection')[0]['payload']['native_dispatch'])

    def test_coordinator_admission_denies_bypassed_wrong_function(self):
        with patch.object(self.tools,'execute') as native,self.assertRaises(ContractViolation):
            self.c.execute('invalid',Invocation('analysis.ghidra_decompile',dict(procedure='transform')))
        native.assert_not_called()

    def test_claim_admission_denies_wrong_argument_before_decoder(self):
        p=dict(source_decision=self.ref,index=0,claim=self.value_claim(argument=1,expected=10))
        from rea_analysis import StaticAnalysis
        with patch.object(StaticAnalysis,'command') as decoder,self.assertRaises(ContractViolation):
            self.c.execute('invalid',Invocation('core.claim_verify',p))
        decoder.assert_not_called();self.assertFalse(self.rows('claim_verdict'))

    def test_direct_native_adapter_rechecks_scope_before_its_backend(self):
        adapter=AgentTools('/fixture/not-executed')
        with patch.object(adapter,'_execute') as backend,self.assertRaises(ContractViolation):
            adapter.execute(Context(self.c.master,'manual'),self.act('radare_decompile'))
        backend.assert_not_called()

    def test_direct_claim_verifier_rechecks_scope_before_decoder(self):
        from rea_analysis import StaticAnalysis
        with patch.object(StaticAnalysis,'command') as decoder,self.assertRaises(ContractViolation):
            verify(Context(self.c.master,'manual'),dict(source_decision=self.ref,index=0,claim=self.value_claim(argument=1)))
        decoder.assert_not_called()

    def test_model_cannot_replace_contract_or_target(self):
        for extra in (dict(task_contract=self.contract.document),dict(target_sha256='0'*64)):
            bad=self.reply();bad['value'].update(extra)
            value,_,calls=self.decide('planner',[bad])
            self.assertIsNone(value);self.assertEqual(calls,1)
        self.assertFalse(self.tools.calls)

    def test_contract_does_not_grant_unregistered_shell(self):
        value,_,calls=self.decide('analyst',[self.reply(actions=[dict(operation='shell',procedure='checksum')])])
        self.assertIsNone(value);self.assertEqual(calls,1);self.assertFalse(self.tools.calls)

    def test_repair_uses_existing_call_budget(self):
        self.open(budgets=dict(model_calls=1,tokens=2000000))
        with patch.object(self.model,'complete',return_value=self.reply(claims=[self.value_claim(argument=1)])) as model:
            with self.assertRaises(BudgetExhausted):self.loop.decide('analyst','inspect')
        self.assertEqual(model.call_count,1);self.assertFalse(self.tools.calls)

    def test_discovery_cannot_satisfy_ghidra_requirement(self):
        value,ident,_=self.decide('analyst',[self.reply(actions=[self.act('functions','')],claims=[self.value_claim()])])
        self.dispatch(value,ident);collect(self.loop)
        state=self.loop.contract_coverage('test')
        self.assertFalse(state['satisfied']);self.assertIn('required_engine_observation',state['missing'])

    def test_actual_engine_mismatch_is_not_published_as_valid_evidence(self):
        # Fault injection is explicit: the admitted backend lies about its result.
        def wrong(ctx,action):self.tools.calls.append(action);return dict(engine='radare2',target_sha256=ctx.master.digest)
        value,ident,_=self.decide('analyst',[self.reply(actions=[self.act()])])
        with patch.object(self.tools,'execute',side_effect=wrong),self.assertRaises(RecoveryRequired):self.dispatch(value,ident)
        self.assertFalse(self.rows('tool_result'))

    def test_foreign_target_result_is_not_published_as_valid_evidence(self):
        def wrong(ctx,action):return dict(engine='ghidra',target_sha256='0'*64)
        value,ident,_=self.decide('analyst',[self.reply(actions=[self.act()])])
        with patch.object(self.tools,'execute',side_effect=wrong),self.assertRaises(RecoveryRequired):self.dispatch(value,ident)
        self.assertFalse(self.rows('tool_result'))

    def test_nested_provider_cannot_hide_radare_behind_ghidra_label(self):
        with self.assertRaises(ContractViolation):self.contract.observation(self.act(),
            dict(engine='ghidra',result=dict(provider=dict(id='radare2'))),self.c.master.digest)

    def test_nested_subject_digest_must_match_the_requested_target(self):
        with self.assertRaises(ContractViolation):self.contract.observation(self.act(),
            dict(engine='ghidra',result=dict(subject=dict(digest=dict(sha256='0'*64)))),self.c.master.digest)

    def test_provider_observation_cannot_silently_change_the_function(self):
        with self.assertRaises(ContractViolation):self.contract.observation(self.act(),
            dict(engine='ghidra',result=dict(parameters=dict(procedure='transform'))),self.c.master.digest)

    def test_cli_structured_flags_create_exact_scope_before_any_tool(self):
        from rea_llm_orchestration import main
        argv=[str(self.target),'--state',str(self.work/'not-created.sqlite'),'--model','not-called',
              '--goal','inspect','--require-engine','ghidra','--procedure','custom','--arguments','[7]']
        with (patch('rea_task_contract.TaskContract.create',side_effect=ValueError('capture')) as create,
                patch('rea_llm_orchestration.AgentTools') as tools):
            with self.assertRaisesRegex(ValueError,'capture'):main(argv)
        self.assertEqual(create.call_args.args,(self.c.master.digest,[dict(procedure='custom',arguments=[7])],'ghidra',[]))
        tools.assert_not_called()

    def test_cli_foreign_target_file_rejected_before_tools(self):
        from rea_llm_orchestration import main
        file=self.work/'foreign.json';doc=self.contract.document;doc['target_sha256']='0'*64;file.write_text(json.dumps(doc))
        with patch('rea_llm_orchestration.AgentTools') as tools,self.assertRaises(ContractViolation):
            main([str(self.target),'--state',str(self.work/'not-created.sqlite'),'--model','not-called','--goal','inspect','--task-contract',str(file)])
        tools.assert_not_called()

    def test_wrong_target_contract_refused_before_run_creation(self):
        doc=self.contract.document;doc['target_sha256']='0'*64
        before=len(self.c.journal.db.execute('SELECT * FROM durable_runs').fetchall())
        with self.assertRaises(ContractViolation):RunCoordinator(self.target,self.store,self.reg,local_authority(self.reg),configuration=dict(task_contract=doc))
        self.assertEqual(len(self.c.journal.db.execute('SELECT * FROM durable_runs').fetchall()),before)

    def test_contract_document_copy_cannot_mutate_the_pin(self):
        doc=self.contract.document;doc['functions'][0]['arguments']=[1]
        self.assertEqual(self.contract.document['functions'][0]['arguments'],[3])

    def test_runtime_contract_replacement_stops_before_model(self):
        pin=self.c.task_contract
        self.c.task_contract=TaskContract.create(self.c.master.digest,[dict(procedure='checksum',arguments=[1])],'ghidra')
        try:
            with patch.object(self.model,'complete') as model,self.assertRaises(RecoveryRequired):
                self.loop.decide('analyst','inspect')
            model.assert_not_called();self.assertFalse(self.tools.calls)
        finally:self.c.task_contract=pin

    def test_sufficient_model_without_requested_input_proof_remains_insufficient(self):
        def complete(messages,schema,**kw):
            inp=json.loads(messages[-1]['content']);role=inp['role']
            r=self.reply(actions=[self.act()] if role in ('planner','analyst') else [])
            r['value']['evidence_refs']=inp.get('decision_constraints',{}).get('required_evidence_refs') or [inp['evidence'][-1]['id']]
            r['value']['assessment']='sufficient'
            return r
        with patch.object(self.model,'complete',side_effect=complete):report=self.loop.run()
        self.assertEqual(report['status'],'partial');self.assertFalse(report['goal_verified'])
        self.assertEqual(report['effective_critic_assessment'],'insufficient')
        self.assertFalse(report['task_contract']['coverage']['satisfied'])
        self.assertEqual(self.tools.calls,[self.act()])

    def test_unavailable_required_engine_closes_full_run_without_substitution(self):
        self.tools.failure=FileNotFoundError('Required engine unavailable')
        def complete(messages,schema,**kw):
            inp=json.loads(messages[-1]['content']);role=inp['role']
            r=self.reply(actions=[self.act()] if role in ('planner','analyst') else [])
            r['value']['evidence_refs']=inp.get('decision_constraints',{}).get('required_evidence_refs') or [inp['evidence'][-1]['id']]
            return r
        with patch.object(self.model,'complete',side_effect=complete):report=self.loop.run()
        self.assertEqual(report['status'],'partial');self.assertFalse(report['goal_verified'])
        self.assertEqual(report['effective_critic_assessment'],'insufficient')
        self.assertFalse(report['task_contract']['coverage']['satisfied'])
        self.assertEqual(self.tools.calls,[self.act()]);self.assertFalse(self.rows('tool_result'))

    def test_changed_contract_resume_refused(self):
        run=self.c.run_id;self.c.close();doc=self.contract.document;doc['functions'][0]['arguments']=[1]
        with self.assertRaises(RecoveryRequired):RunCoordinator(self.target,self.store,self.reg,local_authority(self.reg),run_id=run,
            configuration=dict(self.configuration,task_contract=doc))
        self.assertFalse(self.tools.calls)

    def test_contract_cannot_be_added_after_coordinator_creation(self):
        registry=registry_for(model=self.model);store=EvidenceStore(self.work/'other.sqlite')
        c=RunCoordinator(self.target,store,registry,local_authority(registry))
        try:
            with self.assertRaises(ContractViolation):LlmAnalysis(c.master,self.model,None,'inspect',task_contract=self.contract.document)
        finally:c.close();store.close()

    def test_contract_coverage_rejects_foreign_evidence(self):
        with self.assertRaises(ContractViolation):self.contract.coverage([dict(id=1,target='0'*64,kind='tool_result',payload={})],self.c.master.digest)

    def test_no_function_names_are_special_cased(self):
        c=TaskContract.create(self.c.master.digest,[dict(procedure='custom_namespace.method',arguments=[-12,99])],'retdec')
        c.action(dict(operation='retdec_decompile',procedure='custom_namespace.method'))
        c.claim(dict(procedure='custom_namespace.method',arguments=[-12,99]))
        with self.assertRaises(ContractViolation):c.claim(dict(procedure='custom_namespace.method',arguments=[-12,98]))

    def test_multiple_functions_bind_each_argument_tuple_not_a_cross_product(self):
        c=TaskContract.create(self.c.master.digest,[dict(procedure='one',arguments=[2]),dict(procedure='two',arguments=[3])])
        c.claim(dict(procedure='one',arguments=[2]));c.claim(dict(procedure='two',arguments=[3]))
        with self.assertRaises(ContractViolation):c.claim(dict(procedure='one',arguments=[3]))
        with self.assertRaises(ContractViolation):c.claim(dict(procedure='two',arguments=[2]))

    def test_hex_identity_normalization_does_not_rewrite_model_claim(self):
        c=TaskContract.create(self.c.master.digest,[dict(procedure='0xAB',arguments=[3])])
        model_claim=dict(procedure='0x00ab',arguments=[3]);before=copy.deepcopy(model_claim)
        c.claim(model_claim);self.assertEqual(model_claim,before)

    def test_duplicate_or_implicit_alternative_policies_refused(self):
        doc=self.contract.document;doc['alternative_engines']=['ghidra']
        with self.assertRaises(ValueError):TaskContract.parse(doc)
        doc['required_engine']='';doc['alternative_engines']=['radare2']
        with self.assertRaises(ValueError):TaskContract.parse(doc)

    def test_generation_schema_is_idempotent_and_enforces_exact_pairs(self):
        from rea_model_adapter import validate
        from rea_decision_repair import constrain_citations
        schema=self.contract.decision_schema(self.loop.schema)
        self.assertEqual(self.contract.decision_schema(schema),schema)
        constrain_citations(schema,[self.ref])
        validate(self.reply(claims=[self.value_claim()])['value'],schema)
        with self.assertRaises(ValueError):validate(self.reply(claims=[self.value_claim(argument=1)])['value'],schema)
        with self.assertRaises(ValueError):validate(self.reply(actions=[self.act(procedure='transform')])['value'],schema)

    def test_generation_projection_does_not_widen_a_narrower_caller_schema(self):
        from rea_model_adapter import validate
        schema=copy.deepcopy(self.loop.schema);schema['properties']['claims']['items']['properties']['procedure']['enum']=['other']
        schema=self.contract.decision_schema(schema)
        self.assertEqual(schema['properties']['claims']['maxItems'],0)
        with self.assertRaises(ValueError):validate(self.reply(claims=[self.value_claim()])['value'],schema)

    def test_scoped_planning_and_analysis_handoffs_preserve_contract(self):
        from test_decision_routing import Scripted
        from test_quality_routing import profile
        from rea_decision_routing import DecisionRouter,decision_policy,SCHEMA
        for role in ('planner','analyst'):
            with self.subTest(role=role):
                p=profile('alternate');p['tasks']=['planning','analysis']
                policy=decision_policy(dict(schema=SCHEMA,profiles=[p],limits=dict(models=2,model_calls=24,tokens=1048576,seconds=120,cost_micros=0),
                    resource_directory=str(self.work/('resources-'+role)),cloud_consent=None,cloud_auth_directory=None))
                primary=Scripted('primary',{role:'format'});registry=registry_for(model=primary,decision_policy=policy)
                store=EvidenceStore(self.work/('routing-'+role+'.sqlite'))
                c=RunCoordinator(self.target,store,registry,local_authority(registry),configuration=dict(task_contract=self.contract.document,decision_routing=policy),
                    window_seconds=30,budgets=dict(model_calls=24,tokens=1048576))
                try:
                    loop=LlmAnalysis(c.master,primary,None,'Scripted handoff')
                    loop.decision_router=DecisionRouter(c,primary,policy,adapter_factory=lambda p,pol:Scripted(p['model']),prepare=lambda *a:dict(fixture=True))
                    value,ident=loop.decide(role,'Use required function',allowed_actions=[self.act()])
                    self.assertEqual(value['actions'],[self.act()])
                    rows=store.read(c.run_id,c.master.digest,'agent_decision');accepted=next(r for r in rows if r['id']==ident)
                    self.assertEqual(accepted['payload']['task_contract_sha256'],self.contract.digest)
                    children=c.journal.db.execute('SELECT document FROM durable_runs WHERE id!=?',(c.run_id,)).fetchall()
                    self.assertTrue(children)
                    self.assertTrue(all(json.loads(r[0])['configuration']['configuration']['task_contract']==self.contract.document for r in children))
                finally:c.close();store.close()


if __name__=='__main__':unittest.main()
