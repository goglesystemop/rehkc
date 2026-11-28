"""Simulated model/tools; regression proofs only, never real inference/IDA claims."""
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_llm_orchestration import LlmAnalysis, action_key
from rea_model_adapter import LocalModelAdapter
from rea_model_adapter import validate
from rea_orchestrator import EvidenceStore, MasterOrchestrator, Context
from ida_live_probe import xref_replanning_proof

PSEUDO={'operation':'ida_pseudocode','procedure':'0x401000'}
XREF={'operation':'ida_xrefs','procedure':'0x401000'}
GHIDRA={'operation':'ghidra_decompile','procedure':'0x401000'}


class FixtureTools:
    ida=object()
    sandbox=None
    def __init__(self,fail=False):self.actions=[];self.fail=fail
    def execute(self,ctx,action):
        self.actions.append(action)
        if action==XREF and self.fail:raise ConnectionError('simulated offline IDA')
        data={'address':'0x401000','name':'fixture','text':'int fixture() { return 1; }','truncated':False}
        if action==XREF:
            data={'address':'0x401000','name':'fixture','scope':'references to/from function entry only',
                  'truncated':False,'incoming':[{'from':'0x402000','to':'0x401000','type':'CALL_NEAR'}],
                  'outgoing':[]}
        value={'engine':'ghidra' if action==GHIDRA else 'ida','address':'0x401000','result':data}
        if action!=GHIDRA:
            value.update(operation=action['operation'],database={'instance_id':'simulated'},
                provenance={'source':'simulated','target_sha256':ctx.master.digest},validation={'functional_equivalence_verified':False})
            value['evidence_ref']=ctx.publish('static_provider_observation',value,[ctx.decision_evidence])
        return value


class FollowupTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        p=Path(self.tmp.name);self.target=p/'fixture';self.target.write_bytes(b'known inert source fixture')
        self.store=EvidenceStore(p/'evidence.sqlite');self.addCleanup(self.store.close)
        self.master=MasterOrchestrator(self.target,self.store,timeout=60)
        self.model=LocalModelAdapter('lmstudio','http://127.0.0.1:1234','simulated',context=16384)
        self.tools=FixtureTools();self.loop=LlmAnalysis(self.master,self.model,self.tools,'Inspect fixture',rounds=1)
        self.requests=[];self.review_count=0;self.decline=None;self.wrong_action=False;self.omit_ref=False
        self.final_omit_ref=False

    def response(self,messages,schema,**kw):
        inp=json.loads(messages[-1]['content']);self.requests.append(inp);self.model.calls+=1
        constraints=inp.get('decision_constraints',{});role=inp['role'];required=constraints.get('required_evidence_refs',[])
        rows=self.store.read(self.master.run_id,self.master.digest)
        available=[e['id'] for e in inp['evidence']]
        refs=list(dict.fromkeys([*required,*available[-2:]]))
        actions=[PSEUDO,GHIDRA] if role in ('planner','analyst') else []
        if constraints.get('allowed_actions') is not None:
            actions=constraints['allowed_actions'][:1]
            if role==self.decline:actions=[]
            if self.wrong_action and role=='analyst':actions=[{'operation':'ida_disassemble','procedure':'0x401000'}]
            if self.omit_ref and role=='planner':refs=[i for i in refs if i not in required]
        if role=='critic':
            self.review_count+=1
            if self.review_count==1:
                refs=[e['id'] for e in rows if e['kind']=='tool_result'][-2:]
                actions=[XREF]
            else:actions=[{'operation':'ida_disassemble','procedure':'0x401000'}]
            if self.final_omit_ref and self.review_count>1:refs=available[-1:]
        return {'value':{'rationale':'Simulated reasoning for contract test','evidence_refs':refs,'hypotheses':[],
                'actions':actions,'assessment':'insufficient'},'model':'simulated','transport':{'provider':'simulated'},'usage':{}}

    def run_loop(self):
        with patch.object(self.model,'complete',side_effect=self.response):return self.loop.run()

    def seed(self,actions=None,refs_new=True):
        previous=self.master.record('critic','agent_decision',{'decision':{'assessment':'insufficient'}})
        result=self.master.record('analyst','tool_result',{'action':PSEUDO,'result':{},'limitations':[]})
        d={'rationale':'simulated','evidence_refs':[result if refs_new else previous],
           'hypotheses':[],'actions':actions if actions is not None else [XREF],'assessment':'insufficient'}
        critic=self.master.record('critic','agent_decision',{'decision':d})
        return d,critic,previous,result

    def test_real_scheduler_causal_chain_and_final_insufficient_preserved(self):
        r=self.run_loop();rows=r['evidence'];byid={e['id']:e for e in rows}
        self.assertCountEqual(self.tools.actions[:2],[PSEUDO,GHIDRA]);self.assertEqual(self.tools.actions[2:], [XREF]);self.assertEqual(len(self.requests),7)
        self.assertEqual(r['critic_assessment']['assessment'],'insufficient');self.assertFalse(r['goal_verified'])
        self.assertEqual(r['budget']['followup_state'],'reviewed');self.assertEqual(r['budget']['tool_calls'],3)
        self.assertEqual(r['budget']['max_tool_calls'],3);self.assertFalse(r['budget']['deadline_extended'])
        x=next(e for e in rows if e['kind']=='tool_result' and e['payload']['action']==XREF)
        critic=next(e for e in rows if e['kind']=='agent_decision' and e['agent']=='critic' and XREF in e['payload']['decision']['actions'])
        plan=next(e for e in rows if e['kind']=='critic_followup_plan')
        self.assertIn(critic['id'],x['parents']);self.assertIn(critic['id'],plan['parents'])
        final=[e for e in rows if e['kind']=='agent_decision' and e['agent']=='critic'][-1]
        self.assertIn(x['id'],final['payload']['decision']['evidence_refs'])
        self.assertTrue(any(e['kind']=='static_engine_comparison' and e['payload']['pairs'] for e in rows))

    def test_second_followup_never_granted_even_with_new_proposal(self):
        r=self.run_loop();final=[e for e in r['evidence'] if e['kind']=='agent_decision' and e['agent']=='critic'][-1]
        actions,reason=self.loop.followup_candidates(final['payload']['decision'],final['id'])
        self.assertEqual((actions,reason),([], 'already_consumed'));self.assertEqual(len(self.tools.actions),3)

    def test_planner_can_decline_no_deterministic_fallback(self):
        self.decline='planner';r=self.run_loop()
        self.assertCountEqual(self.tools.actions,[PSEUDO,GHIDRA]);self.assertEqual(r['budget']['followup_state'],'planner_declined_or_failed')

    def test_analyst_can_decline_no_deterministic_fallback(self):
        self.decline='analyst';r=self.run_loop()
        self.assertCountEqual(self.tools.actions,[PSEUDO,GHIDRA]);self.assertEqual(r['budget']['followup_state'],'analyst_declined_or_failed')

    def test_analyst_cannot_substitute_unapproved_action(self):
        self.wrong_action=True;r=self.run_loop()
        self.assertCountEqual(self.tools.actions,[PSEUDO,GHIDRA]);self.assertGreater(r['model_failures'],0)

    def test_missing_critic_citation_rejects_plan(self):
        self.omit_ref=True;r=self.run_loop()
        self.assertCountEqual(self.tools.actions,[PSEUDO,GHIDRA]);self.assertEqual(r['model_failures'],2)

    def test_failed_xref_is_reviewed_without_retry(self):
        self.tools.fail=True;r=self.run_loop()
        self.assertEqual(self.tools.actions.count(XREF),1);self.assertEqual(r['budget']['followup_state'],'reviewed')
        failure=next(e for e in r['evidence'] if e['kind']=='tool_failure')
        final=[e for e in r['evidence'] if e['kind']=='agent_decision' and e['agent']=='critic'][-1]
        self.assertIn(failure['id'],final['payload']['decision']['evidence_refs'])

    def test_no_progress_without_new_result_citation(self):
        d,c,p,_=self.seed(refs_new=False)
        self.assertEqual(self.loop.followup_candidates(d,c,p),([], 'no_cited_new_observation'))

    def test_older_results_cannot_fund_another_round(self):
        d,c,_,result=self.seed()
        self.assertEqual(self.loop.followup_candidates(d,c,result),([], 'no_cited_new_observation'))

    def test_fake_critic_source_rejected(self):
        d,c,p,_=self.seed();d=dict(d,rationale='not the stored decision')
        self.assertEqual(self.loop.followup_candidates(d,c,p),([], 'invalid_critic_source'))

    def test_no_dynamic_sandbox_grace_task(self):
        d,c,p,_=self.seed([{'operation':'sandbox_capture','profile':'disposable'}])
        self.assertEqual(self.loop.followup_candidates(d,c,p),([], 'no_novel_static_action'))

    def test_duplicate_hex_spellings_and_existing_attempts_rejected(self):
        a={'operation':'ida_xrefs','procedure':'0x00401000'};self.loop.attempted.add(action_key(a))
        d,c,p,_=self.seed();self.assertEqual(self.loop.followup_candidates(d,c,p),([], 'no_novel_static_action'))
        self.assertIsNone(self.loop.tool_task(XREF,c,0))

    def test_model_budget_not_reset_or_increased(self):
        d,c,p,_=self.seed();self.model.calls=10
        self.assertEqual(self.loop.followup_candidates(d,c,p),([], 'model_call_budget'))
        self.assertEqual(self.model.max_calls,12)

    def test_deadline_not_extended(self):
        d,c,p,_=self.seed();self.master.deadline=time.monotonic()+.25
        self.assertEqual(self.loop.followup_candidates(d,c,p),([], 'time_budget'))

    def test_no_grace_when_critic_says_sufficient(self):
        d,c,p,_=self.seed();d=dict(d,assessment='sufficient')
        self.assertEqual(self.loop.followup_candidates(d,c,p),([], 'no_insufficient_review'))

    def test_mandatory_context_survives_recent_evidence_and_byte_trimming(self):
        d,c,_,_=self.seed()
        for i in range(14):self.master.record('worker','tool_failure',{'reason':'x'*1500})
        self.model.context=8192
        self.loop=LlmAnalysis(self.master,self.model,self.tools,'Inspect fixture',rounds=1)
        with patch.object(self.model,'complete',side_effect=self.response):
            value,_=self.loop.decide('planner','Replan from critic',allowed_actions=[XREF],required_refs=(c,))
        self.assertIsNotNone(value);self.assertIn(c,[e['id'] for e in self.requests[-1]['evidence']])

    def test_schema_only_allows_visible_citations_after_trimming(self):
        d,c,_,_=self.seed()
        for i in range(14):self.master.record('worker','tool_failure',{'reason':'x'*1500,'nested_old_citation':c})
        self.model.context=8192;captured=[]
        self.loop=LlmAnalysis(self.master,self.model,self.tools,'Inspect fixture',rounds=1)
        def complete(messages,schema,**kw):
            inp=json.loads(messages[-1]['content']);captured.append((inp,schema))
            value={'rationale':'Simulated','evidence_refs':[c],'hypotheses':[],'actions':[],'assessment':'insufficient'}
            return {'value':value,'model':'simulated','transport':{},'usage':{}}
        with patch.object(self.model,'complete',side_effect=complete):value,_=self.loop.decide('critic','Review')
        self.assertIsNone(value)  # c exists only in nested text, not the visible record list.
        inp,schema=captured[0];self.assertEqual(schema['properties']['evidence_refs']['items']['enum'],[e['id'] for e in inp['evidence']])
        self.assertNotIn(c,schema['properties']['evidence_refs']['items']['enum'])
        self.assertNotIn('enum',self.loop.schema['properties']['evidence_refs']['items'])

    def test_xref_context_exposes_edges_and_scope_not_only_identity(self):
        r=self.run_loop();req=[q for q in self.requests if q['role']=='critic'][-1]
        excerpts=[e['data_excerpt'] for e in req['evidence'] if e['kind']=='tool_result' and 'ida_xrefs' in e['data_excerpt']]
        self.assertEqual(len(excerpts),1);data=json.loads(excerpts[0])['observation']
        self.assertEqual(data['incoming_count'],1);self.assertEqual(data['outgoing_count'],0)
        self.assertEqual(data['incoming'][0]['from'],'0x402000');self.assertIn('entry',data['scope'])

    def test_backend_catalog_and_observed_identity_do_not_relabel_other_engines(self):
        self.run_loop();req=[q for q in self.requests if q['role']=='critic'][-1]
        self.assertEqual(req['operation_engines']['radare_decompile'],'radare2')
        self.assertEqual(req['operation_engines']['ghidra_decompile'],'ghidra')
        self.assertTrue(req['observed_static_engines']['ghidra']);self.assertTrue(req['observed_static_engines']['ida'])
        self.assertIs(type(req['observed_static_engines']['ida']),int)

    def test_stalled_normal_round_does_not_trigger_grace_retry(self):
        self.loop.rounds=2;r=self.run_loop()
        self.assertCountEqual(self.tools.actions,[PSEUDO,GHIDRA]);self.assertEqual(r['budget']['stop_reason'],'no_new_actions')
        self.assertFalse(r['budget']['followup_used'])

    def test_action_ceiling_remains_bounded_for_novel_requests(self):
        parent=self.master.record('planner','agent_decision',{})
        self.assertIsNotNone(self.loop.tool_task(PSEUDO,parent,0))
        self.assertIsNotNone(self.loop.tool_task(GHIDRA,parent,1))
        self.assertIsNone(self.loop.tool_task(XREF,parent,2))
        self.assertIsNotNone(self.loop.tool_task(XREF,parent,2,followup=True))
        self.assertIsNone(self.loop.tool_task({'operation':'ida_disassemble','procedure':'0x401000'},parent,3,followup=True))

    def test_learned_symbol_alias_does_not_repeat_same_native_query(self):
        self.run_loop();parent=self.master.record('planner','agent_decision',{})
        self.assertIsNone(self.loop.tool_task({'operation':'ida_pseudocode','procedure':'fixture'},parent,10,followup=True))
        self.assertEqual(len(self.tools.actions),3)

    def test_final_citation_failure_keeps_original_insufficient_review(self):
        self.final_omit_ref=True;r=self.run_loop()
        self.assertEqual(r['budget']['followup_state'],'review_failed');self.assertEqual(r['critic_assessment']['actions'],[XREF])
        self.assertEqual(r['model_failures'],2);self.assertEqual(self.tools.actions.count(XREF),1)

    def test_proof_needs_whole_chain_and_same_function_backend_comparison(self):
        r=self.run_loop();proof=xref_replanning_proof(r)
        self.assertTrue(proof['passed']);self.assertEqual(len(proof['causal_xref_chains']),1)
        for e in r['evidence']:
            if e['kind']=='static_engine_comparison':
                for pair in e['payload']['pairs']:
                    pair['left']['address']=pair['right']['address']='0x999999'
        self.assertFalse(xref_replanning_proof(r)['passed'])

    def test_proof_does_not_credit_direct_or_uncited_xrefs(self):
        r=self.run_loop();x=next(e for e in r['evidence'] if e['kind']=='tool_result' and e['payload']['action']==XREF)
        x['parents']=[];self.assertFalse(xref_replanning_proof(r)['passed'])

    def test_proof_requires_final_critic_to_cite_the_actual_xref_result(self):
        r=self.run_loop();final=[e for e in r['evidence'] if e['kind']=='agent_decision' and e['agent']=='critic'][-1]
        final['payload']['decision']['evidence_refs']=[]
        self.assertFalse(xref_replanning_proof(r)['passed'])

    def aliased_report(self):
        r=self.run_loop()
        for e in r['evidence']:
            if e['kind']=='agent_decision' and e['agent']=='analyst':
                for action in e['payload']['decision']['actions']:
                    if action['operation']=='ida_xrefs':action['procedure']='fixture'
            if e['kind']=='tool_result' and e['payload']['action']['operation']=='ida_xrefs':
                e['payload']['action']['procedure']='fixture'
        return r

    def test_proof_accepts_earlier_same_database_observed_alias(self):
        self.assertTrue(xref_replanning_proof(self.aliased_report())['passed'])

    def test_proof_rejects_unobserved_alias(self):
        r=self.aliased_report()
        for e in r['evidence']:
            if e['kind']=='static_provider_observation':e['payload']['result']['name']='different'
        self.assertFalse(xref_replanning_proof(r)['passed'])

    def test_proof_rejects_alias_observed_only_after_decision(self):
        r=self.aliased_report()
        for e in r['evidence']:
            if e['kind']=='static_provider_observation' and e['payload']['operation']=='ida_pseudocode':e['id']=9999
        self.assertFalse(xref_replanning_proof(r)['passed'])

    def test_proof_rejects_alias_from_other_target_or_database(self):
        import copy
        original=self.aliased_report()
        for field in ('target','database'):
            r=copy.deepcopy(original)
            for e in r['evidence']:
                if e['kind']=='static_provider_observation' and e['payload']['operation']=='ida_pseudocode':
                    if field=='target':e['payload']['provenance']['target_sha256']='f'*64
                    else:e['payload']['database']['instance_id']='other'
            self.assertFalse(xref_replanning_proof(r)['passed'])

    def test_proof_rejects_ambiguous_alias(self):
        import copy
        r=self.aliased_report()
        e=copy.deepcopy(next(e for e in r['evidence'] if e['kind']=='static_provider_observation'))
        e['id']=0;e['payload']['result']['address']='0x999999';r['evidence'].append(e)
        self.assertFalse(xref_replanning_proof(r)['passed'])

    def test_proof_requires_result_address_to_match_selected_function(self):
        r=self.run_loop()
        for e in r['evidence']:
            if e['kind']=='tool_result' and e['payload']['action']['operation']=='ida_xrefs':
                e['payload']['result']['result']['address']='0x999999'
        self.assertFalse(xref_replanning_proof(r)['passed'])


if __name__=='__main__':unittest.main()
