"""No model service: real ELF validator, scripted decisions and real SIGKILL.

Fixtures never run the compiled target. Scripted native output is labelled;
real Ghidra/LM Studio acceptance lives in a separate opt-in driver.
"""
import copy
from contextlib import closing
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

sys.path[:0] = [str(Path(__file__).resolve().parents[1]/'app')]
from rea_claims import collect
from rea_critic_closure import close_no_actions, scope, evaluation, new_proofs
from rea_durable_analysis import registry_for, local_authority
from rea_llm_orchestration import LlmAnalysis
from rea_model_adapter import LocalModelAdapter
from rea_orchestrator import EvidenceStore
from rea_run_coordinator import RunCoordinator
from rea_task_contract import TaskContract
from rea_task_store import TaskStore
from test_claim_validation import SOURCE, claim


class FixtureTools:
    ida = None
    sandbox = None
    def __init__(self, root): self.root = root
    def execute(self, ctx, action):
        with (self.root/'native-calls').open('a') as f: f.write(json.dumps(action)+'\n')
        return dict(engine='ghidra', observed_result='SCRIPTED tool fixture, not real Ghidra')


def prepare(root, run=None, budgets=None):
    store = EvidenceStore(root/'state.sqlite')
    model = LocalModelAdapter('lmstudio', 'http://127.0.0.1:1234', 'scripted', context=16384)
    tools = FixtureTools(root); registry = registry_for(tools, model)
    import hashlib
    document = TaskContract.create(hashlib.sha256((root/'known.elf').read_bytes()).hexdigest(),
                                  [dict(procedure='checksum', arguments=[3])], 'ghidra').document
    c = RunCoordinator(root/'known.elf', store, registry, local_authority(registry), run_id=run,
        configuration=dict(model=model.identity, task_contract=document), window_seconds=30,
        budgets=budgets or dict(tokens=1048576,active_ms=14400000))
    return store, model, c, LlmAnalysis(c.master, model, tools, 'Decompile checksum(3) with Ghidra')


def seed(loop, role, expected=None, assessment='insufficient'):
    master = loop.master
    ref = loop.contract_ref
    decision = dict(rationale='SCRIPTED fixture judgment', actions=[], hypotheses=[], evidence_refs=[ref],
                    assessment=assessment, claims=[] if expected is None else [claim(expected=expected, refs=[ref])])
    ident = master.record(role, 'agent_decision', dict(role=role, decision=decision,
        task_contract_sha256=loop.contract.digest))
    return decision, ident


def scripted(root, assessment='sufficient', closing_claim=True):
    def response(messages, schema, **kw):
        inp = json.loads(messages[-1]['content']); role = inp['role']
        kind = inp.get('critic_scope', {}).get('review_purpose')
        with (root/'model-calls').open('a') as f: f.write(json.dumps(dict(role=role,purpose=kind))+'\n')
        refs = inp.get('decision_constraints', {}).get('required_evidence_refs', [])
        refs = list(dict.fromkeys([*refs, inp['evidence'][-1]['id']]))
        closure = kind=='no_new_actions_closure'
        text = kind=='text_claim_correction'
        value = dict(rationale='SCRIPTED reviewed finite input; general analysis is unverified',
            evidence_refs=refs, hypotheses=[], actions=[], assessment=assessment if closure else 'sufficient' if text else 'insufficient',
            claims=[claim(expected=18, refs=refs)] if not closure or closing_claim else [],
            missing_requirements=['Model-reported uncertainty, not a validated gap'] if closure and assessment=='insufficient' else [])
        if role in ('planner','analyst'):
            old = any(e['kind']=='tool_result' for e in inp['evidence']) or bool(inp.get('already_attempted') and
                any(a[0]=='ghidra_decompile' for a in inp['already_attempted']))
            value['claims']=[claim(expected=18 if old else 0, refs=refs)]
            value['actions']=[] if old else [dict(operation='ghidra_decompile',procedure='checksum')]
        return dict(value=value, model='scripted', transport={}, usage={})
    return response


def crash_worker(root, run, gate):
    store, model, c, loop = prepare(root, run)
    (root/'run-id').write_text(c.run_id)
    old = c.once
    def checkpoint(key, callback, **kw):
        result = old(key, callback, **kw)
        hit = ((gate=='closure-result' and key=='critic-closure/result') or
               (gate=='response-unknown' and key.endswith('/issued-closure')) or
               (gate=='accepted-outcome' and key.endswith('/outcome-0') and
                any(e['kind']=='critic_closure_admission' and e['payload']['state']=='admitted'
                    for e in store.read(c.run_id,c.master.digest))))
        if hit:
            (root/'ready').write_text(key)
            while True: time.sleep(.02)
        return result
    c.once = checkpoint
    reply=scripted(root)
    def respond(messages,schema,**kwargs):
        result=reply(messages,schema,**kwargs)
        if gate=='response-lost' and json.loads(messages[-1]['content']).get('critic_scope',{}).get('review_purpose')=='no_new_actions_closure':
            (root/'ready').write_text('scripted response produced, not receipted')
            while True:time.sleep(.02)
        return result
    with patch.object(model, 'complete', side_effect=respond):
        report = loop.run()
    (root/'result.json').write_text(json.dumps({k:v for k,v in report.items() if k!='evidence'}))
    c.close(completed=report['status'] not in ('paused','aborted')); store.close()


class ClosureTests(unittest.TestCase):
    def setUp(self):
        if not shutil.which('cc') or not shutil.which('objdump'): self.skipTest('ELF compiler/decoder absent')
        self.tmp = tempfile.TemporaryDirectory(); self.root = Path(self.tmp.name)
        (self.root/'known.c').write_text(SOURCE)
        subprocess.run(['cc','-O0','-no-pie','-o',str(self.root/'known.elf'),str(self.root/'known.c')],check=True,capture_output=True)
        self.store, self.model, self.c, self.loop = prepare(self.root)
    def tearDown(self):
        self.c.close(); self.store.close(); self.tmp.cleanup()
    def count(self, name):
        p=self.root/name
        return len(p.read_text().splitlines()) if p.exists() else 0
    def new_case(self):
        old=seed(self.loop,'critic')
        seed(self.loop,'planner',18); collect(self.loop)
        return old
    def test_new_verified_source_claim_closes_once_no_tools(self):
        old=self.new_case()
        with patch.object(self.model,'complete',side_effect=scripted(self.root)):
            result=close_no_actions(self.loop,*old)
            repeat=close_no_actions(self.loop,*old)
        self.assertEqual(result,repeat); self.assertEqual(result[0]['assessment'],'sufficient')
        self.assertEqual(self.count('model-calls'),1); self.assertEqual(self.count('native-calls'),0)
        self.assertEqual(self.c.journal.run(self.c.run_id)['consumed']['model_calls'],1)
        self.assertEqual(self.loop.closure_result['state'],'completed')
    def test_no_new_evidence_no_model_call(self):
        old=seed(self.loop,'critic')
        with patch.object(self.model,'complete') as call: close_no_actions(self.loop,*old)
        call.assert_not_called(); self.assertEqual(self.loop.closure_result['state'],'no_new_verified_evidence')
    def test_repeated_verified_same_role_claim_is_not_new(self):
        seed(self.loop,'planner',18); collect(self.loop); old=seed(self.loop,'critic')
        seed(self.loop,'planner',18); collect(self.loop)
        self.assertFalse(new_proofs(self.loop,old[1]))
        with patch.object(self.model,'complete') as call: close_no_actions(self.loop,*old)
        call.assert_not_called()
    def test_refuted_claim_does_not_admit_closure(self):
        old=seed(self.loop,'critic'); seed(self.loop,'planner',0)
        with patch.object(self.model,'complete') as call: close_no_actions(self.loop,*old)
        call.assert_not_called(); self.assertEqual(self.loop.closure_result['state'],'no_new_verified_evidence')
    def test_delayed_verification_of_prior_source_is_new_evidence(self):
        seed(self.loop,'planner',18);old=seed(self.loop,'critic');collect(self.loop)
        self.assertTrue(new_proofs(self.loop,old[1]))
        with patch.object(self.model,'complete',side_effect=scripted(self.root)):
            close_no_actions(self.loop,*old)
        self.assertEqual(self.count('model-calls'),1)
    def test_critic_self_verdict_alone_is_not_new_evidence(self):
        old=seed(self.loop,'critic',18); collect(self.loop)
        with patch.object(self.model,'complete') as call: close_no_actions(self.loop,*old)
        call.assert_not_called()
    def test_budget_exhausted_no_call_or_success(self):
        old=self.new_case()
        self.c.journal.reserve(self.c.run_id,self.c.owner,self.c.fence,model_calls=15)
        with patch.object(self.model,'complete') as call: result=close_no_actions(self.loop,*old)
        call.assert_not_called(); self.assertEqual(result,old)
        self.assertEqual(self.loop.closure_result['state'],'budget_exhausted')
    def test_token_budget_exhausted_no_call(self):
        old=self.new_case();run=self.c.journal.run(self.c.run_id)
        self.c.journal.reserve(self.c.run_id,self.c.owner,self.c.fence,tokens=run['budgets']['tokens'])
        with patch.object(self.model,'complete') as call: close_no_actions(self.loop,*old)
        call.assert_not_called(); self.assertEqual(self.loop.closure_result['state'],'budget_exhausted')
    def test_deadline_insufficient_no_call(self):
        old=self.new_case()
        with patch('rea_critic_closure.time.monotonic',return_value=self.c.master.deadline-.5),patch.object(self.model,'complete') as call:
            close_no_actions(self.loop,*old)
        call.assert_not_called();self.assertEqual(self.loop.closure_result['state'],'budget_exhausted')
    def test_closure_insufficient_and_unverified_gap_are_preserved(self):
        old=self.new_case()
        with patch.object(self.model,'complete',side_effect=scripted(self.root,'insufficient')):
            result=close_no_actions(self.loop,*old)
        self.assertEqual(result[0]['assessment'],'insufficient')
        judged=evaluation(self.loop,result[0]);self.assertFalse(judged['goal_verified'])
        self.assertFalse(judged['reported_missing_requirements'][0]['independently_verified'])
    def test_tools_in_closure_rejected_without_dispatch(self):
        old=self.new_case(); response=scripted(self.root)
        def bad(messages,schema,**kw):
            result=response(messages,schema,**kw)
            result['value']['actions']=[dict(operation='ghidra_decompile',procedure='checksum')]
            return result
        with patch.object(self.model,'complete',side_effect=bad): result=close_no_actions(self.loop,*old)
        self.assertEqual(result,old);self.assertEqual(self.count('model-calls'),1)
        self.assertEqual(self.count('native-calls'),0);self.assertEqual(self.loop.closure_result['state'],'unresolved')
    def test_schema_repair_is_one_logical_closure_and_charges_both_calls(self):
        old=self.new_case();response=scripted(self.root);attempts=[]
        def malformed(messages,schema,**kwargs):
            result=response(messages,schema,**kwargs);attempts.append(1)
            result['value']['assessment']='invalid enum'
            return result
        with patch.object(self.model,'complete',side_effect=malformed):
            result=close_no_actions(self.loop,*old);close_no_actions(self.loop,*old)
        self.assertEqual(result,old);self.assertEqual(len(attempts),2)
        self.assertEqual(self.c.journal.run(self.c.run_id)['consumed']['model_calls'],2)
        self.assertEqual(self.loop.closure_result['state'],'unresolved');self.assertEqual(self.count('native-calls'),0)
    def test_real_adapter_byte_guard_accepts_compact_three_role_proof_context(self):
        # Exercise the *actual* adapter byte guard; only HTTP response is fake.
        old=seed(self.loop,'critic')
        for role in ('planner','analyst','analyst-review'):
            decision,ref=seed(self.loop,role,18)
        collect(self.loop)
        # Real Ghidra is tested separately. This observed fixture only provides
        # a direct tool excerpt and engine binding for prompt sizing.
        action=dict(operation='ghidra_decompile',procedure='checksum')
        observed=dict(engine='ghidra',observed_result='SCRIPTED tool context '*12)
        self.c.master.record('fixture','tool_result',dict(action=action,result=observed,
            task_binding=self.loop.contract.binding(action,observed,self.c.master.digest),limitations=[]))
        seen=[]
        def http(path,payload,*args,**kwargs):
            seen.append(payload);inp=json.loads(payload['messages'][-1]['content'])
            refs=inp['decision_constraints']['required_evidence_refs']
            value=dict(rationale='SCRIPTED HTTP fixture',evidence_refs=refs,hypotheses=[],actions=[],
                       assessment='insufficient',claims=[],missing_requirements=['Unverified fixture uncertainty'])
            return dict(model=self.model.model,choices=[dict(message=dict(content=json.dumps(value)),finish_reason='stop')],usage={})
        with patch.object(self.model,'request',side_effect=http):result=close_no_actions(self.loop,*old)
        self.assertEqual(len(seen),1);self.assertEqual(self.loop.closure_result['state'],'completed')
        self.assertEqual(result[0]['assessment'],'insufficient')
    def test_scopes_do_not_equate_finite_sufficiency_and_general_proof(self):
        old=self.new_case(); s=scope(self.loop,'')
        self.assertEqual(s['assessment_scope'],'finite_task_contract');self.assertFalse(s['goal_verified'])
        self.assertEqual(s['general_analysis'],'unverified')
        self.assertIn('required_engine_observation',s['contract_coverage']['missing'])
    def test_full_no_actions_path_text_revision_cannot_replace_goal_review(self):
        reply=scripted(self.root)
        def current_critic_error(messages,schema,**kw):
            result=reply(messages,schema,**kw);inp=json.loads(messages[-1]['content'])
            if inp['role']=='critic' and inp.get('critic_scope',{}).get('review_purpose')=='goal_sufficiency':
                # Text repair must be caused by this Critic's own error, rather
                # than the historical, already-refuted Planner claim.
                result['value']['claims'][0]['expected_return']=15
            return result
        with patch.object(self.model,'complete',side_effect=current_critic_error):
            report=self.loop.run()
        self.assertEqual(report['status'],'partial');self.assertFalse(report['goal_verified'])
        self.assertEqual(report['critic_closure']['state'],'completed')
        self.assertEqual(report['critic_closure']['decision']['assessment'],'sufficient')
        self.assertEqual(report['critic_assessment'],report['critic_closure']['decision'])
        self.assertFalse(report['critic_text_revision']['changes_goal_assessment'])
        self.assertEqual(self.count('native-calls'),1)
        self.assertEqual(sum(json.loads(s)['purpose']=='no_new_actions_closure' for s in (self.root/'model-calls').read_text().splitlines()),1)
    def test_full_closure_insufficient_despite_finite_coverage_remains_partial(self):
        with patch.object(self.model,'complete',side_effect=scripted(self.root,'insufficient')):
            report=self.loop.run()
        self.assertTrue(report['task_contract']['coverage']['satisfied'])
        self.assertEqual(report['critic_assessment']['assessment'],'insufficient')
        self.assertEqual(report['status'],'partial');self.assertFalse(report['goal_verified'])
        self.assertFalse(report['critic_evaluation']['reported_missing_requirements'][0]['independently_verified'])
        self.assertEqual(self.count('native-calls'),1)
    def crash(self,gate):
        self.c.close();self.store.close()
        # A fresh isolated run uses the same fixture; setup's empty run is retained.
        def start(run,g):return subprocess.Popen([sys.executable,'-B',__file__,'--worker',str(self.root),run,g],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        p=start('-',gate)
        try:
            until=time.monotonic()+30
            while not (self.root/'ready').exists():
                if p.poll() is not None:self.fail(p.communicate()[1].decode())
                if time.monotonic()>until:self.fail('Crash gate deadline')
                time.sleep(.03)
            run=(self.root/'run-id').read_text();before=self.count('model-calls');native=self.count('native-calls')
            p.kill();p.wait(timeout=5)
        finally:
            if p.poll() is None:p.kill();p.wait()
            p.stdout.close();p.stderr.close()
        snapshots=[]
        for _ in range(2):
            p=start(run,'none');out,err=p.communicate(timeout=30);self.assertEqual(p.returncode,0,err.decode())
            with closing(EvidenceStore(self.root/'state.sqlite')) as evidence:
                journal=TaskStore(evidence);rows=evidence.read(run,journal.run(run)['target'])
                snapshots.append([(r['id'],r['digest']) for r in rows] if rows and 'digest' in rows[0] else [(r['id'],r['payload']) for r in rows])
        self.assertEqual(self.count('model-calls'),before);self.assertEqual(self.count('native-calls'),native)
        self.assertEqual(snapshots[0],snapshots[1]);result=json.loads((self.root/'result.json').read_text())
        self.assertFalse(result['goal_verified']);self.assertEqual(result['status'],'partial')
        self.assertEqual(result['critic_closure']['state'],'unresolved' if gate in ('response-unknown','response-lost') else 'completed')
        # Reopen for the standard tearDown path.
        self.store,self.model,self.c,self.loop=prepare(self.root,run)
    def test_sigkill_after_closure_checkpoint_and_two_resumes(self):self.crash('closure-result')
    def test_sigkill_after_accepted_response_before_closure_receipt(self):self.crash('accepted-outcome')
    def test_sigkill_issued_closure_unknown_response_is_not_reissued(self):self.crash('response-unknown')
    def test_sigkill_after_scripted_response_before_receipt_is_not_reissued(self):self.crash('response-lost')


if __name__=='__main__':
    if '--worker' in sys.argv:
        crash_worker(Path(sys.argv[2]),None if sys.argv[3]=='-' else sys.argv[3],sys.argv[4])
    else: unittest.main()
