"""Scripted models, real coordinator/SQLite and bounded owned ELF bytes."""
import copy,json,sys,tempfile,unittest,hashlib,subprocess,time,sqlite3
from pathlib import Path
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from test_multistage import setup,provider,INPUTS,ABI,expected
from rea_claims import independent_facts,merge_independent_facts
from rea_task_store import RecoveryRequired
from sdk_combined_live import snapshot


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        self.s,self.m,self.c,self.loop,self.tools=setup(self.root,adjudication=True)
        self.addCleanup(self.s.close);self.addCleanup(self.c.close)
    def run_case(self,*,wrong=True,critic='sufficient',review_claims=False,text=None,missing_claims=False):
        base=provider(self.m,wrong=wrong)
        def respond(messages,schema,**kw):
            r=base(messages,schema,**kw);b=json.loads(messages[-1]['content']);role=b['role']
            if role=='analyst' and missing_claims:r['value'].pop('claims')
            if role=='analyst-review' and review_claims:
                refs=[n['evidence_ref'] for n in b['phase_handoff']['analytical_evidence']]
                r['value']['claims']=[dict(kind='function_return',abi=ABI,procedure='quote_total',arguments=[x],expected_return=expected(x),evidence_refs=refs) for x in INPUTS]
            if role=='critic':r['value'].update(assessment=critic,rationale=text or 'Scripted critique.')
            return r
        with patch.object(self.m,'complete',side_effect=respond):return self.loop.run()
    def test_wrong_claims_no_typed_review_finite_coverage_complete(self):
        r=self.run_case();self.assertTrue(r.get('workflow_completed'),r.get('reason'));self.assertTrue(r['finite_task_contract']['satisfied'])
        self.assertEqual([x['payload']['status'] for x in self.s.read(self.c.run_id,self.c.master.digest,'claim_verdict')],['refuted']*3)
        self.assertEqual(len(self.s.read(self.c.run_id,self.c.master.digest,'binary_function_observation')),3)
        self.assertEqual(r['adjudication']['finite_result'],'complete');self.assertFalse(r['goal_verified']);self.assertEqual(r['status'],'partial')
    def test_review_correction_reuses_same_evaluations(self):
        from rea_claim_machine import evaluate_calls
        with patch('rea_claim_machine.evaluate_calls',wraps=evaluate_calls) as ev:r=self.run_case(review_claims=True)
        self.assertTrue(r.get('workflow_completed'),r.get('reason'));self.assertEqual(ev.call_count,3)
        self.assertEqual([x['payload']['status'] for x in self.s.read(self.c.run_id,self.c.master.digest,'claim_verdict')],['refuted']*3+['verified']*3)
        self.assertEqual(len(self.s.read(self.c.run_id,self.c.master.digest,'binary_function_decode')),6)
    def test_insufficient_critic_kept_separate_from_complete_coverage(self):
        r=self.run_case(critic='insufficient');self.assertTrue(r.get('workflow_completed'),r.get('reason'))
        self.assertEqual(r['critic_assessment'],'insufficient');self.assertTrue(r['finite_task_contract']['satisfied']);self.assertEqual(r['adjudication']['assessment_alignment'],'disagree')
    def test_no_model_claims_does_not_prevent_independent_observations(self):
        r=self.run_case(missing_claims=True);self.assertTrue(r.get('workflow_completed'),r.get('reason'));self.assertTrue(r['finite_task_contract']['satisfied'])
        self.assertEqual(self.s.read(self.c.run_id,self.c.master.digest,'claim_verdict'),[])
    def test_wrong_critic_text_is_withheld_not_new_claim(self):
        r=self.run_case(text='quote_total(6) results in 81.');self.assertTrue(r.get('workflow_completed'),r.get('reason'))
        self.assertEqual(r['adjudication']['narrative_state'],'conflict_detected');self.assertNotIn('81',r['narrative']['text'])
        self.assertEqual(r['critic_assessment'],'sufficient');self.assertFalse(r['narrative']['raw_model_notes_verified'])
    def test_unsupported_is_not_proof(self):
        from rea_claim_machine import Unsupported
        with patch('rea_claim_machine.evaluate_calls',side_effect=Unsupported('Scripted unsupported instruction')):r=self.run_case()
        self.assertTrue(r.get('workflow_completed'),r.get('reason'));self.assertFalse(r['finite_task_contract']['satisfied']);self.assertEqual(r['adjudication']['finite_result'],'insufficient')
        self.assertEqual(r['adjudication']['assessment_alignment'],'disagree')
    def test_duplicate_equal_facts_not_independent_count_and_conflict_fails_closed(self):
        record=dict(abi=ABI,entry_address='0x100',arguments=[6],value=93,identity=['a','b','c'],proof_ids=[1],procedures=['f'],refuted_values=[])
        facts,conflicts=merge_independent_facts([record,copy.deepcopy(record)]);self.assertEqual(len(facts),1);self.assertFalse(conflicts)
        other=dict(record,value=81,proof_ids=[2]);facts,conflicts=merge_independent_facts([record,other]);self.assertFalse(facts);self.assertEqual(len(conflicts),1)
    def test_foreign_payload_is_rejected(self):
        self.run_case();rows=self.s.read(self.c.run_id,self.c.master.digest);row=next(x for x in rows if x['kind']=='binary_function_observation');row['payload']['target_sha256']='f'*64
        with self.assertRaises(RecoveryRequired):independent_facts(self.c.master,rows)
    def test_wrong_run_and_abi_and_input_and_corpus_refs_are_rejected(self):
        self.run_case();original=self.s.read(self.c.run_id,self.c.master.digest,provenance=True)
        for case in ('run','abi','input','corpus','parent'):
            rows=copy.deepcopy(original);row=next(r for r in rows if r['kind']=='binary_function_observation')
            if case=='run':row['run']='foreign'
            if case=='abi':row['payload']['subject']['abi']='foreign'
            if case=='input':row['payload']['subject']['arguments']=[99]
            if case=='corpus':row['payload']['corpus'][0]['receipt']=9999
            if case=='parent':row['parents']=[]
            with self.subTest(case=case),self.assertRaises((RecoveryRequired,ValueError)):independent_facts(self.c.master,rows)
    def test_missing_decode_receipt_refused_even_if_observation_exists(self):
        self.run_case();db=self.c.journal.db
        with self.c.journal.transaction():db.execute("UPDATE durable_tasks SET receipt=99999 WHERE id='binary-decode/base_charge'")
        with self.assertRaises(RecoveryRequired):independent_facts(self.c.master)
    def test_pending_observation_publication_is_not_eligible_proof(self):
        self.run_case();tasks=self.c.journal.tasks(self.c.run_id);task=next(k for k in tasks if k.startswith('binary-observe/'))
        with self.c.journal.transaction():self.c.journal.db.execute("UPDATE durable_tasks SET state='unknown' WHERE id=?",(task,))
        facts,_=independent_facts(self.c.master);self.assertEqual(len(facts),2)
        coverage=self.loop.contract.coverage(self.s.read(self.c.run_id,self.c.master.digest),self.c.master.digest,independent_master=self.c.master)
        self.assertFalse(coverage['satisfied'])
    def test_wrong_subject_admission_prevents_any_evaluation(self):
        from rea_operations import Invocation
        from rea_task_contract import ContractViolation
        with patch('rea_claim_machine.evaluate_calls',side_effect=AssertionError('No evaluation')):
            with self.assertRaises(ContractViolation):self.c.execute('bad',Invocation('core.binary_observe',{'subject':dict(abi=ABI,procedure='quote_total',arguments=[99])}))
        self.assertEqual(self.tools.calls,[])
    def test_observation_conflict_blocks_coverage_and_final_result(self):
        conflict=dict(abi=ABI,entry_address='0x4011bd',arguments=[6],proof_ids=[],reason='Scripted normalized verifier disagreement')
        with patch('rea_claims.merge_independent_facts',return_value=([],[conflict])):r=self.run_case()
        self.assertTrue(r.get('workflow_completed'),r.get('reason'));self.assertFalse(r['finite_task_contract']['satisfied'])
        self.assertIn('independent_verifier_conflict',r['finite_task_contract']['missing'])
        self.assertEqual(r['adjudication']['finite_result'],'insufficient');self.assertTrue(r['narrative']['verifier_conflicts'])
    def test_extended_audit_keeps_quoted_rejection_distinct(self):
        r=self.run_case(text='I reject the claim that quote_total(6) results in 81. quote_total(6) results in 93.')
        self.assertTrue(r.get('workflow_completed'),r.get('reason'));self.assertFalse(r['narrative']['issue_refs'])
        self.assertFalse(r['narrative']['raw_model_notes_verified']);self.assertEqual(r['adjudication']['narrative_state'],'unchecked')
    def test_legacy_coverage_does_not_reinterpret_refuted_observation(self):
        self.run_case();coverage=self.loop.contract.coverage(self.s.read(self.c.run_id,self.c.master.digest),self.c.master.digest)
        self.assertFalse(coverage['satisfied']);self.assertNotIn('proof_basis',coverage)
    def test_claim_shared_projection_is_exactly_reconstructable(self):
        from rea_multistage import project,ADJUDICATION_PROJECTION
        self.run_case(review_claims=True);rows=self.s.read(self.c.run_id,self.c.master.digest,provenance=True)
        projected=project(rows,ADJUDICATION_PROJECTION);byid={r['id']:r for r in rows};count=0
        for row in projected:
            p=copy.deepcopy(row['data_excerpt'])
            if 'claim_shared' not in p:continue
            shared=p.pop('claim_shared')
            p['decision']['claims']=[dict(shared,**claim) for claim in p['decision']['claims']]
            self.assertEqual(p['decision'],byid[row['id']]['payload']['decision']);count+=1
        self.assertEqual(count,2)
    def test_address_spelling_normalizes_identity_not_model_claim(self):
        from rea_claims import observation_subject
        raw=dict(abi=ABI,procedure='0x004011BD',arguments=[6],expected_return=81);before=copy.deepcopy(raw)
        self.assertEqual(observation_subject(raw)['procedure'],'0x4011bd');self.assertEqual(raw,before)
    def test_two_completed_replays_no_dispatch_or_reservation(self):
        r=self.run_case();self.assertTrue(r.get('workflow_completed'),r.get('reason'));run=self.c.run_id;self.c.close(completed=True);before=snapshot(self.s,self.c.journal,run)
        for _ in range(2):
            s,m,c,l,t=setup(self.root,run,adjudication=True)
            try:
                with patch.object(m,'complete',side_effect=AssertionError('No model')),patch.object(t,'execute',side_effect=AssertionError('No native')),patch('rea_claim_machine.evaluate_calls',side_effect=AssertionError('No evaluation')):
                    self.assertEqual(l.run(),r)
                c.close(completed=True);self.assertEqual(snapshot(s,c.journal,run),before)
            finally:c.close();s.close()


def hold(root):
    (root/'ready').write_text('ready')
    while True:time.sleep(.02)


def worker(root,run,gate):
    s,m,c,l,t=setup(root,None if run=='-' else run,adjudication=True);(root/'run-id').write_text(c.run_id)
    base=provider(m,root/'model.log',wrong=True);once=c.once
    def once_gate(key,callback,**kw):
        value=once(key,callback,**kw)
        if gate=='observation' and key.startswith('binary-observation/'):hold(root)
        if gate=='comparison' and key.startswith('observation-claim/'):hold(root)
        if gate=='adjudication' and key=='finite-adjudication/1':hold(root)
        return value
    def response(messages,*a,**kw):
        if gate=='model_inflight' and json.loads(messages[-1]['content'])['role']=='analyst':
            with (root/'model.log').open('a') as f:f.write('analyst\n')
            hold(root)
        return base(messages,*a,**kw)
    from rea_claim_machine import evaluate_calls
    def evaluate(*a,**kw):
        with (root/'evaluations.log').open('a') as f:f.write('evaluation\n')
        if gate=='evaluation_inflight':hold(root)
        return evaluate_calls(*a,**kw)
    try:
        with patch.object(m,'complete',side_effect=response),patch.object(c,'once',side_effect=once_gate),patch('rea_claim_machine.evaluate_calls',side_effect=evaluate):result=l.run()
        (root/'result.json').write_text(json.dumps(result));c.close(completed=bool(result.get('workflow_completed')))
    finally:c.close();s.close()


class CrashTests(unittest.TestCase):
    def test_observation_commit_sigkill_reconciles_without_re_evaluation(self):self.scenario('observation')
    def test_comparison_commit_sigkill_reconciles_without_re_evaluation(self):self.scenario('comparison')
    def test_adjudication_commit_sigkill_has_no_duplicate_publication(self):self.scenario('adjudication')
    def test_inflight_evaluation_unknown_is_not_repeated(self):self.scenario('evaluation_inflight')
    def test_inflight_model_unknown_is_not_repeated(self):self.scenario('model_inflight')
    def scenario(self,gate):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);cmd=[sys.executable,'-B',__file__,'worker',str(root)]
            p=subprocess.Popen([*cmd,'-',gate],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
            try:
                end=time.monotonic()+40
                while not (root/'ready').exists() and p.poll() is None and time.monotonic()<end:time.sleep(.02)
                self.assertTrue((root/'ready').exists(),p.stderr.read().decode() if p.poll() is not None else 'timeout')
                p.kill();p.wait(timeout=5);rid=(root/'run-id').read_text();before=(root/'model.log').read_text()
                evbefore=(root/'evaluations.log').read_text() if (root/'evaluations.log').exists() else ''
                out=subprocess.run([*cmd,rid,'none'],capture_output=True,text=True,timeout=40);self.assertEqual(out.returncode,0,out.stderr)
                result=json.loads((root/'result.json').read_text())
                if gate.endswith('inflight'):
                    self.assertEqual(result['status'],'paused');self.assertEqual((root/'model.log').read_text(),before)
                    self.assertEqual((root/'evaluations.log').read_text() if (root/'evaluations.log').exists() else '',evbefore)
                else:
                    self.assertTrue(result.get('workflow_completed'),result.get('reason'));self.assertEqual(len((root/'model.log').read_text().splitlines()),4)
                    self.assertEqual(len((root/'evaluations.log').read_text().splitlines()),3)
                    db=sqlite3.connect(root/'state.sqlite');self.assertEqual(db.execute("select count(*) from evidence where kind='finite_adjudication'").fetchone()[0],1);db.close()
                    for _ in range(2):
                        r=subprocess.run([*cmd,rid,'none'],capture_output=True,text=True,timeout=40);self.assertEqual(r.returncode,0,r.stderr)
                    self.assertEqual(len((root/'model.log').read_text().splitlines()),4);self.assertEqual(len((root/'evaluations.log').read_text().splitlines()),3)
                self.assertEqual(len((root/'native.log').read_text().splitlines()),6)
            finally:
                if p.poll() is None:p.kill();p.wait(timeout=5)
                p.stderr.close()


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='worker':worker(Path(sys.argv[2]),sys.argv[3],sys.argv[4])
    else:unittest.main()
