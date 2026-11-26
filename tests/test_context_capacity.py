"""No real models/tools: versioned source views, capacity and coordinator tests."""
import copy,json,sys,tempfile,unittest,hashlib,sqlite3,subprocess,time
from pathlib import Path
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from test_multistage import setup,provider,ABI,INPUTS,expected
from rea_context import (capacity_certificate,verify,encoded_view_bytes,resolve_capacity_ref,
    exact_capacity_reason,capacity_policy,reject_capacity,CAPACITY_CERTIFICATE_V1,CAPACITY_CERTIFICATE_V2)
from rea_task_store import RecoveryRequired
from rea_operations import fingerprint
from sdk_combined_live import snapshot


def _archive_dir(name):
    direct = Path(__file__).resolve().parents[2] / name
    if direct.is_dir():
        return direct
    dotgit = Path(__file__).resolve().parents[1] / '.git'
    if dotgit.is_file():
        text = dotgit.read_text(encoding='utf-8').strip()
        if text.startswith('gitdir:'):
            gitdir = Path(text.split(':', 1)[1].strip())
            if not gitdir.is_absolute():
                gitdir = (dotgit.parent / gitdir).resolve()
            common = gitdir / 'commondir'
            if common.is_file():
                common_dir = (gitdir / common.read_text(encoding='utf-8').strip()).resolve()
                candidate = common_dir.parent.parent / name
                if candidate.is_dir():
                    return candidate
    return direct


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        self.s,self.m,self.c,self.l,self.t=setup(self.root,capacity=True)
        self.addCleanup(self.s.close);self.addCleanup(self.c.close)
    def test_predictive_bound(self):
        p=capacity_certificate(self.l.multistage['capacity_case'])
        self.assertTrue(p['passed'],p['phases'])

    def test_new_attribution_pin_changes_case_identity_not_prompt_or_bounds(self):
        from rea_narrative import attribution_pin
        case=self.l.multistage['capacity_case']
        old=capacity_certificate(case)
        pin=attribution_pin()
        revised=capacity_certificate(dict(case,numeric_attribution=pin))
        self.assertNotEqual(old['case_sha256'],revised['case_sha256'])
        self.assertEqual(old['phases'],revised['phases'])
        for foreign in (None, dict(pin,version='rea.numeric-attribution/1'), dict(pin,implementation_sha256='0'*64)):
            with self.subTest(foreign=foreign),self.assertRaisesRegex(RecoveryRequired,'Numeric attribution pin'):
                capacity_certificate(dict(case,numeric_attribution=foreign))

    def test_absolute_serialized_audit_and_exact_boundaries(self):
        from rea_context import cost
        from rea_multistage import capacity_project
        card=capacity_project([dict(id=2,kind='narrative_audit',source_sha256='a'*64,payload=dict(
            target_source=1,status='conflict_or_unsupported',raw_text_verified=False,
            findings=[dict(kind='numeric_conflict',field='')]))],'critic')[0]
        pol=self.l.context_policy
        for audit_bytes,exact_bytes,expected_reason in ((900,14848,None),(901,14848,'audit_capacity'),
                                                       (900,14849,'exact_context_capacity')):
            with self.subTest(audit=audit_bytes,exact=exact_bytes):
                view=copy.deepcopy(card)
                view['data_excerpt']['findings'][0]['field']='a'*(audit_bytes-encoded_view_bytes(card))
                self.assertEqual(encoded_view_bytes(view),audit_bytes)
                body=dict(context_serialization='compact-json/1',goal='',evidence=[view])
                body['goal']='x'*(exact_bytes-cost('',body,{}))
                self.assertEqual(exact_capacity_reason(body,{},'',dict(input_limit=14848),pol,[],14848),
                    (exact_bytes,expected_reason))

    def test_optin_audits_seal_new_receipts_and_keep_counterevidence_visible(self):
        from rea_narrative import ATTRIBUTION_V2, attribution_pin
        root=self.root/'numeric-attribution'
        root.mkdir()
        s,m,c,l,t=setup(root,capacity=True,numeric_attribution=attribution_pin())
        self.addCleanup(s.close);self.addCleanup(c.close)
        answer=provider(m,wrong=True)
        captured={}
        def response(messages,schema,**kwargs):
            body=json.loads(messages[1]['content'])
            role=body['role']
            captured[role]=body
            result=answer(messages,schema,**kwargs)
            if role in ('planner','analyst'):
                self.assertFalse(any(r['kind'] in ('binary_function_observation','claim_verdict') for r in body['evidence']))
                for private in ('#include','def expected','quote.c','quote_oracle.py'):
                    self.assertNotIn(private,messages[1]['content'])
            if role=='analyst-review':
                result['value']['rationale']='For input -2: normalize_units yields 0.'
                observations=[card['data_excerpt'] for card in body['evidence'] if card['kind']=='binary_function_observation']
                result['value']['hypotheses']=[f"quote_total({obs['subject']['arguments'][0]}) returns {obs['observed_return']}."
                    for obs in observations]
            return result
        with patch.object(m,'complete',side_effect=response):result=l.run()
        self.assertTrue(result.get('workflow_completed'),result.get('reason'))
        self.assertEqual(set(captured),{'planner','analyst','analyst-review','critic'})
        self.assertEqual(m.calls,4)
        self.assertEqual(len(t.calls),6)
        audits=s.read(c.run_id,c.master.digest,'narrative_audit')
        review=next(row for row in audits if row['payload']['source_role']=='analyst-review')
        self.assertEqual(review['payload']['findings'],[])
        self.assertEqual(len(review['payload']['numeric_mentions']),3)
        self.assertFalse(review['payload']['raw_text_verified'])
        self.assertEqual(review['payload']['attribution_method'],ATTRIBUTION_V2)
        self.assertNotIn(review['id'],[card['id'] for card in captured['critic']['evidence']])
        self.assertEqual(sum(card['data_excerpt']['status']=='refuted' for card in captured['critic']['evidence']
            if card['kind']=='claim_verdict'),3)
        keys=[k for k, in s.db.execute("SELECT key FROM durable_checkpoints WHERE key LIKE 'narrative-audit%'")]
        self.assertTrue(keys)
        self.assertTrue(all(k.startswith('narrative-audit-v2/'+ATTRIBUTION_V2+'/') for k in keys))
        for role,body in captured.items():
            frozen=c.journal.load_checkpoint(c.run_id,'decision-response/decision/'+role+'/0/input')['result']
            self.assertEqual(body,frozen['inputs'])
            verify(l,role,'decision/'+role+'/0',frozen)
    def test_all_symbolic_ids_use_maximum_decimal_width(self):
        p=capacity_certificate(self.l.multistage['capacity_case'])
        self.assertEqual(p['symbolic_id_ceiling'],9999)
        self.assertTrue(all(len(str(i))==len(str(p['evidence_id_limit'])) for i in range(p['symbolic_id_ceiling']-31,p['symbolic_id_ceiling']+1)))
    def test_marker_certificate_versions_and_decimal_boundaries(self):
        case=copy.deepcopy(self.l.multistage['capacity_case'])
        v2=capacity_certificate(case)
        legacy=copy.deepcopy(case);del legacy['capacity_certificate_schema']
        v1=capacity_certificate(legacy)
        self.assertEqual(v1['schema'],CAPACITY_CERTIFICATE_V1)
        self.assertEqual(v2['schema'],CAPACITY_CERTIFICATE_V2)
        self.assertNotEqual(v1['case_sha256'],v2['case_sha256'])
        for old,new in zip(v1['phases'],v2['phases']):
            self.assertEqual(new['marker_card_limits'],dict(analysis_request=119,task_contract=120))
            self.assertEqual(new['evidence_array_separators_upper'],22)
            self.assertEqual(old['upper_input_bytes']-new['upper_input_bytes'],161)
        case['evidence_id_limit']=1000
        self.assertEqual(capacity_certificate(case)['phases'][0]['other_markers_upper'],239)
        case['evidence_id_limit']=999
        self.assertEqual(capacity_certificate(case)['phases'][0]['other_markers_upper'],237)
        case['capacity_certificate_schema']='rea.capacity-certificate/99'
        with self.assertRaises(RecoveryRequired):capacity_certificate(case)
    def test_marker_serializer_and_exact_boundary(self):
        from rea_context import cost
        from rea_multistage import capacity_project

        # This text is present in the payload, yet the projection's fixed
        # marker fields never copy it into a model card.
        escaped_note='Türkçe "kanıt"\\\n🙂'
        rows=[
            dict(id=1023,kind='analysis_request',source_sha256='a'*64,
                 payload=dict(source_and_oracle_withheld=False,benchmark=escaped_note)),
            dict(id=1024,kind='task_contract',source_sha256='b'*64,
                 payload=dict(document=dict(note=escaped_note))),
        ]
        cards=capacity_project(rows,'planner')
        self.assertNotIn(escaped_note,json.dumps(cards,ensure_ascii=False))
        self.assertEqual([encoded_view_bytes(card) for card in cards],[119,120])
        body=dict(context_serialization='compact-json/1',goal=escaped_note,evidence=cards)
        schema=dict(description=escaped_note)
        total=cost(escaped_note,body,schema)
        self.assertEqual(total-cost(escaped_note,dict(body,evidence=[]),schema),240)
        limits=dict(analysis_request=119,task_contract=120)
        for delta,expected_reason in [(-1,'exact_context_capacity'),(0,None),(1,None)]:
            n,reason=exact_capacity_reason(body,schema,escaped_note,dict(input_limit=total+delta),
                self.l.context_policy,[],total,marker_limits=limits)
            self.assertEqual((n,reason),(total,expected_reason))

    def assert_marker_rejected(self, reason):
        with patch.object(self.m,'complete',side_effect=AssertionError('No inference')) as model:
            result=self.l.run()
        model.assert_not_called()
        self.assertFalse(result.get('workflow_completed',False))
        self.assertEqual(self.t.calls,[])
        denied=self.s.read(self.c.run_id,self.c.master.digest,'decision_admission_rejected')
        self.assertEqual(len(denied),1)
        record=denied[0]['payload']
        self.assertEqual(record['reason'],reason)
        self.assertIs(record['inference_issued'],False)
        self.assertEqual(record['model_http_posts'],0)
        self.assertIsNone(record['provider_response'])
        self.assertIsNone(record['usage'])
        consumed=self.c.journal.run(self.c.run_id)['consumed']
        self.assertEqual((consumed['model_calls'],consumed['tokens']),(0,0))
        return record

    def test_duplicate_selected_marker_fails_before_dispatch(self):
        from rea_context import capacity_visible
        from rea_multistage import analysis_request_payload

        ident=self.c.master.record('operator','analysis_request',analysis_request_payload(self.l.contract))
        def select(entries,inputs,required,contract_ref):
            return capacity_visible(entries,inputs,required|{ident},contract_ref)
        with patch('rea_context.capacity_visible',side_effect=select):
            self.assert_marker_rejected('marker_sources')
        self.assertEqual(len(self.s.read(self.c.run_id,self.c.master.digest,'analysis_request')),2)

    def test_uncheckpointed_marker_cannot_replace_operator_seed(self):
        from rea_context import capacity_visible
        from rea_multistage import analysis_request_payload

        ident=self.c.master.record('operator','analysis_request',analysis_request_payload(self.l.contract))
        def select(entries,inputs,required,contract_ref):
            selected=capacity_visible(entries,inputs,required,contract_ref)
            substitute=next(row for row in entries if row['id']==ident)
            return [substitute if row['kind']=='analysis_request' else row for row in selected]
        with patch('rea_context.capacity_visible',side_effect=select):
            self.assert_marker_rejected('marker_sources')

    def test_marker_serializer_growth_fails_before_dispatch(self):
        from rea_multistage import capacity_project

        def project(rows,role,notes_inline=False):
            cards=capacity_project(rows,role,notes_inline)
            for row,card in zip(rows,cards):
                if card['kind']=='task_contract' and row['source_sha256']!='f'*64:
                    card['data_excerpt']['document_ref'] += '🙂'
            return cards
        with patch('rea_multistage.capacity_project',side_effect=project):
            record=self.assert_marker_rejected('marker_capacity')
        self.assertLess(record['exact_input_bytes'],record['input_limit'])
    def test_four_roles(self):
        from rea_multistage import (CAPACITY_PROMPT_ANALYST_ARITHMETIC, CAPACITY_PROMPT_REVIEW_HANDOFF,
            capacity_instruction, capacity_prompt_pin)
        recorded={}
        answer=provider(self.m,wrong=True)
        def observe(messages,schema,**kwargs):
            body=json.loads(messages[1]['content'])
            recorded[body['role']]=body
            return answer(messages,schema,**kwargs)
        with patch.object(self.m,'complete',side_effect=observe):r=self.l.run()
        self.assertTrue(r.get('workflow_completed'),r.get('reason'));self.assertTrue(r['finite_task_contract']['satisfied'])
        self.assertEqual(self.l.multistage['multistage_prompt'],capacity_prompt_pin(CAPACITY_PROMPT_ANALYST_ARITHMETIC))
        for role in ('planner','analyst','analyst-review','critic'):
            f=self.c.journal.load_checkpoint(self.c.run_id,'decision-response/decision/'+role+'/0/input')['result']
            self.assertEqual(recorded[role],f['inputs'])
            self.assertEqual(f['inputs']['instruction'],capacity_instruction(role,CAPACITY_PROMPT_REVIEW_HANDOFF) + (
                ' For each input, show the normalized value, all charges, and final arithmetic in its hypothesis.'
                if role=='analyst' else ''))
            if role in ('analyst','analyst-review'):
                self.assertIn('Include every required ID in top-level evidence_refs, including the handoff.',
                    f['inputs']['instruction'])
            verify(self.l,role,'decision/'+role+'/0',f)

    def test_legacy_prompt_pin_keeps_old_analyst_instruction(self):
        from rea_multistage import CAPACITY_PROMPT_LEGACY, capacity_prompt_pin, capacity_instruction
        root=self.root/'legacy-prompt';root.mkdir()
        s,m,c,l,t=setup(root,capacity=True,capacity_revision=CAPACITY_PROMPT_LEGACY)
        try:
            with patch.object(m,'complete',side_effect=provider(m)):r=l.run()
            self.assertTrue(r.get('workflow_completed'),r.get('reason'))
            f=c.journal.load_checkpoint(c.run_id,'decision-response/decision/analyst/0/input')['result']
            self.assertEqual(l.multistage['multistage_prompt'],capacity_prompt_pin())
            self.assertEqual(f['inputs']['instruction'],capacity_instruction('analyst',CAPACITY_PROMPT_LEGACY))
            verify(l,'analyst','decision/analyst/0',f)
        finally:c.close();s.close()

    def test_case_cannot_substitute_a_different_prompt_pin(self):
        from rea_multistage import capacity_prompt_pin
        self.l.multistage['capacity_case']['multistage_prompt']=capacity_prompt_pin()
        with patch.object(self.m,'complete') as complete:r=self.l.run()
        complete.assert_not_called()
        self.assertIn('does not match the pinned prompt',r['reason'])
        self.assertEqual(self.t.calls,[])

    def test_historical_analyst_rejection_and_existing_citation_rules(self):
        from rea_decision_repair import validate_decision, DecisionRejected
        from rea_task_contract import TaskContract
        archive=_archive_dir('ankare-context-live-confirmed-20261121')
        pin=json.loads((archive/'evidence-manifest.json').read_text())['artifacts']
        def read(name):
            path=archive/name
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),pin[name])
            return json.loads(path.read_text())
        request=read('live/request-analyst.json')
        response=read('live/response-analyst.json')
        inp=json.loads(request['messages'][1]['content'])
        raw=json.loads(response['choices'][0]['message']['content'])
        req=inp['decision_constraints']['required_evidence_refs']
        handoff=inp['phase_handoff']['causal_handoff']['evidence_ref']
        analytic=[e['evidence_ref'] for e in inp['phase_handoff']['analytical_evidence']]
        contract=TaskContract.parse(inp['task_contract']['document'])
        schema=request['response_format']['json_schema']['schema']
        def check(v):
            validate_decision(v,schema,req,[],contract,claim_evidence_refs=analytic)
        with self.assertRaisesRegex(DecisionRejected,'missing_required_causal_refs'):check(raw)
        def fixture(refs,claims=()):
            return dict(rationale='Synthetic offline citation check',hypotheses=[],actions=[],
                assessment='insufficient',evidence_refs=refs,claims=list(claims))
        claim=dict(kind='function_return',abi=ABI,procedure='quote_total',arguments=[INPUTS[0]],
            expected_return=42,evidence_refs=[handoff])
        for refs in (req,req+[handoff],req+[handoff]*9):
            with self.subTest(valid_length=len(refs)):check(fixture(refs))
        for value,reason in (
            (fixture(analytic+[analytic[-1]]),'missing_required_causal_refs'),
            (fixture(analytic,[claim]),'missing_required_causal_refs'),
            (fixture(req,[claim]),'claim_refs_not_analytical'),
            (fixture(req+[999999]),'decision_schema'),
            (fixture(req+[handoff]*10),'decision_schema')):
            with self.subTest(reason=reason),self.assertRaisesRegex(DecisionRejected,reason):check(value)

    def test_v41_frozen_roles_and_prompt_identity_remain_compatible(self):
        from rea_multistage import (CAPACITY_PROMPT_ANALYST_HANDOFF, CAPACITY_PROMPT_REVIEW_HANDOFF,
            PHASES, capacity_instruction, capacity_prompt_pin, capacity_prompt_version)

        previous=capacity_prompt_pin(CAPACITY_PROMPT_ANALYST_HANDOFF)
        self.assertEqual(previous['sha256'],'dde848b383a972d461f69a7a12ea0ae84aa3a5f146b89e4faaa5d335e4933866')
        self.assertEqual(capacity_prompt_pin()['sha256'],'5e253c8b3f4a81ae0ce6b0650cbda39c9e5af18621808f59081d71dab01bde70')
        revised=capacity_prompt_pin(CAPACITY_PROMPT_REVIEW_HANDOFF)
        with self.assertRaises(RecoveryRequired):
            capacity_prompt_version(dict(previous,sha256=revised['sha256']))

        root=self.root/'v41-prompt';root.mkdir()
        s,m,c,l,t=setup(root,capacity=True,capacity_revision=CAPACITY_PROMPT_ANALYST_HANDOFF)
        try:
            with patch.object(m,'complete',side_effect=provider(m)):r=l.run()
            self.assertTrue(r.get('workflow_completed'),r.get('reason'))
            self.assertEqual(l.multistage['multistage_prompt'],previous)
            for role in PHASES:
                key='decision/'+role+'/0'
                f=c.journal.load_checkpoint(c.run_id,'decision-response/'+key+'/input')['result']
                self.assertEqual(f['inputs']['instruction'],capacity_instruction(role,CAPACITY_PROMPT_ANALYST_HANDOFF))
                verify(l,role,key,f)
                if role=='analyst-review':
                    foreign=copy.deepcopy(f)
                    foreign['inputs']['instruction']=capacity_instruction(role,CAPACITY_PROMPT_REVIEW_HANDOFF)
                    with self.assertRaisesRegex(RecoveryRequired,'does not match the pinned prompt'):
                        verify(l,role,key,foreign)
        finally:c.close();s.close()

    def test_v42_frozen_analyst_rejects_the_new_revision(self):
        from rea_multistage import (CAPACITY_PROMPT_ANALYST_ARITHMETIC, CAPACITY_PROMPT_REVIEW_HANDOFF,
            capacity_instruction, capacity_prompt_pin, capacity_prompt_version)

        previous=capacity_prompt_pin(CAPACITY_PROMPT_REVIEW_HANDOFF)
        self.assertEqual(previous['sha256'],'102162758139183ffe655d76edcad7bae4270e5619f01da94db52404c6e37d9c')
        revised=capacity_prompt_pin(CAPACITY_PROMPT_ANALYST_ARITHMETIC)
        for mismatch in (dict(previous,sha256=revised['sha256']),dict(revised,sha256=previous['sha256'])):
            with self.assertRaises(RecoveryRequired):
                capacity_prompt_version(mismatch)

        root=self.root/'v42-prompt';root.mkdir()
        s,m,c,l,t=setup(root,capacity=True,capacity_revision=CAPACITY_PROMPT_REVIEW_HANDOFF)
        try:
            with patch.object(m,'complete',side_effect=provider(m)):r=l.run()
            self.assertTrue(r.get('workflow_completed'),r.get('reason'))
            key='decision/analyst/0'
            frozen=c.journal.load_checkpoint(c.run_id,'decision-response/'+key+'/input')['result']
            self.assertEqual(l.multistage['multistage_prompt'],previous)
            self.assertEqual(frozen['inputs']['instruction'],capacity_instruction('analyst',CAPACITY_PROMPT_REVIEW_HANDOFF))
            verify(l,'analyst',key,frozen)
            foreign=copy.deepcopy(frozen)
            foreign['inputs']['instruction']=capacity_instruction('analyst',CAPACITY_PROMPT_ANALYST_ARITHMETIC)
            with self.assertRaisesRegex(RecoveryRequired,'does not match the pinned prompt'):
                verify(l,'analyst',key,foreign)
        finally:c.close();s.close()

    def test_arithmetic_notes_remain_unverified_and_do_not_replace_typed_claims(self):
        from rea_decision_repair import DecisionRejected, validate_decision

        # These notes are scripted responses. The oracle is never passed into the frozen input.
        notes=[
            'x=-2, n=0; base=30, discount=0, delivery=12, loop=3; 3+30-0+12=45',
            'x=6, n=6; base=72, discount=12, delivery=12, loop=99; 99+72-12+12=171',
            'x=12, n=12; base=114, discount=24, delivery=0, loop=39; 39+114-24+0=129',
        ]
        def add_notes(role,decision):
            if role=='analyst':
                decision['hypotheses']=notes
        result=self.run_case(add_notes)
        self.assertTrue(result.get('workflow_completed'),result.get('reason'))
        self.assertTrue(result['finite_task_contract']['satisfied'])
        self.assertEqual(result['status'],'partial')
        self.assertFalse(result['goal_verified'])
        rows=self.s.read(self.c.run_id,self.c.master.digest)
        decision=next(r['payload']['decision'] for r in rows if r['kind']=='agent_decision' and r['agent']=='analyst')
        self.assertEqual(decision['hypotheses'],notes)
        for n in notes:
            self.assertNotIn(n,json.dumps(self.frozen('analyst')['inputs']))
        verdicts=[r['payload'] for r in rows if r['kind']=='claim_verdict']
        self.assertEqual(len(verdicts),3)
        for verdict in verdicts:
            arg=verdict['claim']['arguments'][0]
            self.assertEqual(verdict['claim']['expected_return'],expected(arg)+1)
            self.assertEqual(verdict['observed_return'],expected(arg))
            self.assertEqual(verdict['status'],'refuted')
        self.assertFalse(result['adjudication']['raw_text_verified'])
        self.assertFalse(result['adjudication']['model_claims_rewritten'])

        frozen=self.frozen('analyst')
        schema=frozen['schema']
        self.assertEqual(schema['properties']['hypotheses']['maxItems'],3)
        self.assertEqual(schema['properties']['hypotheses']['items']['maxLength'],240)
        roots=frozen['inputs']['decision_constraints']['required_evidence_refs']
        analytical=[e['evidence_ref'] for e in frozen['inputs']['phase_handoff']['analytical_evidence']]
        def check(value):
            validate_decision(value,schema,roots,[],self.l.contract,claim_evidence_refs=analytical)
        check(decision)
        check(dict(decision,hypotheses=['x'*240,*notes[1:]]))
        for invalid in (dict(decision,hypotheses=[*notes,'extra']),dict(decision,hypotheses=['x'*241,*notes[1:]])):
            with self.assertRaisesRegex(DecisionRejected,'decision_schema'):
                check(invalid)
        invalid=copy.deepcopy(decision)
        invalid['claims'][0]['arguments']=[999]
        with self.assertRaises(DecisionRejected):
            check(invalid)

    def test_historical_review_requires_causal_ref_at_top_level(self):
        from rea_decision_repair import validate_decision, DecisionRejected
        from rea_task_contract import TaskContract

        archive=_archive_dir('ankare-analyst-handoff-live-final-20261121')
        manifest=json.loads((archive/'evidence-manifest.json').read_text())
        def read(name):
            path=archive/('live/'+name)
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),manifest['artifacts']['live/'+name])
            return json.loads(path.read_text())
        request=read('request-analyst-review.json')
        response=read('response-analyst-review.json')
        inputs=json.loads(request['messages'][1]['content'])
        rejected=json.loads(response['choices'][0]['message']['content'])
        schema=request['response_format']['json_schema']['schema']
        required=inputs['decision_constraints']['required_evidence_refs']
        phase=inputs['phase_handoff']
        handoff=phase['causal_handoff']['evidence_ref']
        analytical=[row['evidence_ref'] for row in phase['analytical_evidence']]+phase['validation_refs']
        contract=TaskContract.parse(inputs['task_contract']['document'])
        self.assertEqual(set(required)-set(rejected['evidence_refs']),{handoff})
        self.assertNotIn(handoff,analytical)
        def check(value):
            validate_decision(value,schema,required,[],contract,claim_evidence_refs=analytical)
        complete=dict(rejected,evidence_refs=[*rejected['evidence_refs'],handoff])
        in_claim=copy.deepcopy(rejected)
        in_claim['claims'][0]['evidence_refs'].append(handoff)
        complete_with_claim=dict(in_claim,evidence_refs=complete['evidence_refs'])
        check(complete)
        check(dict(complete,evidence_refs=complete['evidence_refs']+[handoff]*6))
        for reason,value in (
            ('missing_required_causal_refs',rejected),
            ('missing_required_causal_refs',in_claim),
            ('missing_required_causal_refs',dict(rejected,evidence_refs=rejected['evidence_refs']+[analytical[0]]*7)),
            ('claim_refs_not_analytical',complete_with_claim),
            ('decision_schema',dict(complete,evidence_refs=complete['evidence_refs']+[999999])),
            ('decision_schema',dict(complete,evidence_refs=complete['evidence_refs']+[handoff]*7)),
        ):
            with self.subTest(reason=reason),self.assertRaisesRegex(DecisionRejected,reason):check(value)

    def test_review_and_critic_keep_required_handoff_rejection(self):
        from rea_decision_repair import validate_decision, DecisionRejected
        r=self.run_case()
        self.assertTrue(r.get('workflow_completed'),r.get('reason'))
        for role in ('analyst-review','critic'):
            with self.subTest(role=role):
                frozen=self.frozen(role);body=frozen['inputs']
                roots=body['decision_constraints']['required_evidence_refs']
                handoff=body['phase_handoff']['causal_handoff']['evidence_ref']
                fixture=dict(rationale='Synthetic handoff check',hypotheses=[],actions=[],assessment='insufficient',
                    evidence_refs=roots)
                validate_decision(fixture,frozen['schema'],roots,[],self.l.contract)
                fixture['evidence_refs']=[ref for ref in roots if ref!=handoff]
                with self.assertRaisesRegex(DecisionRejected,'missing_required_causal_refs'):
                    validate_decision(fixture,frozen['schema'],roots,[],self.l.contract)
    def run_case(self,mutate=lambda role,value:None):
        base=provider(self.m,wrong=True)
        def respond(messages,*a,**kw):
            r=base(messages,*a,**kw);role=json.loads(messages[-1]['content'])['role'];mutate(role,r['value']);return r
        with patch.object(self.m,'complete',side_effect=respond):return self.l.run()
    def frozen(self,role='critic'):
        return self.c.journal.load_checkpoint(self.c.run_id,'decision-response/decision/'+role+'/0/input')['result']
    def test_maximum_unicode_and_escaping_model_notes_are_reference_only(self):
        def maximum(role,v):
            v['rationale']='\U0001f642'*600;v['hypotheses']=['"\\\n\U0001f642'*60]*3;v['missing_requirements']=['\U0001f642'*240]*4
            if role!='planner':
                refs=[e['id'] for e in self.s.read(self.c.run_id,self.c.master.digest,'tool_result')]
                v['claims']=[dict(kind='function_return',abi=ABI,procedure='quote_total',arguments=[x],expected_return=expected(x),evidence_refs=[refs[0]]*16) for x in INPUTS]
        r=self.run_case(maximum);self.assertTrue(r.get('workflow_completed'),r.get('reason'))
        f=self.frozen();self.assertNotIn('\U0001f642',json.dumps(f['inputs'],ensure_ascii=False))
        for e in f['inputs']['evidence']:
            if e['kind']=='agent_decision':
                raw=resolve_capacity_ref(self.l,f,e['id'],'payload.decision.rationale');self.assertEqual(raw,'\U0001f642'*600)
        self.assertLessEqual(f['context_manifest']['used_input_bytes'],next(x for x in f['context_manifest']['capacity_certificate']['phases'] if x['role']=='critic')['upper_input_bytes'])
    def test_typed_refutations_and_roots_are_different_from_full_closure(self):
        r=self.run_case();self.assertTrue(r.get('workflow_completed'),r.get('reason'));f=self.frozen();m=f['context_manifest']
        kinds={e['kind'] for e in f['inputs']['evidence']};self.assertIn('claim_verdict',kinds);self.assertIn('binary_function_observation',kinds)
        self.assertLessEqual(len(m['required_citation_roots']),16);self.assertGreater(len(m['local_closure']['sources']),len(m['evidence']))
        self.assertTrue(all(e['data_excerpt']['status']=='refuted' for e in f['inputs']['evidence'] if e['kind']=='claim_verdict'))
    def test_no_typed_review_or_analysis_claims_still_uses_observation_coverage(self):
        def no_claims(role,v):v.pop('claims',None)
        r=self.run_case(no_claims);self.assertTrue(r.get('workflow_completed'),r.get('reason'));self.assertTrue(r['finite_task_contract']['satisfied'])
    def test_unrelated_history_is_local_only(self):
        for i in range(700):self.c.master.record('fixture','irrelevant_history',dict(index=i,text='not a model instruction'))
        r=self.run_case();self.assertTrue(r.get('workflow_completed'),r.get('reason'));f=self.frozen()
        self.assertTrue(any(p['kind']=='irrelevant_history' for p in f['context_manifest']['local_closure']['sources']))
        self.assertFalse(any(e['kind']=='irrelevant_history' for e in f['inputs']['evidence']))
    def test_exact_boundary_below_equal_above(self):
        self.run_case();f=self.frozen();n=f['context_manifest']['used_input_bytes'];pol=self.l.context_policy
        for delta,expected_reason in [(-1,'exact_context_capacity'),(0,None),(1,None)]:
            actual,reason=exact_capacity_reason(f['inputs'],f['schema'],self.l.policy,dict(input_limit=n+delta),pol,f['inputs']['decision_constraints']['required_evidence_refs'],n+100)
            self.assertEqual(actual,n);self.assertEqual(reason,expected_reason)
    def test_real_goal_not_fixture_goal_changes_certificate(self):
        case=copy.deepcopy(self.l.multistage['capacity_case']);a=capacity_certificate(case);case['goal']='X'*195;b=capacity_certificate(case)
        self.assertNotEqual(a['case_sha256'],b['case_sha256']);self.assertEqual(b['phases'][0]['fixed_bytes']-a['phases'][0]['fixed_bytes'],195-len(self.l.goal))
    def test_required_notes_are_not_reference_only_and_block_before_any_model(self):
        from rea_multistage import capacity_project
        row=dict(id=1,kind='agent_decision',source_sha256='a'*64,payload=dict(role='analyst',decision=dict(assessment='sufficient',actions=[],evidence_refs=[1],rationale='Required original text',hypotheses=['H'])))
        self.assertEqual(capacity_project([row],'critic',True)[0]['data_excerpt']['rationale'],'Required original text')
        self.c.close();self.s.close();root=self.root/'required';root.mkdir();s,m,c,l,t=setup(root,capacity=True,notes_inline_for=['critic'])
        try:
            with patch.object(m,'complete',side_effect=AssertionError('No inference')):r=l.run()
            self.assertFalse(r.get('workflow_completed',False));self.assertEqual(c.journal.run(c.run_id)['consumed']['model_calls'],0);self.assertEqual(c.journal.run(c.run_id)['consumed']['tokens'],0);self.assertEqual(t.calls,[])
            denial=s.read(c.run_id,c.master.digest,'decision_admission_rejected');self.assertEqual(len(denial),1);self.assertFalse(denial[0]['payload']['inference_issued']);self.assertIsNone(denial[0]['payload']['usage'])
            self.assertEqual(c.journal.tasks(c.run_id)['decision/planner/0']['state'],'completed')
        finally:c.close();s.close()
    def test_missing_ref_hash_foreign_and_selector_tampering_fail_closed(self):
        self.run_case();original=self.frozen()
        for case in ('hash','selector','field','foreign'):
            f=copy.deepcopy(original)
            if case=='hash':f['context_manifest']['local_closure']['sources'][0]['source_sha256']='0'*64
            if case=='selector':f['context_manifest']['evidence'][0]['source_selector']='outside-file'
            if case=='field':f['context_manifest']['evidence'][0]['field_refs']=['missing']
            if case=='foreign':f['inputs']['target_sha256']='1'*64
            f['context_manifest_sha256']=fingerprint(f['context_manifest'])
            with self.subTest(case=case),self.assertRaises(RecoveryRequired):verify(self.l,'critic','decision/critic/0',f)
        with self.assertRaises(RecoveryRequired):resolve_capacity_ref(self.l,original,999999,'payload')
        with self.assertRaises(RecoveryRequired):resolve_capacity_ref(self.l,original,1,'../../secret')
    def test_large_id_envelope_fails_predictive_not_assumed_short(self):
        case=copy.deepcopy(self.l.multistage['capacity_case']);case.pop('evidence_id_limit');self.assertFalse(capacity_certificate(case)['passed'])
    def test_citation_root_17_is_rejected_not_silently_reduced(self):
        self.run_case();f=self.frozen()
        _,reason=exact_capacity_reason(f['inputs'],f['schema'],self.l.policy,dict(input_limit=99999),self.l.context_policy,list(range(17)),99999)
        self.assertEqual(reason,'citation_capacity')
    def test_pinned_scope_mismatch_before_any_provider_or_native(self):
        self.l.multistage['capacity_case']['goal']='Different goal'
        with patch.object(self.m,'complete',side_effect=AssertionError('No model')):r=self.l.run()
        self.assertFalse(r.get('workflow_completed',False));self.assertEqual(self.t.calls,[])
        self.assertEqual(self.c.journal.run(self.c.run_id)['consumed']['model_calls'],0)
    def test_ids_outside_declared_envelope_are_known_rejection(self):
        # A shared DB can have a high sequence without this run exceeding its
        # per-run item budget. This mutation is confined to fresh fixture data.
        foreign=self.s.append('other-run','f'*64,'fixture','irrelevant_history',{})
        self.s.db.execute('UPDATE evidence SET id=1024 WHERE id=?',(foreign,));self.s.db.commit()
        with patch.object(self.m,'complete',side_effect=AssertionError('No model')):r=self.l.run()
        self.assertFalse(r.get('workflow_completed',False));rows=self.s.read(self.c.run_id,self.c.master.digest,'decision_admission_rejected')
        self.assertEqual(len(rows),1);self.assertEqual(rows[0]['payload']['reason'],'evidence_id_capacity')
        self.assertEqual(self.c.journal.run(self.c.run_id)['consumed']['tokens'],0)
    def test_issued_request_cannot_become_admission_negative(self):
        from rea_orchestrator import Context
        self.c.once('decision-response/test/issued-initial-1',lambda:dict(request_id=1))
        with self.assertRaises(RecoveryRequired):reject_capacity(self.l,Context(self.c.master,'fixture'),'test',dict(reason='capacity'),[])
        self.assertEqual(self.s.read(self.c.run_id,self.c.master.digest,'decision_admission_rejected'),[])
    def test_unsupported_and_conflict_remain_visible(self):
        from rea_claim_machine import Unsupported
        with patch('rea_claim_machine.evaluate_calls',side_effect=Unsupported('Fixture unsupported')):r=self.run_case()
        self.assertTrue(r.get('workflow_completed'),r.get('reason'));self.assertFalse(r['finite_task_contract']['satisfied'])
        f=self.frozen();self.assertTrue(all(e['data_excerpt']['status']=='unsupported' for e in f['inputs']['evidence'] if e['kind'] in ('claim_verdict','binary_function_observation')))
    def test_visible_negative_audit_and_original_text_reference(self):
        def bad(role,v):
            if role=='analyst':v['rationale']='quote_total(6) results in 81.'
        r=self.run_case(bad);self.assertTrue(r.get('workflow_completed'),r.get('reason'));f=self.frozen()
        audits=[e for e in f['inputs']['evidence'] if e['kind']=='narrative_audit'];self.assertTrue(audits)
        self.assertTrue(any(v['kind']=='numeric_conflict' for e in audits for v in e['data_excerpt']['findings']))
    def test_analytic_and_audit_envelopes_do_not_truncate_or_expand(self):
        self.run_case();f=self.frozen();pol=self.l.context_policy
        for kind,limit,expected_reason in [('tool_result',pol['analytic_limit'],'analytic_capacity'),('narrative_audit',pol['audit_limit'],'audit_capacity')]:
            b=copy.deepcopy(f['inputs']);b['evidence']=[dict(id=1,kind=kind,data_excerpt='X'*(limit+1))]
            _,reason=exact_capacity_reason(b,f['schema'],self.l.policy,dict(input_limit=99999),pol,[],99999)
            self.assertEqual(reason,expected_reason)
    def test_conflict_is_visible_in_critic_scope_not_success(self):
        conflict=dict(abi=ABI,entry_address='0x4011bd',arguments=[6],proof_ids=[],reason='Scripted disagreement')
        with patch('rea_claims.merge_independent_facts',return_value=([],[conflict])):r=self.run_case()
        self.assertTrue(r.get('workflow_completed'),r.get('reason'));self.assertFalse(r['finite_task_contract']['satisfied'])
        self.assertIn('independent_verifier_conflict',self.frozen()['inputs']['critic_scope']['contract_coverage']['missing'])
    def test_old_projection_and_archived_artifacts_not_reinterpreted(self):
        from rea_multistage import project,ADJUDICATION_PROJECTION,CAPACITY_PROJECTION
        self.run_case();rows=self.s.read(self.c.run_id,self.c.master.digest,provenance=True)
        agents=[r for r in rows if r['kind']=='agent_decision'];old=project(agents,ADJUDICATION_PROJECTION);new=project(agents,CAPACITY_PROJECTION,recipient='critic')
        self.assertIn('rationale',old[0]['data_excerpt']['decision']);self.assertNotIn('rationale',new[0]['data_excerpt'])
        root=_archive_dir('ankare-adjudication-20261120');pins=json.loads((root/'historical-pin.json').read_text())
        self.assertTrue(all(hashlib.sha256(Path(p).read_bytes()).hexdigest()==h for p,h in pins.items()))


def worker(root,run,gate,version='legacy'):
    # These are scripted providers: SIGKILL verifies the real durable coordinator,
    # NOT a real HTTP/inference or native engine interruption.
    from test_adjudication import hold
    notes=['critic'] if gate in ('negative','negative-replay') else []
    from rea_narrative import attribution_pin
    pin=attribution_pin() if version=='attribution-v2' else None
    s,m,c,l,t=setup(root,None if run=='-' else run,capacity=True,notes_inline_for=notes,window_seconds=30,numeric_attribution=pin)
    (root/'run-id').write_text(c.run_id);base=provider(m,root/'model.log',wrong=True);once=c.once
    def once_gate(key,callback,**kw):
        value=once(key,callback,**kw)
        if gate=='negative' and key.endswith('/admission-rejected'):hold(root)
        if gate=='adjudication' and key=='finite-adjudication/1':hold(root)
        return value
    def response(messages,*a,**kw):
        if gate=='model_inflight' and json.loads(messages[-1]['content'])['role']=='analyst':
            with (root/'model.log').open('a') as f:f.write('analyst\n')
            hold(root)
        return base(messages,*a,**kw)
    try:
        with patch.object(m,'complete',side_effect=response),patch.object(c,'once',side_effect=once_gate):r=l.run()
        c.close(completed=bool(r.get('workflow_completed')))
        (root/'result.json').write_text(json.dumps(r))
        state=snapshot(s,c.journal,c.run_id)
        state['inference_checkpoints']=[tuple(x) for x in c.journal.db.execute("SELECT key,payload FROM durable_checkpoints WHERE run=? AND (key LIKE '%/issued%' OR key LIKE '%/outcome%') ORDER BY key",(c.run_id,))]
        (root/'snapshot.json').write_text(json.dumps(state,sort_keys=True))
    finally:c.close();s.close()


class CrashTests(unittest.TestCase):
    def test_negative_admission_sigkill_then_repeated_resume_no_reservation(self):self.scenario('negative')
    def test_true_inflight_unknown_is_never_reclassified_negative_or_resent(self):self.scenario('model_inflight')
    def test_adjudication_sigkill_then_two_separate_completed_replays(self):self.scenario('adjudication')
    def test_attribution_v2_adjudication_and_completed_replay(self):self.scenario('adjudication','attribution-v2')
    def test_attribution_v2_sigkill_retains_known_negative(self):self.scenario('negative','attribution-v2')
    def test_attribution_v2_sigkill_retains_unknown(self):self.scenario('model_inflight','attribution-v2')
    def scenario(self,gate,version='legacy'):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);cmd=[sys.executable,'-B',__file__,'worker',str(root)]
            p=subprocess.Popen([*cmd,'-',gate,version],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
            try:
                end=time.monotonic()+45
                while not (root/'ready').exists() and p.poll() is None and time.monotonic()<end:time.sleep(.02)
                self.assertTrue((root/'ready').exists(),p.stderr.read().decode() if p.poll() is not None else 'timeout')
                p.kill();p.wait(timeout=5);rid=(root/'run-id').read_text()
                before=(root/'model.log').read_text() if (root/'model.log').exists() else ''
                mode='negative-replay' if gate=='negative' else 'none'
                def resume():
                    out=subprocess.run([*cmd,rid,mode,version],capture_output=True,text=True,timeout=45)
                    self.assertEqual(out.returncode,0,out.stderr)
                    return json.loads((root/'result.json').read_text())
                r=resume();frozen=(root/'snapshot.json').read_text()
                db=sqlite3.connect(root/'state.sqlite')
                if gate=='negative':
                    self.assertEqual(before,'');self.assertFalse((root/'native.log').exists())
                    n=db.execute("SELECT payload FROM evidence WHERE kind='decision_admission_rejected'").fetchall()
                    self.assertEqual(len(n),1);self.assertIs(json.loads(n[0][0])['inference_issued'],False)
                    state=json.loads(frozen);self.assertEqual(state['consumed']['model_calls'],0);self.assertEqual(state['consumed']['tokens'],0)
                elif gate=='model_inflight':
                    self.assertEqual(r['status'],'paused');self.assertEqual((root/'model.log').read_text(),before)
                    self.assertEqual(db.execute("SELECT count(*) FROM evidence WHERE kind='decision_admission_rejected'").fetchone()[0],0)
                else:self.assertTrue(r.get('workflow_completed'),r.get('reason'))
                db.close()
                for _ in range(2):
                    again=resume();state=json.loads((root/'snapshot.json').read_text());old=json.loads(frozen)
                    if gate=='adjudication':
                        self.assertEqual(again,r);self.assertEqual(state,old)
                    else:
                        self.assertFalse(again.get('workflow_completed',False))
                        for k in ('model_calls','tokens','attempts'):self.assertEqual(state['consumed'][k],old['consumed'][k])
                        for k in ('evidence','durable_imports'):self.assertEqual(state['tables'][k],old['tables'][k])
                        self.assertEqual(state['inference_checkpoints'],old['inference_checkpoints'])
                        if gate=='negative':self.assertEqual(state['tables']['durable_checkpoints'],old['tables']['durable_checkpoints'])
                self.assertEqual((root/'model.log').read_text() if (root/'model.log').exists() else '',before if gate!='adjudication' else 'planner\nanalyst\nanalyst-review\ncritic\n')
            finally:
                if p.poll() is None:p.kill();p.wait(timeout=5)
                p.stderr.close()


class ReadOnlyReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root=Path(cls.temp.name)
        store,model,coordinator,loop,tools=setup(cls.root,capacity=True)
        try:
            with patch.object(model,'complete',side_effect=provider(model,wrong=True)):
                cls.final=loop.run()
            if not cls.final.get('workflow_completed'):
                raise AssertionError(cls.final.get('reason'))
            coordinator.close(completed=True)
            cls.run_id=coordinator.run_id
            cls.target=coordinator.master.digest
            cls.original_config=coordinator.journal.run(cls.run_id)['document']['configuration']
            cls.snapshot=snapshot(store,coordinator.journal,cls.run_id)
        finally:
            coordinator.close()
            store.close()
        cls.path=cls.root/'state.sqlite'
        cls.byte_pin=hashlib.sha256(cls.path.read_bytes()).hexdigest()

    def read(self,path=None,**overrides):
        from rea_completed_replay import read_completed
        options=dict(target_sha256=self.target,configuration=self.original_config)
        options.update(overrides)
        return read_completed(path or self.path,self.run_id,**options)

    def assert_sidecars_absent(self,path):
        for suffix in ('-wal','-shm','-journal'):
            self.assertFalse(Path(str(path)+suffix).exists())

    def test_two_separate_completed_replays_leave_the_whole_database_unchanged(self):
        config=self.root/'configuration.json'
        config.write_text(json.dumps(self.original_config))
        command=[sys.executable,'-B','-c',"""
import json,os,sys
sys.path.insert(0,sys.argv[1])
from rea_completed_replay import read_completed
def deny(event,data):
    if event in ('socket.connect','socket.sendto','subprocess.Popen','os.exec','os.posix_spawn'):
        raise AssertionError('Completed replay attempted a model or process')
sys.addaudithook(deny)
path,run,target,digest,config=sys.argv[2:]
with open(config) as handle:configuration=json.load(handle)
print(json.dumps(dict(pid=os.getpid(),result=read_completed(path,run,target_sha256=target,
    configuration=configuration,database_sha256=digest))))
""",str(Path(__file__).resolve().parents[1]/'app'),str(self.path),self.run_id,self.target,self.byte_pin,str(config)]
        before=self.read(database_sha256=self.byte_pin)
        for key,value in self.final.items():
            self.assertEqual(before[key],value)
        self.assertEqual(before['snapshot'],self.snapshot)
        pids=set()
        for _ in range(2):
            result=subprocess.run(command,capture_output=True,text=True,check=True,timeout=25)
            record=json.loads(result.stdout)
            pids.add(record['pid'])
            self.assertEqual(record['result'],before)
            self.assertEqual(hashlib.sha256(self.path.read_bytes()).hexdigest(),self.byte_pin)
            self.assert_sidecars_absent(self.path)
        self.assertEqual(len(pids),2)
        self.assertIsNone(before['journal_snapshot']['owner'])
        self.assertIsNone(before['journal_snapshot']['heartbeat'])

    def test_open_enforces_write_protection_even_inside_snapshot(self):
        from rea_completed_replay import _snapshot
        with _snapshot(self.path,self.byte_pin) as (connection,digest):
            self.assertEqual(digest,self.byte_pin)
            self.assertEqual(connection.execute('PRAGMA query_only').fetchone(),(1,))
            with self.assertRaises(sqlite3.OperationalError):
                connection.execute("UPDATE durable_runs SET fence=999")
            connection.execute('PRAGMA query_only=OFF')
            with self.assertRaises(sqlite3.OperationalError):
                connection.execute("UPDATE durable_runs SET fence=999")
        self.assertEqual(hashlib.sha256(self.path.read_bytes()).hexdigest(),self.byte_pin)
        self.assert_sidecars_absent(self.path)

    def test_wrong_pin_identity_and_missing_database_fail_closed(self):
        wrong_config=dict(self.original_config,code_identity='1'*64)
        for kwargs in (dict(database_sha256='0'*64),dict(target_sha256='1'*64),dict(configuration=wrong_config)):
            with self.subTest(kwargs=list(kwargs)),self.assertRaises(RecoveryRequired):
                self.read(**kwargs)
        missing=self.root/'missing.sqlite'
        with self.assertRaises(RecoveryRequired):
            self.read(missing)
        self.assertFalse(missing.exists())

    def test_corrupt_or_unsealed_records_fail_closed(self):
        mutations={
            'checkpoint_hash':"UPDATE durable_checkpoints SET digest='wrong' WHERE key='multistage-final'",
            'missing_final':"DELETE FROM durable_checkpoints WHERE key='multistage-final'",
            'missing_adjudication':"DELETE FROM durable_checkpoints WHERE key='finite-adjudication/1'",
            'foreign_target':"UPDATE evidence SET target='wrong' WHERE id=(SELECT MIN(id) FROM evidence)",
            'foreign_parent':"UPDATE evidence SET parents='[99999999]' WHERE id=(SELECT MAX(id) FROM evidence)",
            'receipt_pointer':"UPDATE durable_tasks SET receipt=(SELECT MIN(id) FROM evidence) WHERE id='decision/planner/0'",
            'evidence_hash':"UPDATE evidence SET digest='wrong' WHERE kind='claim_verdict'",
            'paused':"UPDATE durable_runs SET state='paused'",
            'unknown':"UPDATE durable_runs SET state='unknown'",
            'failed':"UPDATE durable_runs SET state='failed'",
            'incomplete_task':"UPDATE durable_tasks SET state='running' WHERE id='decision/planner/0'",
            'owned':"UPDATE durable_runs SET owner='{}'",
            'heartbeat':"UPDATE durable_runs SET heartbeat=1",
            'missing_release':"DELETE FROM durable_events WHERE seq=(SELECT MAX(seq) FROM durable_events)",
        }
        for name,update in mutations.items():
            with self.subTest(name=name):
                path=self.root/(name+'.sqlite')
                path.write_bytes(self.path.read_bytes());path.chmod(0o600)
                connection=sqlite3.connect(path)
                try:
                    connection.execute(update)
                    connection.commit()
                finally:
                    connection.close()
                before=path.read_bytes()
                with self.assertRaises(RecoveryRequired):
                    self.read(path)
                self.assertEqual(path.read_bytes(),before)
                self.assert_sidecars_absent(path)

    def test_wal_and_active_rollback_writer_are_rejected(self):
        for name in ('wal','active'):
            with self.subTest(mode=name):
                path=self.root/(name+'.sqlite')
                path.write_bytes(self.path.read_bytes());path.chmod(0o600)
                writer=sqlite3.connect(path,timeout=0)
                try:
                    if name=='wal':
                        self.assertEqual(writer.execute('PRAGMA journal_mode=WAL').fetchone(),('wal',))
                    else:
                        writer.execute('BEGIN IMMEDIATE')
                        writer.execute('UPDATE durable_runs SET fence=999')
                    preceding={p.name:p.read_bytes() for p in self.root.glob(path.name+'*')}
                    with self.assertRaises(RecoveryRequired):
                        self.read(path)
                    self.assertEqual({p.name:p.read_bytes() for p in self.root.glob(path.name+'*')},preceding)
                finally:
                    writer.close()
                self.assert_sidecars_absent(path)

    def test_writer_starting_during_read_is_rejected_without_mutating_the_journal(self):
        import rea_completed_replay as replay
        path=self.root/'concurrent.sqlite'
        path.write_bytes(self.path.read_bytes());path.chmod(0o600)
        writer=sqlite3.connect(path,timeout=0)
        validate=replay._checked_evidence

        def start_write(journal,run):
            writer.execute('BEGIN IMMEDIATE')
            writer.execute('UPDATE durable_runs SET fence=999')
            return validate(journal,run)

        try:
            with patch.object(replay,'_checked_evidence',side_effect=start_write):
                with self.assertRaisesRegex(RecoveryRequired,'quiescent rollback'):
                    self.read(path)
        finally:
            writer.rollback()
            writer.close()
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),self.byte_pin)
        self.assert_sidecars_absent(path)


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='worker':worker(Path(sys.argv[2]),*sys.argv[3:])
    else:unittest.main()
