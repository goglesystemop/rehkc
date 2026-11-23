"""Model-free proposition attribution regressions; facts here are fixtures.

The existing test_narrative suite separately derives facts from real ELF bytes
and exercises RunCoordinator/SIGKILL. No inference, tournament or old DB writes.
"""
import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_narrative import ATTRIBUTION, ATTRIBUTION_V2, audit

GEMMA_REJECTION=(
    'The claim asserts checksum(3) returns 15. Based on the loop: '
    's = (0+3) + (1+3) + (2+3) + (3+3) = 3 + 4 + 5 + 6 = 18. '
    "The candidate's calculation of 15 is incorrect.")


class AttributionTests(unittest.TestCase):
    attribution=ATTRIBUTION

    def check_text(self,text,hypotheses=()):
        source=dict(id=56,agent='critic',payload=dict(decision=dict(rationale=text,
            hypotheses=list(hypotheses),claims=[])))
        facts=[dict(procedures=['checksum'],arguments=[3],value=18,proof_ids=[14])]
        before=copy.deepcopy((source,facts))
        result=audit(source,facts,attribution=self.attribution)
        self.assertEqual((source,facts),before)
        self.assertFalse(result['raw_text_verified'])
        self.assertEqual(result['attribution_method'],self.attribution)
        return result

    def kinds(self,text):return {f['kind'] for f in self.check_text(text)['findings']}

    def test_exact_recorded_gemma_rejection_is_not_a_new_wrong_assertion(self):
        result=self.check_text(GEMMA_REJECTION)
        self.assertFalse(result['findings'])
        self.assertEqual(result['numeric_mentions'][0]['stance'],'reported')
        self.assertEqual(result['numeric_mentions'][0]['proof_ids'],[14])
        self.assertEqual(result['status'],'unchecked_free_text')

    def test_explicit_rejection_with_correct_result(self):
        self.assertFalse(self.kinds('checksum(3) = 15 is incorrect. checksum(3) = 18.'))

    def test_true_positive_result_is_clear_but_never_prose_certified(self):
        result=self.check_text('checksum(3) returns 18.')
        self.assertFalse(result['findings'])
        self.assertEqual(result['numeric_mentions'][0]['stance'],'asserted')

    def test_genuine_false_result_retains_proof_and_spans(self):
        text='checksum(3) returns 15.';result=self.check_text(text)
        f=result['findings'][0]
        self.assertEqual(f['kind'],'numeric_conflict')
        self.assertEqual((f['stated'],f['evaluated'],f['proof_ids']),(15,18,[14]))
        self.assertEqual(f['excerpt'],text[slice(*f['span'])])

    def test_attributed_quote_not_an_endorsement(self):
        for text in ('The candidate says "checksum(3)=15".',
                     'The claim asserts checksum(3) returns 15.',
                     'According to the model checksum(3)=15.'):
            with self.subTest(text=text):
                r=self.check_text(text);self.assertFalse(r['findings'])
                self.assertEqual(r['numeric_mentions'][0]['stance'],'reported')

    def test_overlapping_call_and_generic_result_are_one_reported_proposition(self):
        self.assertFalse(self.kinds('The claim asserts checksum(3) returns 15 for input 3.'))

    def test_overlapping_input_and_call_keep_the_reporting_frame(self):
        self.assertFalse(self.kinds('The claim asserts for input 3 checksum(3) returns 15.'))

    def test_overlapping_authored_wrong_result_is_still_a_conflict(self):
        self.assertIn('numeric_conflict',self.kinds('checksum(3) returns 15 for input 3.'))

    def test_rejected_quote_with_endorsed_correction(self):
        self.assertFalse(self.kinds('The candidate says "checksum(3)=15" is false; checksum(3)=18.'))

    def test_endorsed_wrong_quotation_still_fails(self):
        for text in ('I confirm "checksum(3)=15".',
                     '"checksum(3)=15" is correct.',
                     'The model correctly states checksum(3)=15.'):
            with self.subTest(text=text):self.assertIn('numeric_conflict',self.kinds(text))

    def test_confirming_the_claim_does_not_qualify_it_away(self):
        self.assertIn('numeric_conflict',self.kinds('I confirm the claim that checksum(3)=15.'))

    def test_own_claim_is_not_third_party_reporting(self):
        self.assertIn('numeric_conflict',self.kinds('My claim asserts checksum(3)=15.'))

    def test_reported_value_then_explicit_agreement_is_an_endorsement(self):
        for text in ('The candidate says "checksum(3)=15", and I agree.',
                     'The candidate says "checksum(3)=15", but I agree.',
                     'The candidate says "checksum(3)=15". I agree.',
                     'The candidate says "checksum(3)=15", which is correct.'):
            with self.subTest(text=text):self.assertIn('numeric_conflict',self.kinds(text))

    def test_agreement_does_not_jump_over_an_intervening_calculation(self):
        self.assertFalse(self.kinds('The claim asserts checksum(3)=15, but the calculation is 3+4+5+6=18. I agree.'))

    def test_bare_quote_is_unresolved_not_verified_or_refuted(self):
        result=self.check_text('"checksum(3)=15".')
        self.assertEqual({f['kind'] for f in result['findings']},{'unresolved_numeric_attribution'})
        self.assertEqual(result['numeric_mentions'][0]['stance'],'uncertain')

    def test_backticks_are_formatting_not_an_attribution_escape(self):
        self.assertIn('numeric_conflict',self.kinds('`checksum(3)=15`.'))

    def test_previous_keyword_does_not_exempt_an_authored_answer(self):
        self.assertIn('numeric_conflict',self.kinds('Despite previous discussion checksum(3)=15.'))

    def test_false_keyword_does_not_exempt_a_separate_assertion(self):
        self.assertIn('numeric_conflict',self.kinds('The candidate is false; checksum(3)=15.'))

    def test_rejection_does_not_exempt_next_numeric_proposition(self):
        result=self.check_text('I reject checksum(3)=15 and checksum(3)=17.')
        self.assertEqual([f['stated'] for f in result['findings'] if f['kind']=='numeric_conflict'],[17])

    def test_reporting_does_not_exempt_next_contrast_clause(self):
        self.assertIn('numeric_conflict',self.kinds('The claim asserts checksum(3)=15 but checksum(3)=17.'))

    def test_rejection_does_not_exempt_next_sentence(self):
        self.assertIn('numeric_conflict',self.kinds('checksum(3)=15 is incorrect. checksum(3)=15.'))

    def test_contradictory_answers_are_not_certified(self):
        self.assertIn('numeric_conflict',self.kinds('checksum(3)=18. checksum(3)=15.'))

    def test_conflicting_local_attitudes_are_unresolved(self):
        result=self.check_text('I confirm checksum(3)=15 is incorrect.')
        self.assertIn('unresolved_numeric_attribution',{f['kind'] for f in result['findings']})

    def test_conflicting_tail_attitudes_are_unresolved(self):
        self.assertIn('unresolved_numeric_attribution',self.kinds('checksum(3)=15 is false and true.'))

    def test_explicit_uncertainty_does_not_pass_as_verified_answer(self):
        for text in ('Maybe checksum(3)=15.', 'checksum(3)=15 might be correct.'):
            with self.subTest(text=text):
                self.assertEqual(self.kinds(text),{'unresolved_numeric_attribution'})

    def test_rejecting_the_proved_value_is_a_conflict(self):
        self.assertIn('numeric_conflict',self.kinds('checksum(3)=18 is incorrect.'))

    def test_double_negation_endorses_wrong_value(self):
        self.assertIn('numeric_conflict',self.kinds('checksum(3)=15 is not incorrect.'))

    def test_not_equal_wrong_value_is_consistent(self):
        self.assertFalse(self.kinds('checksum(3) != 15.'))

    def test_not_equal_proved_value_is_a_conflict(self):
        self.assertIn('numeric_conflict',self.kinds('checksum(3) != 18.'))

    def test_explicit_negated_returns_are_not_inverted(self):
        self.assertFalse(self.kinds('checksum(3) does not return 15.'))
        self.assertIn('numeric_conflict',self.kinds("checksum(3) doesn't return 18."))

    def test_negated_generic_return_phrase_respects_polarity(self):
        self.assertFalse(self.kinds('The checksum function does not return 15 for input 3.'))
        self.assertIn('numeric_conflict',self.kinds('For input 3 checksum does not return 18.'))

    def test_turkish_denial_of_true_value_is_a_conflict(self):
        self.assertIn('numeric_conflict',self.kinds('checksum(3)=18 doğru değildir.'))

    def test_turkish_rejection_and_correction(self):
        self.assertFalse(self.kinds('checksum(3)=15 iddiası yanlıştır; checksum(3) döner 18.'))

    def test_turkish_false_endorsement(self):
        self.assertIn('numeric_conflict',self.kinds('checksum(3)=15 doğrudur.'))

    def test_turkish_double_negation_endorses_false_value(self):
        self.assertIn('numeric_conflict',self.kinds('checksum(3)=15 yanlış değildir.'))

    def test_rejected_arithmetic_is_not_authored_arithmetic_error(self):
        self.assertFalse(self.kinds('3 + 4 + 5 + 6 = 15 is incorrect.'))

    def test_reported_arithmetic_is_not_authored_arithmetic_error(self):
        self.assertFalse(self.kinds('The claim asserts 3 + 4 + 5 + 6 = 15.'))

    def test_authored_arithmetic_error_still_detected(self):
        self.assertIn('arithmetic_conflict',self.kinds('3 + 4 + 5 + 6 = 15.'))

    def test_denial_of_correct_arithmetic_is_a_conflict(self):
        self.assertIn('arithmetic_conflict',self.kinds('3 + 4 + 5 + 6 = 18 is incorrect.'))

    def test_wrong_hypothesis_not_hidden_by_rejection_in_rationale(self):
        result=self.check_text(GEMMA_REJECTION,['checksum(3)=15.'])
        self.assertEqual([f['field'] for f in result['findings']],['hypotheses/0'])

    def test_tool_blame_stays_an_issue_even_if_quoted_number_is_rejected(self):
        self.assertEqual(self.kinds(GEMMA_REJECTION+' Ghidra has a decompiler bug.'),
                         {'unsupported_tool_attribution'})

    def test_no_independent_fact_cannot_invent_numeric_conflict(self):
        source=dict(id=1,agent='critic',payload=dict(decision=dict(rationale='checksum(3)=15.')))
        result=audit(source,[])
        self.assertFalse(result['findings']);self.assertFalse(result['numeric_mentions'])


class VersionTwoAttributionTests(AttributionTests):
    attribution=ATTRIBUTION_V2

    def audit_local(self, text, *, procedures=('checksum',), helper=False, hypotheses=()):
        facts=[dict(abi='sysv_amd64_int32_1arg',procedures=['checksum'],arguments=[3],value=18,proof_ids=[14])]
        if helper:
            facts.append(dict(abi='sysv_amd64_int32_1arg',procedures=['reducer'],arguments=[3],value=5,proof_ids=[15]))
        source=dict(id=56,agent='analyst-review',payload=dict(decision=dict(rationale=text,
            hypotheses=list(hypotheses),claims=[dict(procedure=p) for p in procedures])))
        return audit(source,facts,extended=True,attribution=self.attribution)

    def test_explicit_other_subject_without_proof_never_uses_outer_claim(self):
        for text in ('For input 3: reducer yields 5.', 'For input 3: `reducer` yields 5.',
                     'For input 3: another_helper yields 5.', 'For input 3: `reducer(3)` yields 5.',
                     'Reducer yields 5 for input 3.', '`reducer` yields 5 for input 3.',
                     '`reducer`(3) yields 5 for input 3.', 'namespace::checksum(3) yields 5 for input 3.',
                     'alternate.checksum(3) returns 5.', 'alternate.checksum yields 5 for input 3.',
                     'For input 3: alternate?checksum yields 5.',
                     'Girdi 3 için `reducer` döner 5.', '3 girdisi için reducer döner 5.'):
            with self.subTest(text=text):
                result=self.audit_local(text)
                self.assertEqual(result['findings'],[])
                self.assertEqual(result['numeric_mentions'],[])
                self.assertEqual(result['status'],'unchecked_free_text')

    def test_explicit_other_subject_uses_its_own_proof(self):
        for text in ('For input 3: reducer yields 7.', 'reducer yields 7 for input 3.',
                     'For input 3 the reducer function returns 7.', 'Girdi 3: reducer döner 7.',
                     'reducer for input 3 yields 7.', 'For input 3: `reducer`(3) yields 7.',
                     '3 girdisi için `reducer` döner 7.'):
            with self.subTest(text=text):
                result=self.audit_local(text,helper=True)
                self.assertEqual([(f['procedure'],f['stated'],f['evaluated'],f['proof_ids'])
                    for f in result['findings']],[('reducer',7,5,[15])])

    def test_named_goal_return_and_same_sentence_helper_stay_separate(self):
        r=self.audit_local('For input 3: `reducer` yields 5 and checksum(3) returns 17.')
        self.assertEqual([(f['procedure'],f['stated']) for f in r['findings']],[('checksum',17)])
        correct=self.audit_local('For input 3: reducer yields 5 and checksum(3) returns 18.')
        self.assertEqual(correct['findings'],[])
        self.assertEqual([(m['procedure'],m['proof_ids']) for m in correct['numeric_mentions']],[('checksum',[14])])
        reported=self.audit_local('The candidate says reducer yields 7 for input 3.',helper=True)
        self.assertEqual(reported['findings'],[])
        self.assertEqual(reported['numeric_mentions'][0]['stance'],'reported')

    def test_ambiguous_subject_does_not_use_one_of_two_available_proofs(self):
        for text in ('For input 3: reducer or checksum yields 5.', 'reducer or checksum yields 5 for input 3.',
                     'Girdi 3 için reducer veya checksum döner 5.', 'For input 3: reducer or checksum(3) yields 5.'):
            with self.subTest(text=text):
                result=self.audit_local(text,helper=True)
                self.assertEqual(result['numeric_mentions'],[])
                self.assertEqual(result['findings'],[])
        ambiguous=self.audit_local('For input 3, it returns 5.',procedures=('checksum','reducer'))
        self.assertEqual(ambiguous['numeric_mentions'],[])

    def test_unnamed_single_scope_still_detects_real_wrong_result(self):
        for text in ('For input 3, it returns 5.', 'For input 3 the result is 5.',
                     'The function returns 5 for input 3.', 'Girdi 3 için sonuç 5.'):
            with self.subTest(text=text):
                result=self.audit_local(text)
                self.assertEqual([f['proof_ids'] for f in result['findings']],[[14]])

    def test_same_subject_with_different_input_does_not_borrow_a_proof(self):
        r=self.audit_local('For input 3: `reducer(4)` yields 7.',helper=True)
        self.assertEqual(r['findings'],[])
        self.assertEqual(r['numeric_mentions'],[])


if __name__=='__main__':unittest.main()
