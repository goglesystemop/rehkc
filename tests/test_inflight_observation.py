"""Observer guards only. No network, model, signals or production changes."""
import unittest
from critic_inflight_live import generation,pending,observed_policy

PREFIX='Received request: POST to /v1/chat/completions marker-123\n'
LAUNCH='slot launch_slot_: id 0 | task 42 | processing task, is_child=0\n'
TOKENS='slot print_timing: id 0 | task 42 | n_gen = 131, tg = 43\n'


class ObservationTests(unittest.TestCase):
    def test_requires_server_generation_not_merely_sent_request(self):
        self.assertIsNone(generation(PREFIX,'marker-123'))
        self.assertIsNone(generation(PREFIX+LAUNCH,'marker-123'))
        self.assertEqual(generation(PREFIX+LAUNCH+TOKENS,'marker-123')['generated_tokens'],131)
    def test_unrelated_or_queued_task_not_attributed(self):
        self.assertIsNone(generation(PREFIX+LAUNCH+TOKENS.replace('task 42','task 41'),'marker-123'))
        self.assertIsNone(generation(PREFIX+LAUNCH+TOKENS,'other-marker'))
    def test_concurrent_post_is_ambiguous(self):
        self.assertIsNone(generation(PREFIX+LAUNCH+TOKENS+PREFIX,'marker-123'))
    def test_finished_response_is_not_inflight(self):
        for terminal in ('Generated prediction:','stop processing:','prompt eval time =','Client disconnected','Stopping generation'):
            self.assertIsNone(generation(PREFIX+LAUNCH+TOKENS+terminal,'marker-123'))
    def test_zero_generated_tokens_not_success(self):
        self.assertIsNone(generation(PREFIX+LAUNCH+TOKENS.replace('131','0'),'marker-123'))
    def test_requires_issued_without_outcome_or_model_decision(self):
        data=dict(integrity='ok',durable_checkpoints=[dict(key='decision-response/decision/critic/0/issued-closure')],evidence=[])
        self.assertTrue(pending(data))
        data['durable_checkpoints'].append(dict(key='decision-response/decision/critic/0/outcome-0'))
        self.assertFalse(pending(data));data['durable_checkpoints'].pop()
        data['evidence']=[dict(kind='agent_decision',payload='{"request_id":42}')]
        self.assertFalse(pending(data))
    def test_correlation_survives_server_message_log_truncation(self):
        marker='ANKARE_INFLIGHT_'+'a'*32
        self.assertIn(marker,observed_policy('policy body'*100,marker)[:50])
        with self.assertRaises(ValueError):observed_policy('policy','a'*49)
    def test_first_role_call_issuance_is_distinct_from_closing_issuance(self):
        for role in ('planner','analyst','metered-analyst'):
            actual='analyst' if role=='metered-analyst' else role
            issued='issued-initial' if role=='metered-analyst' else 'issued-initial-1'
            snap=dict(integrity='ok',durable_checkpoints=[dict(key='decision-response/decision/'+actual+'/0/'+issued)],evidence=[])
            if role=='metered-analyst':snap['durable_tasks']=[dict(id='routing-call/hash',state='running',receipt=None)]
            self.assertTrue(pending(snap,role));self.assertFalse(pending(snap))
            snap['durable_checkpoints'].append(dict(key='decision-response/decision/'+actual+'/0/outcome-0'))
            self.assertFalse(pending(snap,role))


if __name__=='__main__':unittest.main()
