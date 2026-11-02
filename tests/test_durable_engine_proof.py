"""Synthetic proof fixtures only; real analysis is the separate opt-in live probe."""
import copy
import unittest
from durable_engine_proof import recovery_proof


class ProofTests(unittest.TestCase):
    def fixture(self):
        task={'state':'completed','attempts':1,'receipt':3}
        rows=[dict(id=1,kind='tool_result',parents=[],payload={'result':{'engine':'ida'}}),
              dict(id=2,kind='tool_result',parents=[],payload={'result':{'engine':'ghidra'}}),
              dict(id=3,kind='operation_receipt',parents=[1,2],payload={'evidence_refs':[1,2]}),
              dict(id=4,kind='agent_decision',agent='critic',parents=[1,2],
                   payload={'decision':{'evidence_refs':[1,2],'assessment':'insufficient'}})]
        return dict(scenario='A',run_id='fixture-run',tasks_before={'native':task},tasks_after={'native':copy.deepcopy(task)},
            evidence_preserved=True,final_state='completed',resume_report={'run_id':'fixture-run','evidence':rows,'critic_assessment':{'assessment':'insufficient'}},
            analysis_calls=[{'event':'analysis_started','identity':{'run':'fixture-run','task':'native'},'action':{'operation':'ida_pseudocode'}}],
            repeated_resume=dict(native_calls_added=0,evidence_unchanged=True,tasks_unchanged=True,final_state='completed'))

    def test_valid_causal_recovery_does_not_upgrade_critic(self):
        proof=recovery_proof(self.fixture());self.assertTrue(proof['A_passed']);self.assertTrue(proof['C_passed'])
        self.assertEqual(proof['critic_assessment']['assessment'],'insufficient')

    def test_duplicate_native_execution_invalidates_A(self):
        f=self.fixture();f['analysis_calls']*=2
        p=recovery_proof(f);self.assertFalse(p['A_passed']);self.assertEqual(p['repeated_completed_task_ids'],['native'])

    def test_changed_receipt_or_attempt_invalidates_preservation(self):
        for key in ('receipt','attempts'):
            f=self.fixture();f['tasks_after']['native'][key]+=1
            self.assertFalse(recovery_proof(f)['A_passed'])

    def test_unlinked_citation_is_not_causal_evidence(self):
        f=self.fixture();f['resume_report']['evidence'][-1]['parents']=[]
        self.assertFalse(recovery_proof(f)['A_passed'])

    def test_missing_ghidra_not_hidden_by_ida_success(self):
        f=self.fixture();f['resume_report']['evidence'][1]['payload']['result']['engine']='radare2'
        self.assertFalse(recovery_proof(f)['A_passed'])

    def test_repeated_resume_with_new_call_or_evidence_fails(self):
        f=self.fixture();f['repeated_resume']['native_calls_added']=1
        self.assertFalse(recovery_proof(f)['C_passed'])
        f=self.fixture();f['repeated_resume']['evidence_unchanged']=False
        self.assertFalse(recovery_proof(f)['C_passed'])

    def test_foreign_run_or_unknown_task_cannot_pass_recovery(self):
        f=self.fixture();f['analysis_calls'][0]['identity']['run']='other-run'
        self.assertFalse(recovery_proof(f)['A_passed'])
        f=self.fixture();f['analysis_calls'][0]['identity']['task']='unknown-task'
        self.assertFalse(recovery_proof(f)['A_passed'])

    def test_unknown_native_effect_requires_hold_and_no_new_attempt(self):
        f=self.fixture();f['scenario']='B';f['final_state']='approval_required';f['killed_worker_exit']=-9
        f['tasks_before']['native']={'state':'running','attempts':1,'receipt':None,'spec':{'operation':{'effect':'temporary'}}}
        f['tasks_after']['native']={'state':'approval_required','attempts':1,'receipt':None}
        self.assertTrue(recovery_proof(f)['B_passed'])
        f['tasks_after']['native']['attempts']=2
        self.assertFalse(recovery_proof(f)['B_passed'])


if __name__=='__main__':unittest.main()
