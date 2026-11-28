"""Experimental driver integration, all provider HTTP scripted."""
import hashlib,json,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from native_v2_live import run_case,admission_binding
from test_native_reasoning import result,stream,SERVER
from test_local_responses import Connection
from test_model_capabilities import profile
from test_native_roles import value
from rea_task_store import RecoveryRequired


def fixture(root):
    target=root/'known.elf';target.write_bytes(b'Owned fixture, not executed')
    pin=dict(schema='ankare.native-v2-live-case/1',target=str(target),digest=hashlib.sha256(target.read_bytes()).hexdigest(),
        profile=profile(),server=SERVER,package='/unused/fixture',source=[dict(fact='known ELF fact'),dict(fact='known independent verdict'),dict(fact='actual prior Planner decision')],
        limits=dict(local=1,cloud=0,native_dispatch=0,retry=0,repair=0,max_output_tokens=4096))
    (root/'experiment.json').write_text(json.dumps(pin));return pin


class Tests(unittest.TestCase):
    def case(self,mode):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);fixture(root);v=value();v['evidence_refs']=[1,2,3]
            r=result(output=[dict(type='message',content=json.dumps(v))])
            if mode=='negative':r['output']=[dict(type='reasoning',content='budget used')]
            if mode=='admission':v['claims'][0]['arguments']=[1];r['output'][0]['content']=json.dumps(v)
            c=Connection(stream(r),fail='response' if mode=='unknown' else 'connect' if mode=='not_sent' else None)
            with patch('native_v2_live.verify_current') as prepare,patch('rea_native_reasoning_experiment.http.client.HTTPConnection',return_value=c):first=run_case(root)
            self.assertEqual(prepare.call_count,1);self.assertEqual(len(c.posts),0 if mode=='not_sent' else 1)
            for _ in range(2):
                replay=Connection(stream(r))
                with patch('native_v2_live.verify_current',side_effect=AssertionError('No catalog GET')),patch('rea_native_reasoning_experiment.http.client.HTTPConnection',return_value=replay):again=run_case(root,True)
                self.assertEqual(replay.posts,[]);self.assertEqual(first,again)
            return first
    def test_positive_terminal_admission_and_two_completed_resumes(self):
        r=self.case('positive');self.assertTrue(r['decision_accepted']);self.assertEqual(r['snapshot']['state'],'completed')
        self.assertEqual(r['replay_kind'],'completed_resume')
    def test_negative_terminal_usage_two_failed_receipt_replays(self):
        r=self.case('negative');self.assertFalse(r['decision_accepted']);self.assertEqual(r['snapshot']['state'],'failed')
        self.assertEqual(r['usage']['actual_usage']['total_tokens'],18);self.assertEqual(r['replay_kind'],'negative_receipt_replay')
    def test_unknown_has_no_receipt_no_new_reservation_on_offline_inspection(self):
        r=self.case('unknown');self.assertEqual(r['status'],'unknown');self.assertEqual(r['snapshot']['state'],'approval_required')
        self.assertEqual(r['replay_kind'],'unknown_diagnostic_only');self.assertEqual(len(r['usage']['unknown']),1)
    def test_not_sent_separate_from_zero_usage_terminal(self):
        r=self.case('not_sent');self.assertEqual(r['status'],'not_sent');self.assertEqual(r['usage']['verified_terminal_count'],0)
    def test_full_schema_but_wrong_input_is_negative_admission(self):self.assertEqual(self.case('admission')['status'],'terminal_rejected')
    def test_pin_change_refused_before_any_http(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);pin=fixture(root);r=result(output=[dict(type='reasoning',content='reasoning only')])
            with patch('native_v2_live.verify_current'),patch('rea_native_reasoning_experiment.http.client.HTTPConnection',return_value=Connection(stream(r))):run_case(root)
            pin['profile']['context']=4096;(root/'experiment.json').write_text(json.dumps(pin))
            with patch('rea_native_reasoning_experiment.http.client.HTTPConnection') as c,self.assertRaises((RecoveryRequired,ValueError)):run_case(root,True)
            c.assert_not_called()
    def test_second_fresh_call_forbidden(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);fixture(root)
            with patch('native_v2_live.verify_current'),patch('rea_native_reasoning_experiment.http.client.HTTPConnection',return_value=Connection(stream(result(output=[dict(type='reasoning',content='reasoning')])))):run_case(root)
            with self.assertRaises(FileExistsError):run_case(root)

if __name__=='__main__':unittest.main()
