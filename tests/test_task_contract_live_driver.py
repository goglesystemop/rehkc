"""Readiness/error regressions for the opt-in driver; no real HTTP/inference."""
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
from task_contract_live import wait_state,loaded


class DriverTests(unittest.TestCase):
    def test_readonly_pending_is_waited_for_without_rerunning_analysis(self):
        ready=dict(run_id='same-run',report={'status':'partial'})
        with (patch('rehkc_goal_state.read_state',side_effect=[None,dict(run_id='same-run',report=None),ready]) as reader,
              patch('task_contract_live.time.sleep')):
            self.assertEqual(wait_state(Path('/not-opened'),'same-run'),ready)
        self.assertEqual(reader.call_count,3)

    def test_foreign_run_is_not_accepted_as_a_ready_checkpoint(self):
        with patch('rehkc_goal_state.read_state',return_value=dict(run_id='foreign',report={})),self.assertRaises(ValueError):
            wait_state(Path('/not-opened'),'expected')

    def test_readonly_pending_wait_has_a_bound(self):
        with (patch('rehkc_goal_state.read_state',return_value=None),patch('task_contract_live.time.sleep'),
              patch('task_contract_live.time.monotonic',side_effect=[0,0,6]),self.assertRaises(TimeoutError)):
            wait_state(Path('/not-opened'),'same-run',timeout=5)

    def test_missing_gemma_is_blocked_without_loading_or_inference(self):
        with patch('task_contract_live.urllib.request.urlopen') as get:
            get.return_value.__enter__.return_value=io.BytesIO(json.dumps({'models':[{'key':'gemma4-12b','loaded_instances':[]}]}).encode())
            with self.assertRaisesRegex(RuntimeError,'automatic loading refused'):loaded()
        get.assert_called_once_with('http://127.0.0.1:1234/api/v1/models',timeout=10)


if __name__=='__main__':unittest.main()
