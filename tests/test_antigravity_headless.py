"""Regression: AnkaRe Antigravity provider launches the CLI on demand, never the GUI."""
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from rea_antigravity_adapter import AntigravityMcpAdapter
from rea_cloud_adapter import CloudConsent

BRIDGE_FILE = Path(__file__).resolve().parents[1] / "app" / "ankare_antigravity_mcp_bridge.py"
SPEC = importlib.util.spec_from_file_location("ankare_headless_bridge_for_tests", BRIDGE_FILE)
bridge = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bridge)

MODEL = "claude-sonnet-5-5-medium"
TARGET = "a" * 64
OUTPUT = {"marker": "HEADLESS_CONFIRMED"}
SCHEMA = {"type": "object", "properties": {"marker": {"type": "string", "enum": ["HEADLESS_CONFIRMED"]}},
          "required": ["marker"], "additionalProperties": False}


class HeadlessBridgeTests(unittest.TestCase):
    def setUp(self):
        self.old_catalog = bridge._catalog
        self.old_sandbox = bridge.SANDBOX
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        bridge.SANDBOX = Path(self.temp.name)
        bridge._catalog = (0.0, {})
        self.addCleanup(self._restore)

    def _restore(self):
        bridge.SANDBOX = self.old_sandbox
        bridge._catalog = self.old_catalog

    def test_catalog_invokes_agy_directly_with_no_gui_command(self):
        result = subprocess.CompletedProcess([str(bridge.AGY), "models"], 0,
                                             stdout=MODEL+"\tClaude Sonnet 5.5 (Medium)\n", stderr="")
        with patch.object(bridge.subprocess, "run", return_value=result) as runner:
            catalog = bridge.catalog()
        self.assertIn(MODEL, catalog)
        runner.assert_called_once()
        args, kwargs = runner.call_args
        self.assertEqual(args[0], [str(bridge.AGY), "models"])
        self.assertEqual(kwargs["cwd"], bridge.SANDBOX)
        self.assertTrue(kwargs["capture_output"])
        self.assertTrue(kwargs["text"])

    def test_complete_launches_one_cli_process_and_waits_for_exit(self):
        results = [
            subprocess.CompletedProcess([], 0, stdout=MODEL+"\tClaude Sonnet 5.5 (Medium)\n", stderr=""),
            subprocess.CompletedProcess([], 0, stdout=json.dumps({
                "status": "SUCCESS", "response": json.dumps(OUTPUT),
                "structured_output": OUTPUT, "usage": {"total_tokens": 20},
                "duration_seconds": 1.5}), stderr=""),
        ]
        with patch.object(bridge.subprocess, "run", side_effect=results) as runner:
            answer = bridge.completion({"model": MODEL, "role": "planner",
                                        "input": "Return marker HEADLESS_CONFIRMED", "schema": SCHEMA})
        self.assertEqual(answer["structured_output"], OUTPUT)
        self.assertEqual(answer["transport"], "official_antigravity_cli")
        self.assertEqual(runner.call_count, 2)  # catalogue and exactly one generation
        generated_command = runner.call_args_list[-1].args[0]
        self.assertEqual(generated_command[0], str(bridge.AGY))
        self.assertEqual(generated_command[generated_command.index("--model")+1], MODEL)
        self.assertIn("--mode", generated_command)
        self.assertEqual(generated_command[generated_command.index("--mode")+1], "plan")
        self.assertTrue(any(x.startswith("--print=") for x in generated_command))
        self.assertTrue(any(x.startswith("--json-schema=") for x in generated_command))
        self.assertFalse(any("antigravity-ide" in x for x in generated_command))
        self.assertEqual(runner.call_args_list[-1].kwargs["cwd"], bridge.SANDBOX)
        self.assertTrue(runner.call_args_list[-1].kwargs["capture_output"])

    def test_headless_prepare_advertises_no_gui_or_daemon(self):
        a = AntigravityMcpAdapter(MODEL, CloudConsent(TARGET, True, False, True))
        with patch("rea_antigravity_adapter.list_models", return_value={MODEL: "Claude Sonnet"}):
            state = a.prepare()
        self.assertEqual(state["cli_launch"], "on_demand")
        self.assertIs(state["gui_required"], False)
        self.assertIs(state["cli_persistent"], False)
        self.assertIs(state["inference_verified"], False)
        self.assertEqual(state["decision_admission"],"operator_selected")
        self.assertIs(a.identity["actual_model_verified"], False)

    def test_catalog_failure_does_not_launch_gui_or_model(self):
        result = subprocess.CompletedProcess([], 1, stdout="", stderr="Login required")
        with patch.object(bridge.subprocess, "run", return_value=result) as runner:
            with self.assertRaisesRegex(RuntimeError, "catalogue unavailable"):
                bridge.completion({"model": MODEL, "role": "planner", "input": "test"})
        self.assertEqual(runner.call_count, 1)
        self.assertEqual(runner.call_args.args[0], [str(bridge.AGY), "models"])


if __name__ == "__main__":
    unittest.main()
