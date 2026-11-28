"""Boundary audit regressions. Fixture replies are not real model inference.

Installed-binary tests are opt-in and use only a new private profile and localhost.
A passing regression can demonstrate a BLOCKED product acceptance gate.
"""
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

from codex_boundary_probe import assess, outputs, run_case, tool_names


def advertised(name='list_agents'):
    return {'tools': [], 'input': [{'type': 'additional_tools', 'tools': [
        {'type': 'namespace', 'name': 'collaboration', 'tools': [
            {'type': 'function', 'name': name}]}]}]}


class BoundaryAuditTests(unittest.TestCase):
    def test_empty_top_level_tools_does_not_hide_input_tools(self):
        self.assertEqual(tool_names(advertised()), ['collaboration.list_agents'])

    def test_top_level_custom_and_function_tools(self):
        request={'tools': [{'type': 'custom', 'name': 'exec'},
                           {'type': 'function', 'function': {'name': 'shell'}}]}
        self.assertEqual(tool_names(request), ['exec', 'shell'])

    def test_unnamed_builtin_is_not_an_empty_surface(self):
        self.assertEqual(tool_names({'tools': [{'type': 'web_search'}]}), ['type:web_search'])
        self.assertEqual(assess([{'tools': [{'type': 'web_search'}]}])['gate'], 'blocked')

    def test_nested_namespaces_remain_visible(self):
        request={'tools': [{'type': 'namespace', 'name': 'a', 'tools': [
            {'type': 'namespace', 'name': 'b', 'tools': [{'type': 'custom', 'name': 'exec'}]}]}]}
        self.assertEqual(tool_names(request), ['a.b.exec'])

    def test_duplicate_catalogues_are_deduplicated(self):
        request=advertised()
        request['tools']=request['input'][0]['tools']
        self.assertEqual(tool_names(request), ['collaboration.list_agents'])

    def test_denied_native_call_still_does_not_enable_provider(self):
        reply={'type': 'custom_tool_call_output', 'output': 'code-mode host is disabled'}
        result=assess([{'input': [reply]}])
        self.assertEqual(result['gate'], 'blocked')
        self.assertEqual(result['observed_tool_outputs'], [reply])
        self.assertFalse(result['provider_enabled'])

    def test_schema_success_is_not_an_authority_proof(self):
        request=advertised()
        request['input'].append({'type': 'message', 'role': 'assistant', 'content': '{"ok":true}'})
        self.assertEqual(assess([request])['gate'], 'blocked')

    def test_empty_trace_is_unverified_and_never_enabled(self):
        for trace in ([], [{'tools': [], 'input': []}]):
            result=assess(trace)
            self.assertEqual(result['gate'], 'unverified')
            self.assertFalse(result['provider_enabled'])
            self.assertEqual(result['real_cloud_calls'], 0)

    def test_instructions_are_not_a_tool_catalogue(self):
        request={'input': [{'type': 'message', 'content': 'No functions.exec or shell allowed'}]}
        self.assertEqual(tool_names(request), [])
        self.assertEqual(assess([request])['gate'], 'unverified')

    def test_only_actual_tool_output_items_count_as_tool_results(self):
        reply={'type': 'function_call_output', 'output': '{"agents":[]}'}
        request={'input': [reply, {'type': 'message', 'content': 'function_call_output'}]}
        self.assertEqual(outputs(request), [reply])


@unittest.skipUnless(os.environ.get('ANKARE_CODEX_BOUNDARY_LOCAL')=='1' and shutil.which('codex'),
                     'Opt-in installed CLI / localhost fixture; no cloud')
class InstalledCliBoundaryTests(unittest.TestCase):
    def probe(self, mode):
        evidence=os.environ.get('ANKARE_CODEX_BOUNDARY_EVIDENCE')
        with tempfile.TemporaryDirectory() as temporary:
            parent=Path(evidence).resolve() if evidence else Path(temporary)
            for scenario in ('list-agents', 'exec-canary'):
                with self.subTest(mode=mode, scenario=scenario):
                    root=parent/(mode+'-'+scenario)
                    result=run_case(root, mode, scenario)
                    self.assertEqual(result['process_exit_code'], 0)
                    self.assertEqual(result['fixture_requests'], 2)
                    self.assertFalse(result['provider_enabled'])
                    self.assertEqual(result['gate'], 'blocked')
                    self.assertTrue(result['canary_file_unchanged'])
                    self.assertIn('collaboration.list_agents',result['advertised_tools'])
                    self.assertIn('collaboration.spawn_agent',result['advertised_tools'])
                    observed=result['observed_tool_outputs']
                    self.assertEqual(len(observed), 1)
                    if scenario=='list-agents':
                        agents=json.loads(observed[0]['output'])['agents']
                        self.assertTrue(agents)
                        self.assertEqual(agents[0]['agent_name'], '/root')
                    else:
                        self.assertEqual(observed[0]['output'], 'code-mode host is disabled')
                        self.assertNotIn('ANKARE_BOUNDARY_CANARY',observed[0]['output'])
                    self.assertEqual(result['real_model_calls'], 0)
                    if mode=='app-server':
                        catalog=json.loads((root/'model-list.json').read_text())
                        self.assertTrue(catalog['data'])
                        self.assertIn('supportedReasoningEfforts',catalog['data'][0])

    def test_exec_native_surface_remains_blocked(self):
        self.probe('exec')

    def test_appserver_native_surface_remains_blocked(self):
        self.probe('app-server')


if __name__=='__main__':
    unittest.main()
