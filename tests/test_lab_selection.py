"""Selected remote LAB acceptance with scripted models and authenticated fixture RPC."""
from contextlib import closing, contextmanager
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

os.environ['QT_QPA_PLATFORM'] = 'offscreen'
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
from PyQt5.QtWidgets import QApplication

from rea_durable_analysis import configuration_for, local_authority, registry_for
from rea_lab_protocol import LabTransport
from rea_lab_selection import ProfileCatalog, enrollment, inspect, static_tools
from rea_lab_store import LabStore
from rea_lab_worker import LabService, serve
from rea_llm_orchestration import LlmAnalysis
from rea_model_adapter import LocalModelAdapter, object_schema
from rea_operations import Invocation, Operation, OperationRegistry
from rea_orchestrator import EvidenceStore
from rea_run_coordinator import RunCoordinator
from rea_task_contract import TaskContract
from rea_task_store import RecoveryRequired
from rehkc_goal_ui import GoalDialog
from rehkc_lab_ui import LabDialog


TARGET = b'\x7fELF inert data for the selected-LAB fixture'
ACTION = dict(operation='ghidra_decompile', procedure='read_example')


def write_private(path, document):
    path.write_text(json.dumps(document))
    path.chmod(0o600)
    return path


class SelectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='rea-lab-selection-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.target = self.root / 'input.elf'
        self.target.write_bytes(TARGET)
        self.sha = hashlib.sha256(TARGET).hexdigest()
        self.catalog = ProfileCatalog(self.root / 'catalog')

    def profile(self, filename, worker_id, *, url='https://lab.example.invalid/rpc'):
        return write_private(self.root / filename, dict(endpoint=url, expected_worker_id=worker_id,
                                                        token_file=str(self.root / 'key'), client_id='test'))

    def test_register_two_labs_and_never_accept_local_fallback(self):
        linux = self.profile('linux.json', '1' * 32)
        windows = self.profile('windows.json', '2' * 32)
        self.catalog.add(linux, 'Linux')
        self.catalog.add(windows, 'Windows')
        self.assertEqual([row['label'] for row in self.catalog.entries()], ['Linux', 'Windows'])
        with self.assertRaises(ValueError):
            self.catalog.add(linux, 'Duplicate')
        unix = self.profile('local.json', '1' * 32, url='unix:/tmp/worker.sock')
        with self.assertRaisesRegex(ValueError, 'authenticated HTTPS'):
            self.catalog.add(unix, 'Local')

    def test_edited_enrollment_refused_before_transport(self):
        path = self.profile('worker.json', '1' * 32)
        first = self.catalog.add(path, 'First')
        self.profile('worker.json', '2' * 32)
        with patch('rea_lab_selection.LabTools') as transport:
            with self.assertRaisesRegex(RecoveryRequired, 'enrollment changed'):
                inspect(path, first['sha256'])
            transport.assert_not_called()

    @contextmanager
    def worker(self):
        key = self.root / 'key'
        key.write_text('a' * 64)
        key.chmod(0o600)
        registry = OperationRegistry()
        calls = []

        def decompile(ctx, args):
            calls.append(args['procedure'])
            result = dict(engine='ghidra', operation='ghidra_decompile', address='0x10',
                          database={}, validation={}, provenance={'target_sha256': ctx.master.digest},
                          result={'text': 'return 1;'})
            ref = ctx.publish('static_provider_observation', result)
            return dict(result, evidence_ref=ref)

        registry.register(Operation('analysis.ghidra_decompile', '1',
            object_schema({'procedure': {'type': 'string'}}), decompile, effect='temporary',
            discover=lambda *_: {'ready': True}))
        registry.register(Operation('analysis.non_static_fixture', '1', object_schema({}), None,
                                    discover=lambda *_: {'ready': False}))
        with closing(LabStore(self.root / 'worker')) as store:
            service = LabService(store, registry, {self.sha: self.target},
                {'test': dict(token_file=str(key), realm='test', targets=[self.sha],
                              operations=['analysis.ghidra_decompile'])})
            socket = 'unix:' + str(self.root / 'rpc.sock')
            server, cleanup = serve(service, socket)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            profile = self.profile('worker.json', store.worker_id)
            def local_test_wire(**data):
                self.assertEqual(data['endpoint'], 'https://lab.example.invalid/rpc')
                return LabTransport(**dict(data, endpoint=socket))
            try:
                with patch('rea_lab_client.LabTransport', side_effect=local_test_wire):
                    yield profile, service, calls
            finally:
                server.shutdown()
                server.server_close()
                thread.join()
                cleanup()
                service.close()

    def test_model_workflow_uses_selected_rpc_and_imports_receipt_once(self):
        with self.worker() as (profile, service, calls):
            entry = self.catalog.add(profile, 'Fixture')
            observed = inspect(profile, entry['sha256'])
            self.assertTrue(observed.pop('ready'))
            self.assertEqual(observed['worker']['machine_id'], service.store.machine_id)
            requests = []

            def decision(messages, schema, **_):
                body = json.loads(messages[-1]['content'])
                requests.append(body)
                refs = [e['id'] for e in body['evidence']]
                self.assertEqual(body['lab_context']['worker_id'], service.store.worker_id)
                self.assertEqual(body['lab_context']['operations'], ['analysis.ghidra_decompile'])
                self.assertEqual(schema['properties']['claims']['maxItems'], 0)
                actions = [ACTION] if body['role'] in ('planner', 'analyst') else []
                return dict(value=dict(rationale='Typed LAB fixture observation',
                    hypotheses=[], evidence_refs=refs, actions=actions, assessment='insufficient'),
                    model='fixture', transport={'provider': 'fixture'}, usage={})

            evidence = EvidenceStore(self.root / 'test.sqlite')
            self.addCleanup(evidence.close)
            good_binding = observed
            bad_binding = dict(observed, worker=dict(observed['worker'], machine_id='0' * 32))
            with self.assertRaisesRegex(RecoveryRequired, 'capability identity changed'):
                static_tools(profile, bad_binding, self.sha)
            run = None
            contract=TaskContract.create(self.sha,required_engine='ghidra').document
            for provider in ('lmstudio', 'ollama'):
                # Both model interfaces can pass the same typed action through the LAB. On replay,
                # the original model identity is pinned and the provider cannot be silently replaced.
                lab = static_tools(profile, good_binding, self.sha)
                model = LocalModelAdapter(provider, 'http://127.0.0.1:1234', 'fixture', context=16384)
                registry = registry_for(lab, model)
                self.assertIn('analysis.ghidra_decompile', registry.operations)
                self.assertNotIn('analysis.non_static_fixture', registry.operations)
                config = dict(configuration_for(lab, model, 'Inspect read_example',task_contract=contract), lab_selection=good_binding,
                              review_order='analysis_before_critic')
                authority = local_authority(registry, service.store.machine_id)
                invocation = Invocation('analysis.ghidra_decompile', {'procedure': 'read_example'})
                self.assertFalse(authority.permits(invocation, registry.resolve(invocation)))
                coordinator = RunCoordinator(self.target, evidence, registry, authority,
                                             configuration=config, budgets={'tokens': 1048576})
                try:
                    with patch.object(model, 'complete', side_effect=decision):
                        result = LlmAnalysis(coordinator.master, model, lab, 'Inspect read_example',
                                             rounds=1, ordered_review=True,task_contract=contract).run()
                    self.assertEqual(result['status'], 'partial', result.get('reason'))
                    self.assertEqual(len(evidence.read(coordinator.run_id, self.sha, 'lab_completion_receipt')), 1)
                    self.assertTrue(result['task_contract']['coverage']['satisfied'])
                    self.assertFalse(evidence.read(coordinator.run_id, self.sha, 'header_observation'))
                    coordinator.close(completed=True)
                    run = coordinator.run_id
                finally:
                    coordinator.close()
                    lab.close()
            self.assertEqual(calls, ['read_example', 'read_example'])
            self.assertIn('critic', {body['role'] for body in requests})
            resumed_lab = static_tools(profile, good_binding, self.sha)
            registry = registry_for(resumed_lab, model)
            resumed = RunCoordinator(self.target, evidence, registry, local_authority(registry, service.store.machine_id),
                                     configuration=config, run_id=run, budgets={'tokens': 1048576})
            try:
                with patch.object(model, 'complete', side_effect=AssertionError('repeat inference')):
                    again = LlmAnalysis(resumed.master, model, resumed_lab, 'Inspect read_example',
                                        rounds=1, ordered_review=True,task_contract=contract).run()
                self.assertEqual(again, result)
                self.assertEqual(calls, ['read_example', 'read_example'])
            finally:
                resumed.close()
                resumed_lab.close()

    def test_goal_dialog_pins_selection_and_passes_no_local_engine(self):
        p = self.profile('worker.json', '1' * 32)
        selection = dict(profile=str(p), binding=dict(lab_id='1' * 32, worker={'os': 'Windows'},
                                                      enrollment_sha256=enrollment(p)[2]))
        dialog = GoalDialog(target=str(self.target))
        self.addCleanup(dialog.close)
        dialog.model.setText('fixture')
        dialog.goal_edit.setText('Inspect fixture')
        dialog._set_lab(selection)
        self.assertFalse(dialog.browse_engine.isEnabled())
        with patch.dict(os.environ, REHKC_DATA_DIR=str(self.root / 'data')):
            with patch.object(dialog, '_command', side_effect=ValueError('captured before launch')) as command:
                dialog.start()
        self.assertTrue(command.called, dialog.status_label.text())
        args = command.call_args.args[0]
        self.assertIn('--lab-config', args)
        self.assertIn('--lab-binding', args)
        self.assertNotIn('--engine', args)
        self.assertEqual(dialog.record['lab_selection'], selection)
        self.assertFalse(dialog.lab_choose.isEnabled())
        record = dialog.job_dir / 'run.json'
        dialog.open_record(record)
        self.assertEqual(dialog.lab_selection, selection)

    def test_saved_labs_display_without_network(self):
        self.catalog.add(self.profile('one.json', '1' * 32), 'First')
        self.catalog.add(self.profile('two.json', '2' * 32), 'Second')
        dialog = LabDialog(catalog=self.catalog, choose=True)
        self.addCleanup(dialog.close)
        self.assertEqual(dialog.profiles.count(), 2)
        self.assertIn('sınanmadı', dialog.status.text())
        self.assertFalse(dialog.use_button.isEnabled())

    def test_lab_dialog_renders_separate_worker_and_all_five_ida_states(self):
        from PyQt5.QtCore import QProcess
        entry = self.catalog.add(self.profile('win.json', '1' * 32), 'VM 116')
        dialog = LabDialog(catalog=self.catalog, choose=True)
        self.addCleanup(dialog.close)
        dialog.ida_path = str(self.root / 'ida-profile.json')
        base = dict(lab_id='1' * 32, enrollment_sha256=entry['sha256'], ready=True,
                    worker=dict(worker_id='2' * 32, machine_id='3' * 32, manifest_sha256='4' * 64,
                                os='Windows', architecture='AMD64', operations=['lab.file.sha256'],
                                operations_sha256='5' * 64))
        prof = dict(schema='rea.lab-ida-profile/1', lab_id='1' * 32, enrollment_sha256=entry['sha256'],
                    endpoint='http://127.0.0.1:18737/mcp', unit='rea-ida.service', remote_port=8737,
                    operations=['analysis.ida_pseudocode'],
                    targets={self.sha: dict(database=r'C:\iso\a.i64', input_path=r'C:\src\a.exe', isolated_copy=False)})

        def deliver(payload):
            with patch.object(dialog.probe, 'readAllStandardOutput', return_value=json.dumps(payload).encode()), \
                 patch.object(dialog.probe, 'readAllStandardError', return_value=b''):
                dialog._finished(0, QProcess.NormalExit)

        # 1. Tunnel unverified
        deliver(dict(base, ida_state='tunnel_unverified', ida_error='PID uyuşmuyor'))
        self.assertIn('SSH tüneli doğrulanamadı', dialog.ida_status.text())
        self.assertFalse(dialog.use_button.isEnabled())
        # 2. MCP unreachable with observed closed session vs unknown session
        deliver(dict(base, ida_state='mcp_unreachable', ida_error='offline',
                     ida_session=dict(state='closed', observed=True, active=False)))
        self.assertIn('MCP yanıt vermiyor', dialog.ida_status.text())
        self.assertIn('Windows kullanıcı oturumu kapalı', dialog.ida_status.text())
        self.assertFalse(dialog.use_button.isEnabled())
        deliver(dict(base, ida_state='mcp_unreachable', ida_error='offline',
                     ida_session=dict(state='unknown', observed=False, active=None)))
        self.assertNotIn('Windows kullanıcı oturumu kapalı', dialog.ida_status.text())
        self.assertIn('unknown', dialog.ida_status.text())
        # 2b. Unverified identity (quarantine/lease contention) -> never guessed ready, disabled
        deliver(dict(base, ida=dict(state='identity_unverified', server={'name': 'ida', 'version': '20261028.0.3'},
                                    route={'unit': 'rea-ida.service', 'forward': '127.0.0.1:18737:127.0.0.1:8737'},
                                    open_databases=[{'instance_id': 'inst1', 'path': r'C:\iso\a.i64', 'status': 'current'}],
                                    profile=prof,
                                    targets={self.sha: dict(database=r'C:\iso\a.i64', input_path=r'C:\src\a.exe',
                                                            isolated_copy=False, open=True, instance_id='inst1',
                                                            verified=False, identity_mismatch=False,
                                                            verification_blocked=True, reason='quarantine')})))
        self.assertIn('doğrulanamadı', dialog.ida_status.text())
        self.assertNotIn('IDA hazır', dialog.ida_status.text())
        self.assertFalse(dialog.use_button.isEnabled())
        # 3. No open IDB without isolated copy -> disabled
        deliver(dict(base, ida=dict(state='no_open_idb', server={'name': 'ida', 'version': '20261028.0.3'},
                                    route={'unit': 'rea-ida.service', 'forward': '127.0.0.1:18737:127.0.0.1:8737'},
                                    open_databases=[], profile=prof,
                                    targets={self.sha: dict(database=r'C:\iso\a.i64', input_path=r'C:\src\a.exe',
                                                            isolated_copy=False, open=False, instance_id=None,
                                                            verified=False, identity_mismatch=False, reason=None)})))
        self.assertIn('Uygun açık IDB bulunamadı', dialog.ida_status.text())
        self.assertFalse(dialog.use_button.isEnabled())
        # 4. Identity mismatch -> disabled
        deliver(dict(base, ida=dict(state='identity_mismatch', server={'name': 'ida', 'version': '20261028.0.3'},
                                    route={'unit': 'rea-ida.service', 'forward': '127.0.0.1:18737:127.0.0.1:8737'},
                                    open_databases=[{'instance_id': 'inst1', 'path': r'C:\iso\a.i64', 'status': 'current'}],
                                    profile=prof,
                                    targets={self.sha: dict(database=r'C:\iso\a.i64', input_path=r'C:\src\a.exe',
                                                            isolated_copy=False, open=True, instance_id='inst1',
                                                            verified=False, identity_mismatch=True, reason='SHA256 uyuşmuyor')})))
        self.assertIn('Hedef veya instance kimliği uyuşmuyor', dialog.ida_status.text())
        self.assertFalse(dialog.use_button.isEnabled())
        # 5. Ready -> enabled and displays open IDB list separately from Worker hash op
        deliver(dict(base, ida=dict(state='ready', server={'name': 'ida', 'version': '20261028.0.3'},
                                    route={'unit': 'rea-ida.service', 'forward': '127.0.0.1:18737:127.0.0.1:8737'},
                                    open_databases=[{'instance_id': 'inst1', 'path': r'C:\iso\a.i64', 'status': 'current'}],
                                    profile=prof,
                                    targets={self.sha: dict(database=r'C:\iso\a.i64', input_path=r'C:\src\a.exe',
                                                            isolated_copy=False, open=True, instance_id='inst1',
                                                            verified=True, identity_mismatch=False, reason=None)})))
        self.assertIn('IDA hazır', dialog.ida_status.text())
        self.assertTrue(dialog.use_button.isEnabled())
        self.assertEqual(dialog.ida, prof)
        inv_text = dialog.inventory.toPlainText()
        self.assertIn('lab.file.sha256', inv_text)
        self.assertIn('IDA MCP', inv_text)
        self.assertIn('inst1', inv_text)
        self.assertIn('Doğrulandı', inv_text)

    def test_worker_with_only_hash_op_refuses_static_tools_without_ida(self):
        with self.worker() as (profile, service, calls):
            # Simulate a permanent hash-only worker capability manifest
            entry = self.catalog.add(profile, 'HashOnly')
            observed = inspect(profile, entry['sha256'])
            observed.pop('ready')
            with patch('rea_lab_selection.LabTools') as lt:
                inst = lt.return_value
                inst.capabilities = dict(protocol='rea.lab/1', worker_id=observed['worker']['worker_id'],
                    machine_id=observed['worker']['machine_id'], manifest_sha256=observed['worker']['manifest_sha256'],
                    inventory={'os': 'Windows', 'architecture': 'AMD64'},
                    operations={'lab.file.sha256': {}}, readiness={'ready': True, 'draining': False})
                inst.input_scope = None
                hash_binding = dict(observed, worker=dict(observed['worker'], os='Windows', architecture='AMD64',
                    operations=['lab.file.sha256'], operations_sha256=observed['worker']['operations_sha256']))
                from rea_operations import fingerprint
                hash_binding['worker']['operations_sha256'] = fingerprint({'lab.file.sha256': {}})
                with self.assertRaisesRegex(RecoveryRequired, 'no supported static analysis operation'):
                    static_tools(profile, hash_binding, self.sha)
                inst.close.assert_called_once()


if __name__ == '__main__':
    unittest.main()
