"""Reference workflow regressions with real SQLite and simulated tool adapters."""
import hashlib
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))

from hybrid_resume_proof import snapshot
from rea_debug_analysis import CORRELATION, DebugTools
from rea_debug_behavior import BehaviorTools
from rea_durable_analysis import local_authority, registry_for
from rea_lab_frida import KIND as FRIDA_KIND, OPERATION as FRIDA
from rea_lab_worker import operation_id
from rea_model_adapter import object_schema
from rea_operations import Invocation, Operation, fingerprint
from rea_orchestrator import Context, EvidenceStore
from rea_reference_analysis import configuration_for_reference, run_reference, select_tools
from rea_run_coordinator import RunCoordinator, local_discovery
from rea_semantic import STATIC
from rea_task_store import RecoveryRequired
from rea_x64dbg import ENTRY, FIXTURE_SHA256, JCC, KIND as DEBUG_KIND, OPERATION as DEBUG, SCOPE, expected
from rea_x64dbg_advanced import OPERATION as ADVANCED, SHA256 as ADVANCED_SHA256
from test_windows_x64dbg import case


def lab_capabilities(digest, *operations):
    return dict(providers=dict(target_sha256=digest, input_scope=SCOPE),
                operations={'analysis.' + name: {} for name in operations})


class SimulatedLab:
    """Native-shaped test data, with an optional interruption after remote completion."""

    def __init__(self, digest, *, pause=False, failure=False, conflict=False):
        self.capabilities = lab_capabilities(digest, FRIDA, DEBUG)
        self.worker_identity = dict(worker_id='1' * 32, machine_id='2' * 32, manifest_sha256='3' * 64)
        self.dispatches = []
        self.outcomes = {}
        self.pause = pause
        self.failure = failure
        self.conflict = conflict

    def register_durable_operations(self, registry):
        for name in (FRIDA, DEBUG):
            registry.register(Operation('analysis.' + name, '1', object_schema({}), None,
                                        effect='instrumentation', resource=name,
                                        discover=local_discovery, recover=self.recover))

    def document(self, master, task, invocation):
        worker = self.worker_identity['worker_id']
        return dict(operation_id=operation_id(worker, master.run_id, task, invocation.operation,
                                             master.digest, invocation.parameters),
                    run_id=master.run_id, task_id=task, target_sha256=master.digest,
                    operation=invocation.operation, parameters=invocation.parameters,
                    manifest_sha256=self.worker_identity['manifest_sha256'],
                    machine_id=self.worker_identity['machine_id'])

    def execute(self, ctx, action):
        name = action['operation']
        self.dispatches.append(name)
        if name == FRIDA:
            events = [dict(data=dict(a=a, b=b, result=expected(a, b))) for a, b in ((1, 4), (7, 3))]
            if self.conflict:
                events[0]['data']['result'] = 7
            result = dict(engine='frida', target_sha256=ctx.master.digest, target={'pid': 2},
                          hook=dict(rva=ENTRY, address='0x150001000', base='0x150000000'), trace=dict(events=events))
        else:
            result = dict(engine='x64dbg', target_sha256=ctx.master.digest, module=dict(base=0x140000000),
                          cases=[case(1, 4), case(7, 3)], debugger=dict(identity={'pid': 3}),
                          target=dict(identity={'pid': 4}))
        self.outcomes[ctx.operation_identity['task']] = result
        if name == DEBUG and self.pause:
            raise RecoveryRequired('simulated Control cut after the remote receipt')
        return result

    def record_result(self, ctx, action, result, parent, source_refs):
        name = action['operation']
        task = ctx.operation_identity['task']
        receipt = self.document(ctx.master, task, Invocation('analysis.' + name))
        receipt.update(worker_id=self.worker_identity['worker_id'], worker_session='fixture-session',
                       state='failed' if name == FRIDA and self.failure else 'completed')
        refs = [parent, *source_refs]
        source = ctx.publish('lab_completion_receipt', dict(receipt=receipt, receipt_sha256=fingerprint(receipt),
                            transport='simulated-test-double'), refs)
        if receipt['state'] == 'failed':
            ctx.publish('tool_failure', dict(action=action, reason='simulated Frida failure', lab_receipt=source),
                        [source, *refs])
            return {'ok': False}
        identity = dict(run=ctx.master.run_id, task=task, operation_id=receipt['operation_id'],
                        worker_session=receipt['worker_session'])
        provenance = dict(target_sha256=ctx.master.digest, operation_identity=identity)
        observed = ctx.publish(FRIDA_KIND if name == FRIDA else DEBUG_KIND,
                               dict(result=result, provenance=provenance), [source, *refs])
        ctx.publish('tool_result', dict(action=action, result=result, status='observed', limitations=[]),
                    [source, observed, *refs])
        return result

    def recover(self, master, invocation, row):
        result = self.outcomes.get(row['id'])
        if result is None:
            return dict(state='wait', reason='no simulated native receipt')

        def importer():
            ctx = Context(master, row['id'])
            ctx.operation_identity = {'task': row['id']}
            before = {event['id'] for event in ctx.evidence()}
            action = {'operation': invocation.operation.removeprefix('analysis.')}
            self.record_result(ctx, action, result, invocation.evidence_refs[0], invocation.evidence_refs[1:])
            refs = [event['id'] for event in ctx.evidence() if event['id'] not in before]
            # Match the normal LabTools recovery contract. A recovered native
            # observation can be present while the task's saved result is None.
            return None, refs, 'simulated receipt imported without dispatch'

        return dict(state='import', importer=importer)


class SimulatedTools(DebugTools):
    def __init__(self, lab):
        self.lab = lab
        self.worker_identity = lab.worker_identity
        self.capabilities = dict(operations={'analysis.' + name: {} for name in (STATIC, FRIDA, DEBUG)})
        self.hybrid_identity = dict(worker=lab.worker_identity, scope=SCOPE, ghidra='simulated-ghidra')

    def execute(self, ctx, action):
        if action['operation'] != STATIC:
            return self.lab.execute(ctx, action)
        self.lab.dispatches.append(STATIC)
        static = dict(engine='ghidra', target_sha256=ctx.master.digest, run_id=ctx.master.run_id,
                      entry_va=0x140000000 + ENTRY, image_base=0x140000000, rva=ENTRY,
                      export=dict(entry_bytes='83f9077c068d044901d0c38d044929d0c3'),
                      assembly=f'{0x140000000 + JCC:#x}: JL 0x14000100b', session={'mcp_pid': 1})
        return dict(static, result_sha256=fingerprint(static))


class ReferenceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.target = root / 'inert-fixture'
        self.target.write_bytes(b'Simulated engine test input, never executed')
        self.digest = hashlib.sha256(self.target.read_bytes()).hexdigest()
        self.state = root / 'evidence.sqlite'

    def analyze(self, lab, run_id=None, *, interrupt=False, supplied_tools=None):
        tools = SimulatedTools(lab)
        store = EvidenceStore(self.state)
        registry = registry_for(tools)
        try:
            with patch('rea_reference_analysis.BRANCH_SHA256', self.digest), \
                 patch('rea_debug_analysis.FIXTURE_SHA256', self.digest):
                with RunCoordinator(self.target, store, registry, local_authority(registry),
                                    configuration=configuration_for_reference(tools),
                                    run_id=run_id, window_seconds=20) as run:
                    if interrupt:
                        with self.assertRaises(RecoveryRequired):
                            run_reference(run, tools)
                        run.close(completed=False)
                        self.assertEqual(run.journal.tasks(run.run_id)['reference/x64dbg']['state'], 'unknown')
                        return run.run_id
                    return run_reference(run, supplied_tools or tools)
        finally:
            store.close()

    def test_known_target_selects_only_its_enrolled_profile(self):
        for digest, operation, expected_tools in ((FIXTURE_SHA256, DEBUG, DebugTools),
                                                 (ADVANCED_SHA256, ADVANCED, BehaviorTools)):
            lab = SimpleNamespace(capabilities=lab_capabilities(digest, FRIDA, operation), input_scope=SCOPE)
            with self.subTest(digest=digest), patch.object(expected_tools, '__init__', return_value=None):
                self.assertIsInstance(select_tools(digest, 'unused-test-engine', lab), expected_tools)

    def test_unknown_target_mismatch_and_missing_capability_refused(self):
        for target, profile, operations in (('0' * 64, '0' * 64, (FRIDA, DEBUG)),
                                            (FIXTURE_SHA256, ADVANCED_SHA256, (FRIDA, ADVANCED)),
                                            (FIXTURE_SHA256, FIXTURE_SHA256, (DEBUG,))):
            lab = SimpleNamespace(capabilities=lab_capabilities(profile, *operations), input_scope=SCOPE)
            with self.subTest(target=target, profile=profile, operations=operations), \
                 self.assertRaises((ValueError, PermissionError, RecoveryRequired)):
                select_tools(target, 'unused-test-engine', lab)

    def test_completed_replay_preserves_report_evidence_and_attempts(self):
        lab = SimulatedLab(self.digest)
        report = self.analyze(lab)
        self.assertEqual(report['schema'], 'rea.reference-analysis/1')
        self.assertEqual(report['status'], 'verified')
        self.assertEqual(report['target_sha256'], self.digest)
        self.assertTrue({'ghidra', 'frida', 'x64dbg', 'correlation', 'negative_control',
                         'frida_receipt', 'x64dbg_receipt'} <= report['evidence_refs'].keys())
        run_id = report['run_id']
        before = snapshot(self.state, run_id)
        for _ in range(2):
            self.assertEqual(self.analyze(lab, run_id), report)
            self.assertEqual(snapshot(self.state, run_id), before)
        self.assertEqual(lab.dispatches, [STATIC, FRIDA, DEBUG])

    def test_replay_refuses_missing_report_evidence(self):
        lab = SimulatedLab(self.digest)
        report = self.analyze(lab)
        store = EvidenceStore(self.state)
        try:
            store.db.execute('DELETE FROM evidence WHERE id=?', (report['report_evidence'],))
            store.db.commit()
        finally:
            store.close()
        with self.assertRaisesRegex(RecoveryRequired, 'Reference report or linked evidence'):
            self.analyze(lab, report['run_id'])
        self.assertEqual(lab.dispatches, [STATIC, FRIDA, DEBUG])

    def test_same_target_on_other_worker_cannot_use_pinned_run(self):
        pinned = SimulatedLab(self.digest)
        different = SimulatedLab(self.digest)
        different.worker_identity['worker_id'] = '4' * 32
        with self.assertRaisesRegex(RecoveryRequired, 'configuration differs'):
            self.analyze(pinned, supplied_tools=SimulatedTools(different))
        self.assertEqual(pinned.dispatches, [])
        self.assertEqual(different.dispatches, [])

    def test_interrupted_native_step_imports_receipt_without_dispatch(self):
        lab = SimulatedLab(self.digest, pause=True)
        run_id = self.analyze(lab, interrupt=True)
        self.assertEqual(self.analyze(lab, run_id)['status'], 'verified')
        before = snapshot(self.state, run_id)
        self.assertEqual(before['tables']['durable_attempts']['count'], 4)
        self.assertEqual(self.analyze(lab, run_id)['status'], 'verified')
        self.assertEqual(snapshot(self.state, run_id), before)
        self.assertEqual(lab.dispatches, [STATIC, FRIDA, DEBUG])

    def test_missing_observation_is_partial_even_with_finished_task(self):
        lab = SimulatedLab(self.digest, failure=True)
        report = self.analyze(lab)
        self.assertEqual(report['status'], 'partial')
        self.assertEqual(set(report['evidence_refs']), {'ghidra', 'x64dbg', 'x64dbg_receipt'})
        failure, = report['failures']
        self.assertEqual(failure['operation'], FRIDA)
        self.assertEqual(failure['reason'], 'simulated Frida failure')
        store = EvidenceStore(self.state)
        try:
            persisted, = store.read(report['run_id'], self.digest, 'tool_failure')
            self.assertEqual(failure['evidence_ref'], persisted['id'])
        finally:
            store.close()
        self.assertEqual(self.analyze(lab, report['run_id']), report)
        self.assertEqual(lab.dispatches, [STATIC, FRIDA, DEBUG])

    def test_disagreeing_engines_are_conflict_not_verified(self):
        report = self.analyze(SimulatedLab(self.digest, conflict=True))
        self.assertEqual(report['status'], 'conflict')
        store = EvidenceStore(self.state)
        try:
            correlation, = store.read(report['run_id'], self.digest, CORRELATION)
            self.assertEqual(correlation['id'], report['evidence_refs']['correlation'])
            self.assertIn('Frida and x64dbg return values disagree', correlation['payload']['conflicts'])
        finally:
            store.close()


if __name__ == '__main__':
    unittest.main()
