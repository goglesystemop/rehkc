"""Exercise the desktop's read-only projection against genuine SQLite journals."""
from contextlib import closing
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))

from rea_operations import fingerprint
from rea_orchestrator import EvidenceStore
from rea_reference_analysis import REPORT, SCHEMA
from rea_task_store import TaskStore, process_identity
from rehkc_reference_state import read_evidence, read_state


RUN_ID = '1' * 32
TARGET_SHA = '2' * 64


class ReferenceStateTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / 'state ? #.sqlite'
        self.target = Path(temporary.name) / 'target.exe'

    def create(self, *, complete=False, workflow=SCHEMA):
        store = EvidenceStore(self.path)
        try:
            journal = TaskStore(store)
            configuration = dict(registry={}, authority={}, configuration={'workflow': workflow})
            journal.create(RUN_ID, TARGET_SHA, dict(path=str(self.target), wall_seconds=3600,
                                                     configuration=configuration),
                           fingerprint(configuration), {})
            owner = process_identity()
            fence = journal.acquire(RUN_ID, owner)
            spec = dict(invocation={'idempotency_key': ''}, dependencies=[], resources=[],
                        operation={'max_attempts': 1})
            journal.add(RUN_ID, 'reference/ghidra', spec)
            self.assertTrue(journal.claim(RUN_ID, 'reference/ghidra', owner, fence))
            evidence = store.append(RUN_ID, TARGET_SHA, 'test', 'tool_result', {'source': 'fixture'})
            journal.finish(RUN_ID, 'reference/ghidra', owner, fence, 'finished', [evidence])
            if not complete:
                journal.add(RUN_ID, 'reference/frida', spec)
                self.assertTrue(journal.claim(RUN_ID, 'reference/frida', owner, fence))
                journal.interrupt(RUN_ID, owner, fence)
                journal.set_state(RUN_ID, 'paused', 'fixture interruption', owner, fence)
            else:
                report = dict(schema=SCHEMA, run_id=RUN_ID, target_sha256=TARGET_SHA, status='partial',
                              scope={'fixture': 'branch'}, evidence_refs={'ghidra': evidence}, failures=[])
                report['report_evidence'] = store.append(RUN_ID, TARGET_SHA, 'reference',
                                                         'reference_report', report, [evidence])
                journal.checkpoint(RUN_ID, REPORT, {'result': report}, owner, fence)
                journal.set_state(RUN_ID, 'completed', 'fixture finished', owner, fence)
            journal.release(RUN_ID, owner, fence)
            return evidence
        finally:
            store.close()

    def alter(self, query, parameters=()):
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute(query, parameters)

    def test_initial_missing_file_and_schema_return_none_without_creating_file(self):
        self.assertIsNone(read_state(self.path))
        self.assertFalse(self.path.exists())
        store = EvidenceStore(self.path)
        try:
            self.assertIsNone(read_state(self.path, with_report=True))
        finally:
            store.close()

    def test_stages_and_reports_are_read_without_mutating_database(self):
        ref = self.create(complete=True)
        before = self.path.read_bytes()
        state = read_state(self.path, with_report=True)
        self.assertEqual(state['run_id'], RUN_ID)
        self.assertEqual(state['state'], 'completed')
        self.assertEqual(state['target_sha256'], TARGET_SHA)
        self.assertEqual(state['target_path'], str(self.target))
        task = state['tasks']['reference/ghidra']
        self.assertEqual((task['state'], task['attempts']), ('completed', 1))
        self.assertIsNotNone(task['receipt'])
        self.assertEqual(state['report']['status'], 'partial')
        self.assertEqual(state['report']['evidence_refs'], {'ghidra': ref})
        self.assertIsNone(read_state(self.path)['report'])
        self.assertEqual(read_evidence(self.path, RUN_ID, ref)['payload'], {'source': 'fixture'})
        self.assertEqual(self.path.read_bytes(), before)

    def test_interruption_exposes_uncertain_stage_and_completed_receipt(self):
        self.create()
        state = read_state(self.path, with_report=True)
        self.assertEqual(state['state'], 'paused')
        self.assertEqual(state['tasks']['reference/ghidra']['state'], 'completed')
        frida = state['tasks']['reference/frida']
        self.assertEqual((frida['state'], frida['attempts'], frida['receipt']), ('unknown', 1, None))
        self.assertIn('stopped', frida['error'])
        self.assertIsNone(state['report'])

    def test_busy_database_is_temporarily_unavailable(self):
        self.create()
        with closing(sqlite3.connect(self.path)) as writer:
            writer.execute('BEGIN EXCLUSIVE')
            self.assertIsNone(read_state(self.path))
        self.assertEqual(read_state(self.path)['run_id'], RUN_ID)

    def test_report_and_direct_evidence_reject_payload_tampering(self):
        ref = self.create(complete=True)
        self.alter("UPDATE evidence SET payload='{}' WHERE id=?", (ref,))
        with self.assertRaisesRegex(ValueError, 'hash'):
            read_evidence(self.path, RUN_ID, ref)
        with self.assertRaisesRegex(ValueError, 'hash'):
            read_state(self.path, with_report=True)

    def test_report_rejects_checkpoint_and_link_tampering(self):
        self.create(complete=True)
        self.alter("UPDATE evidence SET parents='[]' WHERE kind='reference_report'")
        with self.assertRaisesRegex(ValueError, 'inconsistent'):
            read_state(self.path, with_report=True)
        self.alter("UPDATE durable_checkpoints SET digest='bad' WHERE key=?", (REPORT,))
        with self.assertRaisesRegex(ValueError, 'integrity'):
            read_state(self.path, with_report=True)

    def test_foreign_run_and_invalid_evidence_ids_are_refused(self):
        ref = self.create(complete=True)
        with self.assertRaises(ValueError):
            read_evidence(self.path, '3' * 32, ref)
        for invalid in (True, 0, -1, 2**63):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                read_evidence(self.path, RUN_ID, invalid)

    def test_other_workflow_and_corrupt_file_are_refused(self):
        self.create(workflow='unrelated-analysis')
        with self.assertRaisesRegex(ValueError, 'not a reference'):
            read_state(self.path)
        self.path.write_bytes(b'This file is not SQLite.')
        with self.assertRaises(ValueError):
            read_state(self.path)


if __name__ == '__main__':
    unittest.main()
