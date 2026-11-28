"""Real threads, real evidence database, benign bytes only. No target execution."""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
from rea_orchestrator import (AnalysisStopped, CapabilityUnavailable, Context, EvidenceStore,
                              MasterOrchestrator, Task, select_model_route)
from rea_orchestration import analyze, validation_agent


class OrchestrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.target = self.root / 'known.elf'
        self.target.write_bytes(b'\x7fELF' + b'\0'*60 + b'known benign sample\0')
        self.store = EvidenceStore(self.root / 'evidence.sqlite')

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def master(self, **kwargs):
        return MasterOrchestrator(self.target, self.store, **kwargs)

    def test_real_parallel_agents_exchange_persistent_evidence(self):
        barrier = threading.Barrier(2)
        def specialist(name, peer):
            def work(ctx):
                own = ctx.publish(name, {'observation': name})
                barrier.wait(timeout=2)
                other = ctx.await_evidence(peer)[0]
                ctx.publish('combined', {'peer': other['agent']}, [own, other['id']])
            return work
        m = self.master()
        report = m.run([Task('headers', specialist('format', 'strings')),
                        Task('strings', specialist('strings', 'format'))])
        self.assertEqual(report['status'], 'completed')
        starts = [e for e in report['evidence'] if e['kind'] == 'task_started']
        ends = [e for e in report['evidence'] if e['kind'] == 'task_completed']
        self.assertEqual(len({e['thread_id'] for e in starts}), 2)
        self.assertLess(max(e['timestamp_ns'] for e in starts), min(e['timestamp_ns'] for e in ends))
        self.assertEqual(len([e for e in report['evidence'] if e['kind'] == 'combined']), 2)
        reopened = EvidenceStore(self.root / 'evidence.sqlite')
        try:
            self.assertEqual(reopened.read(m.run_id, m.digest), report['evidence'])
        finally:
            reopened.close()

    def test_actual_static_specialists_and_independent_validator(self):
        with patch('subprocess.Popen', side_effect=AssertionError('No subprocess permitted')):
            r = analyze(self.target, self.root / 'actual.sqlite')
        self.assertEqual(r['status'], 'completed')
        kinds = {e['kind'] for e in r['evidence']}
        self.assertTrue({'header_synthesis', 'string_synthesis', 'validation'} <= kinds)
        validation = next(e['payload'] for e in r['evidence'] if e['kind'] == 'validation')
        self.assertEqual(validation['status'], 'verified_within_scope')
        self.assertEqual(validation['failures'], [])
        starts = [e for e in r['evidence'] if e['kind'] == 'task_started' and e['agent'] != 'validator']
        ends = [e for e in r['evidence'] if e['kind'] == 'task_completed' and e['agent'] != 'validator']
        self.assertEqual(len({e['thread_id'] for e in starts}), 2)
        self.assertLess(max(e['timestamp_ns'] for e in starts), min(e['timestamp_ns'] for e in ends))

    def test_malformed_pe_recovers_to_explicitly_partial_bytes(self):
        from test_staged_analysis import pe_fixture
        pe_fixture(self.target)
        raw = bytearray(self.target.read_bytes())
        raw[0x86:0x88] = b'\x00\x00'  # invalid section count
        self.target.write_bytes(raw)
        r = analyze(self.target, self.root/'malformed.sqlite')
        self.assertEqual(r['status'], 'partial')
        self.assertTrue(any(e['kind']=='strategy_change' for e in r['evidence']))
        final = next(e['payload'] for e in r['evidence'] if e['kind']=='analysis_finished')
        self.assertEqual(final['status'], 'partial')

    def test_validator_rejects_fabricated_string(self):
        def header(ctx):
            ctx.publish('header_observation', {'format':'ELF', 'bytes':self.target.stat().st_size})
        def strings(ctx):
            ctx.publish('string_observation', {'strings':[{'offset':64, 'encoding':'8-bit / UTF-8', 'text':'fabricated'}]})
        r = self.master().run([Task('h',header), Task('s',strings), Task('v',validation_agent, ('h','s'))])
        self.assertEqual(r['status'], 'partial')
        self.assertEqual(r['tasks']['v'], 'failed')
        self.assertEqual(next(e['payload']['status'] for e in r['evidence'] if e['kind']=='validation'), 'conflict')

    def test_alternative_strategy_runs_once_and_records_reason(self):
        calls = []
        def unavailable(ctx):
            calls.append('primary')
            raise CapabilityUnavailable('fixture capability absent')
        def fallback(ctx):
            calls.append('alternative')
            ctx.publish('observation', {'partial':True})
        r = self.master().run([Task('a', unavailable, alternative=fallback)])
        self.assertEqual(calls, ['primary', 'alternative'])
        self.assertEqual(r['status'], 'completed')
        self.assertEqual(len([e for e in r['evidence'] if e['kind']=='strategy_change']), 1)

    def test_alternative_failure_does_not_loop(self):
        def unavailable(ctx):
            raise CapabilityUnavailable('absent')
        r = self.master().run([Task('a', unavailable, alternative=unavailable)])
        self.assertEqual(r['tasks']['a'], 'failed')
        self.assertEqual(len([e for e in r['evidence'] if e['kind']=='strategy_change']), 1)

    def test_failure_blocks_dependents_but_independent_work_finishes(self):
        def broken(ctx):
            raise ValueError('fixture malformed')
        r = self.master().run([Task('bad', broken), Task('good', lambda c:c.publish('ok', {})),
                              Task('blocked', lambda c:self.fail('must not run'), ('bad',))])
        self.assertEqual(r['tasks'], {'bad':'failed', 'good':'completed', 'blocked':'blocked'})

    def test_waiting_peer_detects_producer_failure(self):
        def broken(ctx):
            raise ValueError('producer failure')
        start = time.monotonic()
        r = self.master(timeout=3).run([Task('bad', broken),
                 Task('peer', lambda c:c.await_evidence('absent', 'bad'))])
        self.assertEqual(r['tasks']['peer'], 'failed')
        self.assertLess(time.monotonic()-start, 2)

    def test_cancel_drains_waiting_workers(self):
        stop = threading.Event()
        def cancel(ctx):
            stop.set()
            ctx.check()
        r = self.master(stop=stop).run([Task('waiting', lambda c:c.await_evidence('absent')), Task('cancel',cancel)])
        self.assertEqual(r['status'], 'aborted')
        self.assertFalse(any(t.name.startswith('rea-specialist') for t in threading.enumerate()))

    def test_deadline_stops_waiting_workers(self):
        r = self.master(timeout=0.1).run([Task('waiting', lambda c:c.await_evidence('absent'))])
        self.assertEqual(r['status'], 'aborted')
        self.assertIn('deadline', r['reason'])

    def test_target_mutation_aborts_without_recovery(self):
        def mutate(ctx):
            self.target.write_bytes(b'changed target')
            ctx.publish('should_not_publish', {})
        r = self.master().run([Task('change',mutate, alternative=lambda c:self.fail('no recovery'))])
        self.assertEqual(r['status'], 'aborted')
        self.assertFalse(any(e['kind']=='should_not_publish' for e in r['evidence']))

    def test_exclusive_native_resource_is_serialized(self):
        active = 0
        maximum = 0
        lock = threading.Lock()
        def native(ctx):
            nonlocal active, maximum
            with lock:
                active += 1
                maximum = max(maximum, active)
            time.sleep(0.02)
            with lock:
                active -= 1
        r = self.master().run([Task('a',native,resource='ghidra'), Task('b',native,resource='ghidra')])
        self.assertEqual(r['status'], 'completed')
        self.assertEqual(maximum, 1)

    def test_invalid_plans_rejected_before_workers(self):
        for tasks in ([Task('a',None,('missing',))], [Task('a',None,('b',)), Task('b',None,('a',))],
                      [Task('a',None), Task('a',None)], [Task(str(i),None) for i in range(17)]):
            with self.assertRaises(ValueError):
                self.master().run(tasks)

    def test_evidence_is_scoped_and_cross_run_parents_rejected(self):
        a, b = self.master(), self.master()
        ident = a.record('a','observation',{'x':1})
        self.assertEqual(self.store.read(b.run_id, b.digest), [])
        with self.assertRaises(ValueError):
            b.record('b','hypothesis',{},[ident])

    def test_evidence_quota_and_tampering_detected(self):
        m = self.master()
        with self.assertRaises(ValueError):
            m.record('a','observation',{'x':'a'*(4*1024**2)})
        ident = m.record('a','observation',{})
        self.store.db.execute('UPDATE evidence SET payload=? WHERE id=?', ('{"tampered":true}',ident))
        self.store.db.commit()
        with self.assertRaises(ValueError):
            self.store.read(m.run_id,m.digest)

    def test_modes_do_not_silently_claim_semantic_execution(self):
        with self.assertRaises(CapabilityUnavailable):
            analyze(self.target,self.root/'semantic.sqlite','semantic')
        self.assertFalse((self.root/'semantic.sqlite').exists())
        r = analyze(self.target,self.root/'hybrid.sqlite','hybrid')
        self.assertEqual(r['status'], 'partial')
        self.assertEqual(r['effective_mode'], 'classic')
        self.assertEqual(r['semantic_status'], 'unavailable')

    def test_target_cannot_be_used_as_database_even_via_hardlink(self):
        alias = self.root/'alias'
        os.link(self.target,alias)
        before = self.target.read_bytes()
        with self.assertRaises(ValueError):
            analyze(self.target,alias)
        self.assertEqual(self.target.read_bytes(),before)

    def test_target_cannot_be_database_sidecar(self):
        state = self.root/'new.sqlite'
        target = self.root/'new.sqlite-journal'
        target.write_bytes(b'known source bytes')
        with self.assertRaises(ValueError):
            analyze(target,state)
        self.assertEqual(target.read_bytes(),b'known source bytes')
        self.assertFalse(state.exists())

    def test_packer_indicator_remains_unverified_hypothesis(self):
        from test_staged_analysis import pe_fixture
        pe_fixture(self.target,b'UPX1')
        r = analyze(self.target,self.root/'packer.sqlite')
        h = next(e for e in r['evidence'] if e['kind']=='hypothesis')
        self.assertEqual(h['payload']['status'],'unverified')
        self.assertTrue(h['parents'])

    def test_symlink_database_refused(self):
        alias = self.root/'alias'
        alias.symlink_to(self.root/'evidence.sqlite')
        with self.assertRaises(OSError):
            EvidenceStore(alias)

    def test_cloud_is_explicit_and_auth_types_remain_distinct(self):
        self.assertEqual(select_model_route(['ollama','chatgpt']).backend, 'ollama')
        with self.assertRaises(CapabilityUnavailable):
            select_model_route(['chatgpt'],complex_task=True)
        self.assertEqual(select_model_route(['chatgpt'],complex_task=True,allow_cloud=True,
                                           cloud_backend='chatgpt').authentication, 'existing_chatgpt_oauth')
        with self.assertRaises(CapabilityUnavailable):
            select_model_route(['chatgpt'],complex_task=True,allow_cloud=True,cloud_backend='openai_api')
        self.assertEqual(select_model_route(['openai_api'],complex_task=True,allow_cloud=True,
                                           cloud_backend='openai_api').authentication,'explicit_api_key')


if __name__ == '__main__':
    unittest.main()
