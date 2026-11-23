"""Tests for user-controlled roster, 3-slot ordered fallback bench, no auto-load, and backward compatibility.

NOTE: These are scripted/controlled unit & integration tests. Real live model
inference + VM 116 IDA MCP acceptance is executed separately and archived.
"""
import copy
import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / 'app'),
                str(Path(__file__).resolve().parents[1] / 'tests')]

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PyQt5.QtWidgets import QApplication

from rea_durable_analysis import configuration_for, local_authority, registry_for
from rea_inference import InferenceNotSent, InferenceUnresolved, ModelUnavailable, ProviderRejected
from rea_lab_ida import LabIda, OP
from rea_llm_orchestration import LlmAnalysis
from rea_model_adapter import LocalModelAdapter, ModelOutputError
from rea_model_capabilities import LEGACY, enrich_profile
from rea_operations import fingerprint
from rea_orchestrator import EvidenceStore
from rea_quality_routing import register_routing_operations
from rea_role_models import classify_fallback_eligibility
from rea_role_policy import (
    AUTHORITY, ROLES, SCHEMA, make_roles, reassign_role_model,
    test_model_connection, validate_policy,
)
from rea_run_coordinator import RunCoordinator
from rea_task_contract import TaskContract
from rea_task_store import RecoveryRequired
from rehkc_goal_ui import GoalDialog
from rehkc_role_panel import RolePanel


def _lm(model='gemma4-12b', base='http://127.0.0.1:1234'):
    return enrich_profile(dict(
        provider='lmstudio', base=base, model=model, context=16384,
        runtime={'id': model, 'config': {'context_length': 16384}},
    ))


def _ol(model='gemma4:12b', base='http://127.0.0.1:11434'):
    return enrich_profile(dict(provider='ollama', base=base, model=model, context=16384, digest='sha256:123'))


def _gm(model='gemini-2.5-pro'):
    return enrich_profile(dict(provider='gemini', base=None, model=model, context=65536, api_key_env='GEMINI_API_KEY'))


def _cg(auth_dir, model='gpt-6-sol'):
    return enrich_profile(dict(
        provider='chatgpt', base=None, model=model, context=32768,
        account=dict(account_id='acct-1', plan_type='plus', plan_enabled=True),
        auth_directory=str(Path(auth_dir).resolve()), proof=None,
    ))


def _make_policy(sha, role_map, *, bench=(), allow_cloud=False, allow_ollama_load=False, legacy_single=False):
    profiles = {}
    roles = {}
    for role in ROLES:
        prof = role_map.get(role, role_map['planner'])
        pid = fingerprint(prof)
        profiles[pid] = copy.deepcopy(prof)
        roles[role] = dict(
            profile=pid, mode='manual', locked=False,
            reasoning=LEGACY, calls=3, full_intervention=False, rule='manual-pinned',
        )
    doc = dict(
        schema=SCHEMA,
        target_sha256=sha,
        roles=roles,
        profiles=profiles,
        authority=AUTHORITY,
        transfer=dict(allow_goal=allow_cloud, allow_excerpts=False, allow_task_scope=allow_cloud),
    )
    if bench:
        fb_ids = []
        for b in bench:
            bid = fingerprint(b)
            profiles[bid] = copy.deepcopy(b)
            fb_ids.append(bid)
        if legacy_single:
            doc['fallback'] = dict(auto_fallback=True, profile=fb_ids[0])
        else:
            fb_doc = dict(auto_fallback=True, profiles=fb_ids)
            if allow_ollama_load:
                fb_doc['allow_ollama_load'] = True
            doc['fallback'] = fb_doc
    elif allow_ollama_load:
        doc['fallback'] = dict(auto_fallback=False, profiles=[], allow_ollama_load=True)
    return validate_policy(doc, sha)


class OrderedBenchPolicyAndGuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_01_02_03_04_manual_roster_same_or_mixed_and_zero_backups(self):
        """Items 1, 2, 3, 4: Manual selection without mandatory pin, same model or mixed providers, 0 backups."""
        sha = 'a' * 64
        with tempfile.TemporaryDirectory() as tmp:
            lm = _lm('gemma4-12b')
            ol = _ol('gemma4:12b')
            gm = _gm('gemini-2.5-pro')
            cg = _cg(tmp, 'gpt-6-sol')

            panel = RolePanel(lambda: ('lmstudio', 'http://127.0.0.1:1234', 'gemma4-12b'))
            self.addCleanup(panel.close)
            panel.set_catalog([
                dict(id=fingerprint(lm), label='gemma4-12b — LM Studio', profile=lm),
                dict(id=fingerprint(ol), label='gemma4:12b — Ollama', profile=ol),
                dict(id=fingerprint(gm), label='gemini-2.5-pro — Gemini', profile=gm),
                dict(id=fingerprint(cg), label='gpt-6-sol — ChatGPT', profile=cg),
            ])
            panel.goal_grant.setChecked(True)
            panel.scope_grant.setChecked(True)
            # Item 1 & 2: Manual selection for 4 active roles WITHOUT needing pin checkbox
            for role, prov, prof in (
                ('planner', 'lmstudio', lm),
                ('analyst', 'ollama', ol),
                ('analyst-review', 'gemini', gm),
                ('critic', 'chatgpt', cg),
            ):
                row = panel.rows[role]
                row['mode'].setCurrentIndex(row['mode'].findData('manual'))
                row['provider'].setCurrentIndex(row['provider'].findData(prov))
                row['model'].setCurrentIndex(row['model'].findData(fingerprint(prof)))
                row['pin'].setChecked(False)
            doc_mixed = panel.document(sha)
            self.assertNotIn('fallback', doc_mixed)  # Item 4: 0 backups
            self.assertEqual(doc_mixed['profiles'][doc_mixed['roles']['planner']['profile']]['provider'], 'lmstudio')
            self.assertEqual(doc_mixed['profiles'][doc_mixed['roles']['analyst']['profile']]['provider'], 'ollama')
            self.assertEqual(doc_mixed['profiles'][doc_mixed['roles']['analyst-review']['profile']]['provider'], 'gemini')
            self.assertEqual(doc_mixed['profiles'][doc_mixed['roles']['critic']['profile']]['provider'], 'chatgpt')

            # Item 3: Same local model across all 4 roles + 3 ordered backups
            lm2, lm3 = _lm('backup-a'), _lm('backup-b')
            panel.set_catalog([
                dict(id=fingerprint(lm2), label='backup-a', profile=lm2),
                dict(id=fingerprint(lm3), label='backup-b', profile=lm3),
            ])
            for role in ('planner', 'analyst', 'analyst-review', 'critic'):
                row = panel.rows[role]
                row['provider'].setCurrentIndex(row['provider'].findData('lmstudio'))
                row['model'].setCurrentIndex(row['model'].findData(fingerprint(lm)))
            for idx, prof in enumerate((ol, lm2, lm3)):
                slot = panel.fallback_slots[idx]
                slot.setCurrentIndex(slot.findData(fingerprint(prof)))
            self.assertTrue(panel.auto_fallback.isChecked())
            doc_bench = panel.document(sha)
            self.assertEqual(doc_bench['fallback']['profiles'], [fingerprint(ol), fingerprint(lm2), fingerprint(lm3)])
            self.assertIn('Yedek sırası:', panel.explanation())

            # Round-trip set_document restores all 3 bench slots
            other = RolePanel(panel.primary)
            self.addCleanup(other.close)
            other.set_document(doc_bench)
            self.assertEqual([c.currentData() for c in other.fallback_slots],
                             [fingerprint(ol), fingerprint(lm2), fingerprint(lm3)])

            # Legacy single-profile fallback policy still validates & restores
            legacy_doc = _make_policy(sha, {'planner': lm}, bench=[ol], legacy_single=True)
            other2 = RolePanel(panel.primary)
            self.addCleanup(other2.close)
            other2.set_document(legacy_doc)
            self.assertTrue(other2.auto_fallback.isChecked())
            self.assertEqual(other2.fallback_slots[0].currentData(), fingerprint(ol))
            self.assertIsNone(other2.fallback_slots[1].currentData())

            # >3 backups or duplicate backups rejected by schema
            bad_four = copy.deepcopy(doc_bench)
            lm4 = _lm('backup-c')
            bad_four['profiles'][fingerprint(lm4)] = lm4
            bad_four['fallback']['profiles'].append(fingerprint(lm4))
            with self.assertRaises(ValueError):
                validate_policy(bad_four, sha)

            bad_dup = copy.deepcopy(doc_bench)
            bad_dup['fallback']['profiles'] = [fingerprint(ol), fingerprint(ol)]
            with self.assertRaises(ValueError):
                validate_policy(bad_dup, sha)

    def test_12_13_14_no_autoload_lmstudio_or_ollama_and_prestart_gui_bench_check(self):
        """Items 12, 13, 14: LM Studio & Ollama never auto-load/download; GUI verifies roster + 1/2/3 bench."""
        sha = 'b' * 64
        lm_loaded = _lm('gemma4-12b')
        lm_unloaded = _lm('not-loaded-27b')
        ol_unloaded = _ol('gemma4:12b')

        # Item 12: LM Studio unloaded model refused by prepare() & test_model_connection() without POST/load
        policy_lm = _make_policy(sha, {'planner': lm_unloaded})
        roles_lm, prep_lm = make_roles(policy_lm, sha)
        with patch('rea_role_policy.local_catalog', return_value=[dict(id=fingerprint(lm_loaded), label='loaded', profile=lm_loaded)]):
            with self.assertRaises(ModelUnavailable):
                prep_lm(roles_lm.expected('planner'), {}, lambda: None)
            res = test_model_connection(lm_unloaded, target_sha256=sha)
            self.assertFalse(res['ok'])
            self.assertEqual(res['state'], 'not_loaded')

        # Item 13: Ollama installed (/api/tags) but NOT running (/api/ps empty) refused when allow_ollama_load=False
        policy_ol = _make_policy(sha, {'planner': ol_unloaded}, allow_ollama_load=False)
        roles_ol, prep_ol = make_roles(policy_ol, sha)
        posted = []
        def fake_request(self_adapter, path, payload=None, check=lambda: None, timeout=10):
            if payload is not None:
                posted.append((path, payload))
            if path == '/api/tags':
                return {'models': [{'name': 'gemma4:12b'}]}
            if path == '/api/ps':
                return {'models': []}
            raise AssertionError('Unexpected Ollama endpoint: ' + path)
        with patch.object(LocalModelAdapter, 'request', autospec=True, side_effect=fake_request):
            with self.assertRaises(ModelUnavailable):
                prep_ol(roles_ol.expected('planner'), {}, lambda: None)
            res_ol = test_model_connection(ol_unloaded, target_sha256=sha, allow_ollama_load=False)
            self.assertFalse(res_ol['ok'])
            self.assertEqual(res_ol['state'], 'not_loaded')
        self.assertEqual(posted, [])  # Zero /api/chat or /api/pull POST requests!

        # Item 14: RolePanel.test_connections collects BOTH active roles AND 1/2/3 backups
        panel = RolePanel(lambda: ('lmstudio', 'http://127.0.0.1:1234', 'gemma4-12b'))
        self.addCleanup(panel.close)
        panel.set_catalog([
            dict(id=fingerprint(lm_loaded), label='gemma4-12b', profile=lm_loaded),
            dict(id=fingerprint(ol_unloaded), label='gemma4:12b', profile=ol_unloaded),
        ])
        panel.fallback_slots[0].setCurrentIndex(panel.fallback_slots[0].findData(fingerprint(ol_unloaded)))
        captured = []
        class FakeWorker:
            def __init__(self, profiles, transfer, allow_ollama_load=False):
                captured.extend((slot, p['model']) for slot, p in profiles)
                self.finished = SimpleNamespace(connect=lambda fn: None)
                self.result = SimpleNamespace(connect=lambda fn: None)
            def isRunning(self): return False
            def start(self): pass
        with patch('rehkc_role_panel.ConnectionTestWorker', FakeWorker):
            panel.test_connections()
        self.assertEqual(captured, [('planner', 'gemma4-12b'), ('yedek-1', 'gemma4:12b')])

    def test_17_archived_old_runs_reopen_readonly_offline(self):
        """Item 17: Historical archived Run A & Run B from ankare-vm116-multiagent-real-20261122 reopen offline read-only."""
        archive = Path('/home/poyrazhkc/Documents/Codex/2026-10-26/kanka-imdi-bizim-githubda-rehkc-adl/work/ankare-vm116-multiagent-real-20261122')
        if not archive.exists():
            self.skipTest('Historical archive not present')
        for sub, expected_run in (
            ('run-a-lmstudio', '4e41d34470d1471b9dace48e1baf61e5'),
            ('run-b-mixed-reassign', '0c3368281dad4001ba89ae6fbbb98cc1'),
        ):
            run_json = archive / sub / 'run.json'
            state_path = archive / sub / 'state.sqlite'
            # Copy to a private temp dir so GoalDialog private_directory check passes without mutating archive
            with tempfile.TemporaryDirectory() as tmp:
                job = Path(tmp) / 'job'
                job.mkdir(mode=0o700)
                for p in (archive / sub).iterdir():
                    if p.is_file():
                        dst = job / p.name
                        dst.write_bytes(p.read_bytes())
                        os.chmod(dst, 0o600)
                before_sha = hashlib.sha256((job / 'state.sqlite').read_bytes()).hexdigest()
                dlg = GoalDialog()
                try:
                    dlg.open_record(job / 'run.json')
                    self.app.processEvents()
                    self.assertEqual(dlg.run_id, expected_run, dlg.status_label.text())
                    self.assertEqual(dlg.snapshot['state'], 'completed')
                    self.assertIn('WinMain', dlg.report_text.toPlainText())
                finally:
                    dlg.close()
                    self.app.processEvents()
                self.assertEqual(hashlib.sha256((job / 'state.sqlite').read_bytes()).hexdigest(), before_sha)


class OrderedBenchExecutionTests(unittest.TestCase):
    """Items 5, 6, 7, 8, 9, 10, 11, 15, 16, 18 with controlled provider failure matrix + VM 116 LAB IDA fixture."""

    def _run_bench_scenario(self, root, role_map, bench, complete_fn, *, resume=None):
        target = root / 'notepad.exe'
        if not target.exists():
            target.write_bytes(b'MZ' + b'X' * 126)
        sha = hashlib.sha256(target.read_bytes()).hexdigest()
        machine = 'a' * 32
        binding = {
            'lab_id': 'c' * 32, 'enrollment_sha256': 'd' * 64,
            'worker': {'worker_id': 'b' * 32, 'machine_id': machine, 'os': 'Windows'},
        }
        ida_profile = {
            'schema': 'rea.lab-ida-profile/1', 'lab_id': binding['lab_id'],
            'enrollment_sha256': binding['enrollment_sha256'],
            'endpoint': 'http://127.0.0.1:18737/mcp', 'unit': 'rea-ida-mcp-tunnel.service',
            'remote_port': 8737, 'operations': [OP],
            'targets': {sha: dict(database=r'C:\iso\notepad.i64', input_path=r'C:\orig\notepad.exe', isolated_copy=True)},
        }
        provider = Mock(allow_open=False, targets={sha: r'C:\iso\notepad.i64'},
                        instances={sha: 'inst-1'}, input_paths={sha: r'C:\orig\notepad.exe'})
        provider.client.endpoint = 'http://127.0.0.1:18737/mcp'
        provider.dirty.exists.return_value = False
        provider.query.return_value = {
            'engine': 'ida', 'operation': 'ida_pseudocode', 'address': '0x14000ad5c',
            'database': {'path': r'C:\iso\notepad.i64', 'instance_id': 'inst-1'},
            'provenance': {'target_sha256': sha, 'source': 'official Hex-Rays IDA MCP',
                           'server': {'name': 'ida', 'version': '20261028.0.3'}},
            'validation': {'instance_pin_matches': True},
            'limitations': ['Static IDA pseudocode; no functional equivalence proven.'],
            'result': {'name': 'WinMain', 'address': '0x14000ad5c', 'text': 'int __stdcall WinMain() { return 0; }'},
        }
        lab = SimpleNamespace(
            engine='lab-ida', worker_identity={'worker_id': 'b' * 32, 'machine_id': machine},
            capabilities={'worker_id': 'b' * 32, 'machine_id': machine, 'manifest_sha256': 'f' * 64},
            transport=SimpleNamespace(call=Mock(return_value={'worker_id': 'b' * 32, 'machine_id': machine, 'manifest_sha256': 'f' * 64})),
            close=Mock(return_value=True),
        )
        policy = _make_policy(sha, role_map, bench=bench)
        store = EvidenceStore(root / 'state.sqlite')
        c = None
        try:
            with patch('rea_lab_ida.check_binding'), patch.object(LabIda, '_forward', return_value={'unit': 'rea-ida-mcp-tunnel.service', 'forward': '127.0.0.1:18737:127.0.0.1:8737'}):
                tool = LabIda(root / 'vm116.json', binding, lab, provider, 'rea-ida-mcp-tunnel.service', 8737)
                roles, _ = make_roles(policy, sha)
                reg = registry_for(tool, roles)
                register_routing_operations(reg)
                contract = TaskContract.create(sha, required_engine='ida').document
                cfg = dict(
                    configuration_for(tool, roles, 'Analyze WinMain on VM 116', task_contract=contract),
                    lab_selection=binding,
                    lab_ida=dict(profile=ida_profile, allow_isolated_open=True),
                    role_policy=policy,
                    role_models=roles.identity,
                    review_order='analysis_before_critic',
                    native_dispatch_limit=2,
                    workflow='rea.goal-static/1',
                )
                c = RunCoordinator(
                    target, store, reg, local_authority(reg, machine),
                    run_id=resume, configuration=cfg, budgets=dict(model_calls=24, tokens=1048576, active_ms=14400000),
                )
                roles.bind(c, lambda *a: dict(state='mock_prepared'))
                with patch.object(LocalModelAdapter, 'complete', autospec=True, side_effect=complete_fn):
                    report = LlmAnalysis(c.master, roles, tool, 'Analyze WinMain on VM 116',
                                         rounds=1, task_contract=contract, ordered_review=True).run()
                c.close(completed=report['status'] not in ('paused', 'aborted'), reason=report.get('reason') or 'done')
                report['durable_state'] = c.journal.run(c.run_id)['state']
                return report, c.run_id, provider
        finally:
            if c is not None:
                c.close()
            store.close()

    @staticmethod
    def _ok(adapter, messages):
        body = json.loads(messages[-1]['content'])
        role = body['role']
        refs = body.get('decision_constraints', {}).get('required_evidence_refs') or [e['id'] for e in body['evidence'][-2:]]
        actions = [dict(operation='ida_pseudocode', procedure='WinMain')] if role in ('planner', 'analyst') else []
        return dict(
            value=dict(
                rationale=f'{role} completed via {adapter.model}',
                hypotheses=['WinMain startup'],
                evidence_refs=refs,
                actions=actions,
                assessment='sufficient',
                claims=[],
            ),
            model=adapter.model,
            transport=adapter.identity,
            usage={'prompt_tokens': 20, 'completion_tokens': 10},
            elapsed=0.05,
        )

    def test_05_06_07_ordered_bench_1_then_2_then_3_with_evidence(self):
        """Items 5, 6, 7, 15, 18: Primary unavailable -> 1st -> 2nd -> 3rd backup in exact order, 1 IDA call, completed."""
        p0, b1, b2, b3 = _lm('primary-m'), _lm('backup-1'), _ol('backup-2'), _lm('backup-3')
        for failing_set, expected_winner, expected_slot in (
            ({'primary-m'}, 'backup-1', 1),
            ({'primary-m', 'backup-1'}, 'backup-2', 2),
            ({'primary-m', 'backup-1', 'backup-2'}, 'backup-3', 3),
        ):
            with self.subTest(winner=expected_winner), tempfile.TemporaryDirectory() as tmp:
                order = []
                def complete(adapter, messages, schema=None, **kw):
                    role = json.loads(messages[-1]['content'])['role']
                    if role == 'critic':
                        order.append(adapter.model)
                        if adapter.model in failing_set:
                            raise ModelUnavailable(f'{adapter.model} not loaded')
                    return self._ok(adapter, messages)
                rep, _, provider = self._run_bench_scenario(
                    Path(tmp), {'planner': p0, 'analyst': p0, 'analyst-review': p0, 'critic': p0},
                    [b1, b2, b3], complete,
                )
                self.assertEqual(rep['status'], 'partial', rep.get('reason'))
                self.assertEqual(rep['durable_state'], 'completed')
                self.assertEqual(provider.query.call_count, 1)
                self.assertEqual(order[-1], expected_winner)
                self.assertEqual(order, ['primary-m', *['backup-' + str(i) for i in range(1, expected_slot + 1)]])
                fb_rows = [e for e in rep['evidence'] if e['kind'] == 'role_explicit_fallback']
                self.assertEqual(len(fb_rows), expected_slot)
                self.assertEqual(fb_rows[-1]['payload']['bench_index'], expected_slot)
                self.assertEqual(fb_rows[-1]['payload']['category'], 'model_not_loaded')
                self.assertTrue(fb_rows[-1]['payload']['timestamp_utc'])

    def test_08_all_three_backups_unavailable_pauses_without_fourth_model_then_operator_reassigns(self):
        """Items 8, 16, 18: All 3 backups unavailable -> pause + role_fallback_exhausted -> operator reassign -> 0 IDA redispatch."""
        p0, b1, b2, b3, op_new = _lm('primary-m'), _lm('backup-1'), _ol('backup-2'), _lm('backup-3'), _lm('operator-rescue')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tried = []
            def fail_all(adapter, messages, schema=None, **kw):
                role = json.loads(messages[-1]['content'])['role']
                if role == 'critic':
                    tried.append(adapter.model)
                    raise ProviderRejected(f'{adapter.model} quota 429', provenance={'http_status': 429})
                return self._ok(adapter, messages)
            rep1, run_id, prov1 = self._run_bench_scenario(
                root, {'planner': p0, 'analyst': p0, 'analyst-review': p0, 'critic': p0},
                [b1, b2, b3], fail_all,
            )
            self.assertEqual(rep1['status'], 'paused')
            self.assertEqual(tried, ['primary-m', 'backup-1', 'backup-2', 'backup-3'])
            self.assertEqual(prov1.query.call_count, 1)
            self.assertTrue(any(e['kind'] == 'role_fallback_exhausted' for e in rep1['evidence']))

            # Operator reassigns Critic in the SAME RUN and resumes -> 0 new IDA calls!
            reassign_role_model(root / 'state.sqlite', run_id, 'critic', op_new, reason='all_backups_exhausted')
            resumed_calls = []
            def rescue(adapter, messages, schema=None, **kw):
                resumed_calls.append((json.loads(messages[-1]['content'])['role'], adapter.model))
                return self._ok(adapter, messages)
            rep2, _, prov2 = self._run_bench_scenario(
                root, {'planner': p0, 'analyst': p0, 'analyst-review': p0, 'critic': p0},
                [b1, b2, b3], rescue, resume=run_id,
            )
            self.assertEqual(rep2['durable_state'], 'completed')
            self.assertEqual(prov2.query.call_count, 0)  # ZERO repeated IDA calls!
            self.assertEqual(resumed_calls, [('critic', 'operator-rescue')])

    def test_09_duplicate_of_failed_primary_in_bench_is_skipped(self):
        """Item 9: Backup identical to failed primary is skipped without retrying."""
        p0, b2 = _lm('shared-primary'), _ol('distinct-backup')
        with tempfile.TemporaryDirectory() as tmp:
            tried = []
            def complete(adapter, messages, schema=None, **kw):
                role = json.loads(messages[-1]['content'])['role']
                if role == 'critic':
                    tried.append(adapter.model)
                    if adapter.model == 'shared-primary':
                        raise InferenceNotSent('shared-primary connection refused')
                return self._ok(adapter, messages)
            rep, _, _ = self._run_bench_scenario(
                Path(tmp), {'planner': p0, 'analyst': p0, 'analyst-review': p0, 'critic': p0},
                [p0, b2], complete,
            )
            self.assertEqual(rep['durable_state'], 'completed')
            # shared-primary called ONCE (never retried as backup #1); jumped straight to distinct-backup!
            self.assertEqual(tried, ['shared-primary', 'distinct-backup'])
            fb = next(e for e in rep['evidence'] if e['kind'] == 'role_explicit_fallback')
            self.assertEqual(fb['payload']['bench_index'], 2)
            self.assertEqual(len(fb['payload']['skipped_duplicates']), 1)

    def test_10_11_ambiguous_unresolved_and_model_output_error_never_trigger_fallback(self):
        """Items 10 & 11: Ambiguous disconnect/timeout and ModelOutputError NEVER switch to backups."""
        # Eligibility matrix unit check
        self.assertEqual(classify_fallback_eligibility(InferenceUnresolved('mid-stream disconnect')), (False, 'ambiguous_unresolved'))
        self.assertEqual(classify_fallback_eligibility(TimeoutError('unknown outcome')), (False, 'non_fallback_error'))
        self.assertEqual(classify_fallback_eligibility(ModelOutputError('bad json', {})), (False, 'model_output_error'))
        self.assertEqual(
            classify_fallback_eligibility(InferenceUnresolved('quota', {'terminal_event': 'error', 'error_code': 'subscription_sharing_usage_limit_exceeded'})),
            (True, 'quota_exhausted'),
        )

        p0, b1 = _lm('primary-m'), _ol('backup-1')
        # Item 10: Post-send ambiguous InferenceUnresolved pauses with 0 fallback calls
        with tempfile.TemporaryDirectory() as tmp:
            tried = []
            def ambiguous(adapter, messages, schema=None, **kw):
                role = json.loads(messages[-1]['content'])['role']
                if role == 'critic':
                    tried.append(adapter.model)
                    raise InferenceUnresolved('socket dropped after send', {'phase': 'reading'})
                return self._ok(adapter, messages)
            rep, _, _ = self._run_bench_scenario(
                Path(tmp), {'planner': p0, 'analyst': p0, 'analyst-review': p0, 'critic': p0},
                [b1], ambiguous,
            )
            self.assertEqual(rep['status'], 'paused')
            self.assertEqual(tried, ['primary-m'])
            self.assertFalse(any(e['kind'] == 'role_explicit_fallback' for e in rep['evidence']))

        # Item 11: Malformed output (ModelOutputError) triggers bounded repair on SAME primary, NEVER backup!
        with tempfile.TemporaryDirectory() as tmp:
            tried = []
            once_bad = {'fired': False}
            def bad_once(adapter, messages, schema=None, **kw):
                role = json.loads(messages[-1]['content'])['role']
                if role == 'critic':
                    tried.append(adapter.model)
                    if not once_bad['fired']:
                        once_bad['fired'] = True
                        raise ModelOutputError('Invalid JSON', {
                            'model': adapter.model, 'content': '{bad', 'usage': {},
                            'finish_reason': 'stop', 'transport': adapter.identity,
                        })
                return self._ok(adapter, messages)
            rep, _, _ = self._run_bench_scenario(
                Path(tmp), {'planner': p0, 'analyst': p0, 'analyst-review': p0, 'critic': p0},
                [b1], bad_once,
            )
            self.assertEqual(rep['durable_state'], 'completed')
            self.assertEqual(tried, ['primary-m', 'primary-m'])  # Repaired on primary, NEVER touched backup-1!
            self.assertFalse(any(e['kind'] == 'role_explicit_fallback' for e in rep['evidence']))
            self.assertTrue(any(e['kind'] == 'model_repair_attempt' for e in rep['evidence']))

    def test_21_antigravity_mcp_is_error_preserves_message_and_cli_resume_without_goal_root(self):
        """Antigravity MCP plain-text isError preserves real diagnostic; direct CLI --resume avoids One goal root required."""
        from rea_antigravity_adapter import DEFAULT_BRIDGE, mcp_call
        # 1. Plain-text isError from bridge must surface error text in provenance instead of Malformed reply
        init_line = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {
            "protocolVersion": "2025-06-18", "serverInfo": {"name": "ankare-antigravity-bridge", "version": "0.1.0"}}})
        err_line = json.dumps({"jsonrpc": "2.0", "id": 2, "result": {
            "content": [{"type": "text", "text": "Antigravity CLI failed (exit 3); no automatic retry"}], "isError": True}})
        fake_proc = Mock(returncode=0)
        fake_proc.__enter__ = Mock(return_value=fake_proc)
        fake_proc.__exit__ = Mock(return_value=False)
        fake_proc.communicate.return_value = (init_line + '\n' + err_line + '\n', '')
        with patch('rea_antigravity_adapter.subprocess.Popen', return_value=fake_proc):
            with self.assertRaises(InferenceUnresolved) as ctx:
                mcp_call(DEFAULT_BRIDGE, 'antigravity_complete', {'model': 'claude-sonnet-5-5-medium', 'role': 'critic', 'input': 'x'})
        self.assertIn('exit 3', ctx.exception.provenance.get('error', ''))

        # 2. Direct CLI (static_ui=False) --resume on a completed CLI --lab-ida-config RUN (without rea.goal-static/1) succeeds!
        from rea_llm_orchestration import main as cli_main
        p0 = _lm('gemma4-12b')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / 'notepad.exe'
            target.write_bytes(b'MZ' + b'Z' * 126)
            sha = hashlib.sha256(target.read_bytes()).hexdigest()
            machine = 'a' * 32
            binding = {'lab_id': 'c' * 32, 'enrollment_sha256': 'd' * 64,
                       'worker': {'worker_id': 'b' * 32, 'machine_id': machine, 'os': 'Windows'}}
            ida_profile = {
                'schema': 'rea.lab-ida-profile/1', 'lab_id': binding['lab_id'],
                'enrollment_sha256': binding['enrollment_sha256'],
                'endpoint': 'http://127.0.0.1:18737/mcp', 'unit': 'rea-ida-mcp-tunnel.service',
                'remote_port': 8737, 'operations': [OP],
                'targets': {sha: dict(database=r'C:\iso\notepad.i64', input_path=r'C:\orig\notepad.exe', isolated_copy=True)},
            }
            lab_cfg = root / 'vm116.json'; lab_cfg.write_text('{}'); os.chmod(lab_cfg, 0o600)
            lab_sel = root / 'lab-selection.json'; lab_sel.write_text(json.dumps(dict(profile=str(lab_cfg.resolve()), binding=binding))); os.chmod(lab_sel, 0o600)
            ida_spec = dict(profile=ida_profile, allow_isolated_open=True)
            ida_cfg = root / 'lab-ida-config.json'; ida_cfg.write_text(json.dumps(ida_spec)); os.chmod(ida_cfg, 0o600)
            pol = _make_policy(sha, {'planner': p0, 'analyst': p0, 'analyst-review': p0, 'critic': p0})
            pol_path = root / 'role-policy.json'; pol_path.write_text(json.dumps(pol)); os.chmod(pol_path, 0o600)
            state_path = root / 'cli-state.sqlite'
            # Create a completed CLI run (WITHOUT workflow='rea.goal-static/1')
            provider = Mock(allow_open=False, targets={sha: r'C:\iso\notepad.i64'},
                            instances={sha: 'inst-1'}, input_paths={sha: r'C:\orig\notepad.exe'})
            provider.client.endpoint = 'http://127.0.0.1:18737/mcp'
            provider.dirty.exists.return_value = False
            provider.query.return_value = {
                'engine': 'ida', 'operation': 'ida_pseudocode', 'address': '0x14000ad5c',
                'database': {'path': r'C:\iso\notepad.i64', 'instance_id': 'inst-1'},
                'provenance': {'target_sha256': sha}, 'validation': {'instance_pin_matches': True},
                'limitations': [], 'result': {'name': 'WinMain', 'address': '0x14000ad5c', 'text': 'return 0;'},
            }
            lab = SimpleNamespace(
                engine='lab-ida', worker_identity={'worker_id': 'b' * 32, 'machine_id': machine},
                capabilities={'worker_id': 'b' * 32, 'machine_id': machine, 'manifest_sha256': 'f' * 64},
                transport=SimpleNamespace(call=Mock(return_value={'worker_id': 'b' * 32, 'machine_id': machine, 'manifest_sha256': 'f' * 64})),
                close=Mock(return_value=True),
            )
            store = EvidenceStore(state_path)
            try:
                with patch('rea_lab_ida.check_binding'), patch.object(LabIda, '_forward', return_value={'unit': 'rea-ida-mcp-tunnel.service', 'forward': '127.0.0.1:18737:127.0.0.1:8737'}):
                    tool = LabIda(lab_cfg, binding, lab, provider, 'rea-ida-mcp-tunnel.service', 8737)
                    roles, _ = make_roles(pol, sha)
                    reg = registry_for(tool, roles); register_routing_operations(reg)
                    cfg = dict(configuration_for(tool, roles, 'CLI goal'),
                               lab_selection=binding, lab_ida=ida_spec, role_policy=pol,
                               role_models=roles.identity, review_order='analysis_before_critic', native_dispatch_limit=2)
                    c = RunCoordinator(target, store, reg, local_authority(reg, machine), configuration=cfg,
                                       budgets=dict(model_calls=24, tokens=1048576, active_ms=14400000))
                    roles.bind(c, lambda *a: dict(state='ok'))
                    with patch.object(LocalModelAdapter, 'complete', autospec=True, side_effect=lambda a, ms, s=None, **kw: self._ok(a, ms)):
                        rep = LlmAnalysis(c.master, roles, tool, 'CLI goal', rounds=1, ordered_review=True).run()
                    c.close(completed=True)
                    run_id = c.run_id
            finally:
                store.close()
            # Now invoke cli_main(static_ui=False) with --resume run_id -> must succeed with 0 IDA calls & NO 'One goal root required'!
            import contextlib, io
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                cli_main([
                    str(target), '--state', str(state_path), '--goal', 'CLI goal',
                    '--provider', 'lmstudio', '--base', 'http://127.0.0.1:1234', '--model', 'gemma4-12b',
                    '--lab-config', str(lab_cfg), '--lab-binding', str(lab_sel),
                    '--lab-ida-config', str(ida_cfg), '--role-policy', str(pol_path),
                    '--resume', run_id,
                ], static_ui=False)
            resumed = json.loads(buf.getvalue())
            self.assertEqual(resumed['run_id'], run_id)
            self.assertEqual(resumed['durable_state'], 'completed')
            self.assertEqual(provider.query.call_count, 1)



class TransportFallbackSafetyTests(unittest.TestCase):
    def test_post_dispatch_connection_failures_are_not_safe_fallback(self):
        from rea_role_models import classify_fallback_eligibility
        from rea_inference import InferenceNotSent, InferenceUnresolved
        for exc in (
            ConnectionResetError("connection closed after POST"),
            BrokenPipeError("socket broken during write"),
            ConnectionError("unattributed connection failure"),
            TimeoutError("response deadline after request"),
            InferenceUnresolved("model result unknown"),
        ):
            with self.subTest(kind=type(exc).__name__):
                self.assertFalse(classify_fallback_eligibility(exc)[0])
        self.assertEqual(classify_fallback_eligibility(
            InferenceNotSent("connect failed before sending")),
            (True, "connection_not_sent"))

if __name__ == '__main__':
    unittest.main()
