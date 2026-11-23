"""Stage 5A focused tests: GUI readability, evidence drilldown, 1..4 native static budget,
cooperative safe-step pause, model capability/thinking/fallback honesty, readiness & permissions.

Strictly local deterministic loopback fixtures — ZERO Ollama, ZERO cloud, ZERO VM/Proxmox calls.
"""
import copy
import hashlib
import http.server
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'app'), str(ROOT / 'tests')]

from PyQt5.QtWidgets import QApplication, QHeaderView

from rea_codex_intervention import GATEWAY_STATUS_BLOCKED, probe_codex_gateway_status
from rea_durable_analysis import configuration_for, local_authority, registry_for
from rea_llm_orchestration import LlmAnalysis, main as orch_main
from rea_model_adapter import LocalModelAdapter
from rea_model_capabilities import LEGACY, enrich_profile, local_snapshot
from rea_operations import fingerprint
from rea_orchestrator import EvidenceStore
from rea_quality_routing import register_routing_operations
from rea_role_policy import (
    AUTHORITY,
    NATIVE_DISPATCH_DEFAULT,
    NATIVE_DISPATCH_MAX,
    NATIVE_DISPATCH_MIN,
    ROLES,
    SCHEMA as ROLE_SCHEMA,
    make_roles,
    profile_capability_summary,
    validate_native_dispatch_limit,
    validate_policy,
)
from rea_run_coordinator import RunCoordinator
from rea_task_store import BudgetExhausted, RecoveryRequired, cancel_run, request_safe_pause
from rehkc_goal_state import (
    build_blocked_guidance,
    build_prerun_readiness_summary,
    format_evidence_drilldown_text,
    read_events,
    read_state,
    summarize_evidence_drilldown,
    summarize_native_dispatch_budget,
    summarize_role_monitor,
)
from rehkc_goal_ui import GoalDialog
import rehkc_role_panel
from rehkc_role_panel import RolePanel


def _drain(app, predicate, timeout=15.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        app.processEvents()
        if predicate():
            app.processEvents()
            return True
        time.sleep(0.02)
    app.processEvents()
    return bool(predicate())


def _lm_profile(model, base='http://127.0.0.1:1234', loaded_context=47360, quant='Q4_K_M', bpw=4, declared_r=None):
    snap = local_snapshot(
        model,
        dict(id=model, config=dict(context_length=loaded_context)),
        quantization=dict(name=quant, bits_per_weight=bpw) if quant else None,
        maximum=262144,
        reasoning=declared_r,
    )
    return dict(
        provider='lmstudio',
        base=base,
        model=model,
        context=min(loaded_context, 16384),
        runtime=dict(id=model, config=dict(context_length=loaded_context)),
        transport=snap['transport'],
        capability_snapshot=snap,
        capability_sha256=fingerprint(snap),
    )


def _ollama_profile(model='qwen3:8b', base='http://127.0.0.1:11434', context=16384):
    return enrich_profile(dict(provider='ollama', base=base, model=model, context=context, digest='sha256:stage5a'))


def _cloud_profile(auth_dir, model='gpt-6-sol'):
    return enrich_profile(dict(
        provider='chatgpt',
        base=None,
        model=model,
        context=32768,
        account=dict(account_id='acct-stage5a', plan_type='plus', plan_enabled=True),
        auth_directory=str(Path(auth_dir).resolve()),
        proof=None,
    ))


class _DeterministicLoopbackLmStudio:
    """Controlled deterministic local loopback server for Stage 5A UI & orchestration proofs."""

    def __init__(self, models=('fixture-gemma4-12b', 'fixture-backup-a', 'fixture-backup-b'),
                 *, scenario='two_func_claims', pause_gate=None):
        self.models = tuple(models)
        self.scenario = scenario
        self.pause_gate = pause_gate  # Optional dict: {'role': 'planner', 'entered': Event, 'release': Event}
        self.calls = []
        self.requests_raw = []
        self.lock = threading.Lock()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == '/api/v1/models':
                    body = {
                        'models': [
                            {
                                'key': m,
                                'type': 'llm',
                                'max_context_length': 262144,
                                'quantization': {'name': 'Q4_K_M', 'bits_per_weight': 4},
                                'capabilities': {'reasoning': {'allowed_options': ['off', 'on'], 'default': 'on'}},
                                'loaded_instances': [{'id': m, 'config': {'context_length': 47360}}],
                            }
                            for m in outer.models
                        ]
                    }
                    raw = json.dumps(body).encode()
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.send_header('Content-Length', str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self):
                if self.path != '/v1/chat/completions':
                    self.send_response(404)
                    self.end_headers()
                    return
                req = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                user_body = json.loads(req['messages'][-1]['content'])
                role = user_body['role']
                model_id = req['model']
                with outer.lock:
                    outer.calls.append((role, model_id))
                    outer.requests_raw.append(req)
                    call_idx = len(outer.calls)

                if outer.pause_gate and role == outer.pause_gate.get('role') and not outer.pause_gate.get('done'):
                    outer.pause_gate['done'] = True
                    outer.pause_gate['entered'].set()
                    outer.pause_gate['release'].wait(timeout=10.0)

                ev_ids = [e['id'] for e in user_body.get('evidence') or ()]
                req_refs = user_body.get('decision_constraints', {}).get('required_evidence_refs') or []
                refs = list(dict.fromkeys([*req_refs, *(ev_ids[-3:] if ev_ids else [])]))
                schema = ((req.get('response_format') or {}).get('json_schema') or {}).get('schema') or {}
                max_acts = ((schema.get('properties') or {}).get('actions') or {}).get('maxItems', 2)
                attempted = {tuple(x) for x in (user_body.get('already_attempted') or ())}

                actions = []
                claims = []
                missing_reqs = []
                assessment = 'insufficient'

                if outer.scenario == 'two_func_claims':
                    has_funcs = ('functions', '') in attempted
                    has_alpha = ('radare_disassemble', 'stage5a_alpha') in attempted
                    has_beta = ('radare_disassemble', 'stage5a_beta') in attempted
                    if role in ('planner', 'analyst'):
                        if max_acts > 0:
                            if not has_funcs:
                                actions.append({'operation': 'functions', 'procedure': ''})
                            if not has_alpha and len(actions) < max_acts:
                                actions.append({'operation': 'radare_disassemble', 'procedure': 'stage5a_alpha'})
                            if has_alpha and not has_beta and len(actions) < max_acts:
                                actions.append({'operation': 'radare_disassemble', 'procedure': 'stage5a_beta'})
                    elif role == 'analyst-review':
                        if has_alpha and not has_beta:
                            # Verified claim for alpha + intentionally refuted claim for beta to test contradiction drilldown
                            claims = [
                                {
                                    'kind': 'function_return', 'abi': 'sysv_amd64_int32_1arg',
                                    'procedure': 'stage5a_alpha', 'arguments': [10],
                                    'expected_return': 37, 'evidence_refs': refs[:2],
                                },
                                {
                                    'kind': 'function_return', 'abi': 'sysv_amd64_int32_1arg',
                                    'procedure': 'stage5a_beta', 'arguments': [4],
                                    'expected_return': 0, 'evidence_refs': refs[:2],
                                },
                            ]
                            actions = [{'operation': 'radare_decompile', 'procedure': 'stage5a_beta'}] if max_acts > 0 else []
                        elif has_beta:
                            claims = [
                                {
                                    'kind': 'function_return', 'abi': 'sysv_amd64_int32_1arg',
                                    'procedure': 'stage5a_alpha', 'arguments': [10],
                                    'expected_return': 37, 'evidence_refs': refs[:2],
                                },
                                {
                                    'kind': 'function_return', 'abi': 'sysv_amd64_int32_1arg',
                                    'procedure': 'stage5a_beta', 'arguments': [4],
                                    'expected_return': 105, 'evidence_refs': refs[:2],
                                },
                            ]
                    elif role == 'critic':
                        if has_beta:
                            assessment = 'sufficient'
                            claims = [
                                {
                                    'kind': 'function_return', 'abi': 'sysv_amd64_int32_1arg',
                                    'procedure': 'stage5a_alpha', 'arguments': [10],
                                    'expected_return': 37, 'evidence_refs': refs[:2],
                                },
                                {
                                    'kind': 'function_return', 'abi': 'sysv_amd64_int32_1arg',
                                    'procedure': 'stage5a_beta', 'arguments': [4],
                                    'expected_return': 105, 'evidence_refs': refs[:2],
                                },
                            ]
                        else:
                            assessment = 'insufficient'
                            missing_reqs = ['stage5a_beta disassembly is missing under native_dispatch_limit']
                            actions = [{'operation': 'radare_decompile', 'procedure': 'stage5a_beta'}] if max_acts > 0 else []
                            claims = [
                                {
                                    'kind': 'function_return', 'abi': 'sysv_amd64_int32_1arg',
                                    'procedure': 'stage5a_alpha', 'arguments': [10],
                                    'expected_return': 37, 'evidence_refs': refs[:2],
                                },
                            ]
                else:
                    # Simple single-round fixture for safe-pause tests
                    if role in ('planner', 'analyst') and max_acts > 0 and ('functions', '') not in attempted:
                        actions = [{'operation': 'functions', 'procedure': ''}]
                    if role == 'critic':
                        assessment = 'sufficient'

                decision = {
                    'rationale': f'[STAGE5A_FIXTURE] {role} round decision citing {refs[:3]}.',
                    'evidence_refs': refs,
                    'hypotheses': [f'[STAGE5A_FIXTURE] {role} bounded static observation'],
                    'actions': actions,
                    'assessment': assessment,
                    'claims': claims,
                    'missing_requirements': missing_reqs,
                }
                resp = {
                    'id': f'stage5a-{call_idx}',
                    'model': model_id,
                    'choices': [{
                        'index': 0,
                        'finish_reason': 'stop',
                        'message': {'role': 'assistant', 'content': json.dumps(decision)},
                    }],
                    'usage': {
                        'prompt_tokens': 2400 + call_idx * 10,
                        'completion_tokens': 210,
                        'total_tokens': 2610 + call_idx * 10,
                        'completion_tokens_details': {'reasoning_tokens': 0},
                    },
                }
                raw = json.dumps(resp).encode()
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.base = f'http://127.0.0.1:{self.server.server_port}'
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self):
        self.thread.start()
        return self

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)


class Stage5AGuiGapClosureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.cfg_dir = self.root / 'cfg'
        self.data_dir = self.root / 'data'
        self.env = patch.dict(os.environ, {
            'REHKC_CONFIG_DIR': str(self.cfg_dir),
            'REHKC_DATA_DIR': str(self.data_dir),
            'XDG_CONFIG_HOME': str(self.cfg_dir),
            'XDG_DATA_HOME': str(self.data_dir),
        })
        self.env.start()
        self.addCleanup(self.env.stop)
        self.addCleanup(lambda: _drain(self.app, lambda: not rehkc_role_panel._workers, timeout=3.0))

    def _build_two_func_elf(self, name='benign_stage5a.elf'):
        target = self.root / name
        if not shutil.which('cc'):
            self.skipTest('cc compiler required for ELF claim verification fixture')
        src = self.root / (name + '.c')
        src.write_text(
            'const char *TAG = "ANKARE_STAGE5A_FIXTURE_V1";\n'
            'int stage5a_alpha(int x) { return x * 3 + 7; }\n'
            'int stage5a_beta(int x) { return (x ^ 0x5A) + 11; }\n'
            'int main(void) { return stage5a_alpha(10) + stage5a_beta(4) + TAG[0]; }\n'
        )
        subprocess.run(['cc', '-O1', '-fno-pie', '-no-pie', '-o', str(target), str(src)],
                       check=True, capture_output=True)
        return target

    def test_01_monitor_compact_metrics_budget_bar_tooltips_and_sqlite_evidence_drilldown(self):
        """Req 1: Readable compact metrics, adjustable columns, tooltips, native budget bar, SQLite claim/contradiction/Critic drilldown."""
        target = self._build_two_func_elf('stage5a_monitor.elf')
        engine = self.root / 'dummy_engine'
        engine.write_bytes(b'not-invoked')
        srv = _DeterministicLoopbackLmStudio(scenario='two_func_claims').start()
        self.addCleanup(srv.stop)

        dlg = GoalDialog(target=str(target), engine=str(engine),
                         settings=dict(provider='lmstudio', server_base=srv.base, model='fixture-gemma4-12b'))
        self.addCleanup(dlg.close)
        self.assertTrue(_drain(self.app, lambda: dlg.role_panel.lmstudio_state() is not None, timeout=5.0))
        _drain(self.app, lambda: not rehkc_role_panel._workers, timeout=3.0)

        # Default static budget is 2 -> misses stage5a_beta so Critic marks insufficient with missing_requirements + contradiction
        self.assertEqual(dlg.native_dispatch_spin.value(), 2)
        dlg.tool_allowlist_group.setChecked(True)
        for op_name, cb in dlg.tool_allowlist_checks.items():
            cb.setChecked(op_name in ('headers', 'strings', 'functions', 'radare_disassemble', 'radare_decompile'))
        dlg.goal_edit.setText('Inspect stage5a_alpha(10) and stage5a_beta(4) under default 2/2 budget')
        dlg.start()
        self.assertIsNotNone(dlg.job_dir, dlg.status_label.text())
        self.assertTrue(_drain(self.app, lambda: not dlg.is_running, timeout=25.0), dlg.log_text.toPlainText())
        dlg._refresh()

        self.assertEqual(dlg.snapshot['state'], 'completed')
        self.assertEqual(dlg.snapshot['report']['status'], 'partial')
        self.assertFalse(dlg.snapshot['report']['goal_verified'])

        # 1a. Native budget summary accurately reports 2/2 used (0 remaining, exhausted).
        nb = summarize_native_dispatch_budget(dlg.snapshot)
        self.assertEqual(nb['limit'], 2)
        self.assertEqual(nb['used'], 2)
        self.assertEqual(nb['remaining'], 0)
        self.assertTrue(nb['exhausted'])
        self.assertIn('2/2', dlg.monitor_budget_label.text())

        # 1b. Monitor table columns are interactive/adjustable, compact, and have rich hover tooltips.
        hdr = dlg.role_monitor_table.horizontalHeader()
        self.assertEqual(hdr.sectionResizeMode(0), QHeaderView.Interactive)
        self.assertEqual(hdr.sectionResizeMode(4), QHeaderView.Interactive)
        analyst_metrics_cell = dlg.role_monitor_table.item(1, 4)
        self.assertIn('KB', analyst_metrics_cell.text())
        self.assertIn('tok=', analyst_metrics_cell.text())
        self.assertIn('prompt=', analyst_metrics_cell.toolTip())
        self.assertIn('reasoning=0', analyst_metrics_cell.toolTip())

        # Distinct executed vs unexecuted proposal labels + detailed tooltips.
        self.assertIn('functions', dlg.role_monitor_table.item(1, 3).text())
        self.assertIn('radare_disassemble', dlg.role_monitor_table.item(1, 3).text())
        self.assertIn('(öneri)', dlg.role_monitor_table.item(3, 3).text())
        self.assertIn('SQLite makbuzlu', dlg.role_monitor_table.item(1, 3).toolTip())
        self.assertIn('Çalıştırılmayan', dlg.role_monitor_table.item(3, 3).toolTip())

        # Clicking Critic row populates role_detail_label with missing requirements.
        dlg.role_monitor_table.selectRow(3)
        self.app.processEvents()
        self.assertIn('critic', dlg.role_detail_label.text())
        self.assertIn('stage5a_beta', dlg.role_detail_label.text())

        # 1c. SQLite-backed evidence drilldown shows Claim->Evidence->Validator + Contradiction + Why Critic incomplete!
        dd = summarize_evidence_drilldown(dlg.snapshot)
        self.assertGreaterEqual(len(dd['claims']), 2)
        statuses = {c['status'] for c in dd['claims']}
        self.assertIn('verified', statuses)
        self.assertIn('refuted', statuses)
        self.assertTrue(any(c['procedure'] == 'stage5a_beta' and c['observed_return'] == 105 and c['is_contradiction']
                            for c in dd['claims']))
        self.assertTrue(any(ct['source'] == 'claim_verdict' and '105' in ct['summary'] for ct in dd['contradictions']))
        self.assertTrue(any('2/2' in w for w in dd['critic_review']['why_incomplete']))
        self.assertTrue(any('stage5a_beta' in w for w in dd['critic_review']['why_incomplete']))

        dd_txt = dlg.drilldown_text.toPlainText()
        self.assertIn('elf-objdump-bounded-x86/1', dd_txt)
        self.assertIn('VERIFIED', dd_txt)
        self.assertIn('REFUTED', dd_txt)
        self.assertIn('stage5a_beta', dd_txt)
        self.assertIn('2/2', dd_txt)
        # Never sends fabricated reasoning tokens on wire!
        for raw_req in srv.requests_raw:
            self.assertEqual(raw_req.get('reasoning_effort'), 'none')

    def test_02_operator_native_dispatch_budget_1_to_4_changes_real_dispatch_with_tamper_guards(self):
        """Req 2: Bounded 1..4 native static budget wired GUI->CLI->Coordinator with audits & tamper guards."""
        # Validation / injection negative paths
        self.assertEqual(validate_native_dispatch_limit(1), 1)
        self.assertEqual(validate_native_dispatch_limit(4), 4)
        for bad in (0, -1, 5, 99, True, False, '2', 2.5, '3; rm -rf /', None):
            with self.assertRaises(ValueError):
                validate_native_dispatch_limit(bad)

        target = self._build_two_func_elf('stage5a_budget.elf')
        engine = self.root / 'dummy_engine'
        engine.write_bytes(b'not-invoked')

        # CLI injection/out-of-range guard
        for bad_cli in ('0', '5', '-2', '3;id', 'abc'):
            with self.assertRaises(ValueError):
                orch_main([
                    str(target), '--state', str(self.root / 'bad.sqlite'), '--engine', str(engine),
                    '--goal', 'bad budget', '--provider', 'lmstudio', '--base', 'http://127.0.0.1:1234',
                    '--model', 'm', '--durable', '--native-dispatch-limit', bad_cli,
                ], static_ui=True)

        # Real GUI run with operator-configured budget=3 -> inspects BOTH stage5a_alpha AND stage5a_beta!
        srv = _DeterministicLoopbackLmStudio(scenario='two_func_claims').start()
        self.addCleanup(srv.stop)
        dlg = GoalDialog(target=str(target), engine=str(engine),
                         settings=dict(provider='lmstudio', server_base=srv.base, model='fixture-gemma4-12b'))
        self.addCleanup(dlg.close)
        self.assertTrue(_drain(self.app, lambda: dlg.role_panel.lmstudio_state() is not None, timeout=5.0))
        _drain(self.app, lambda: not rehkc_role_panel._workers, timeout=3.0)

        self.assertEqual(dlg.native_dispatch_spin.minimum(), NATIVE_DISPATCH_MIN)
        self.assertEqual(dlg.native_dispatch_spin.maximum(), NATIVE_DISPATCH_MAX)
        self.assertEqual(dlg.native_dispatch_spin.value(), NATIVE_DISPATCH_DEFAULT)
        dlg.native_dispatch_spin.setValue(3)
        dlg.tool_allowlist_group.setChecked(True)
        for op_name, cb in dlg.tool_allowlist_checks.items():
            cb.setChecked(op_name in ('headers', 'strings', 'functions', 'radare_disassemble', 'radare_decompile'))
        dlg.goal_edit.setText('Inspect both stage5a_alpha and stage5a_beta with budget 3')
        dlg.start()
        self.assertIsNotNone(dlg.job_dir, dlg.status_label.text())
        self.assertTrue(_drain(self.app, lambda: not dlg.is_running, timeout=25.0), dlg.log_text.toPlainText())
        dlg._refresh()

        self.assertEqual(dlg.snapshot['state'], 'completed')
        self.assertEqual(dlg.snapshot['configuration']['native_dispatch_limit'], 3)
        self.assertEqual(dlg.snapshot['report']['budget']['native_dispatch_limit'], 3)
        self.assertEqual(dlg.snapshot['report']['budget']['native_dispatches_used'], 3)
        # Never artificially marks goal_verified=True just because budget increased!
        self.assertEqual(dlg.snapshot['report']['status'], 'partial')
        self.assertFalse(dlg.snapshot['report']['goal_verified'])
        # Audit event persisted in SQLite!
        budget_audits = [e for e in dlg.snapshot['evidence'] if e['kind'] == 'native_dispatch_budget_pinned']
        self.assertEqual(len(budget_audits), 1)
        self.assertEqual(budget_audits[0]['payload']['native_dispatch_limit'], 3)
        self.assertTrue(budget_audits[0]['payload']['operator_configured'])
        nb = summarize_native_dispatch_budget(dlg.snapshot)
        self.assertEqual((nb['used'], nb['limit'], nb['remaining']), (3, 3, 0))
        self.assertIn('3/3', dlg.monitor_budget_label.text())
        disasm_procs = {o['procedure'] for o in nb['operations'] if o['operation'] == 'radare_disassemble'}
        self.assertEqual(disasm_procs, {'stage5a_alpha', 'stage5a_beta'})

        # Tamper test: mutating run.json native_dispatch_limit fails closed on open_record!
        run_json = dlg.job_dir / 'run.json'
        orig_rec = json.loads(run_json.read_text(encoding='utf-8'))
        tampered = copy.deepcopy(orig_rec)
        tampered['native_dispatch_limit'] = 4
        run_json.write_text(json.dumps(tampered), encoding='utf-8')
        reopened = GoalDialog()
        self.addCleanup(reopened.close)
        reopened.open_record(run_json)
        self.assertIsNone(reopened.job_dir)
        self.assertIn('Kayıt açılamadı', reopened.status_label.text())

        # Even if sha256 is recomputed to match 4, SQLite config mismatch STILL fails closed!
        tampered['native_dispatch_limit_sha256'] = fingerprint(dict(native_dispatch_limit=4))
        run_json.write_text(json.dumps(tampered), encoding='utf-8')
        reopened.open_record(run_json)
        self.assertIsNone(reopened.job_dir)
        self.assertIn('eşleşmiyor', reopened.status_label.text())

        # Restoring valid record opens cleanly and preserves spinbox=3.
        run_json.write_text(json.dumps(orig_rec), encoding='utf-8')
        reopened.open_record(run_json)
        self.assertEqual(reopened.run_id, dlg.run_id, reopened.status_label.text())
        self.assertEqual(reopened.native_dispatch_spin.value(), 3)

        # Direct hard fail-closed guard at limit=1 blocks 2nd native dispatch!
        store = EvidenceStore(self.root / 'cap1.sqlite')
        self.addCleanup(store.close)
        class FakeTools:
            ida = None
            sandbox = None
            def __init__(self): self.calls = []
            def execute(self, ctx, action): self.calls.append(action); return {'engine': 'radare2'}
            def close(self): return True
        ft = FakeTools()
        model = LocalModelAdapter('lmstudio', 'http://127.0.0.1:1234', 'fixture-gemma4-12b')
        reg = registry_for(ft, model)
        c = RunCoordinator(target, store, reg, local_authority(reg), configuration={'native_dispatch_limit': 1})
        self.addCleanup(c.close)
        loop = LlmAnalysis(c.master, model, ft, 'cap 1 check')
        parent = c.master.record('analyst', 'agent_decision', {})
        tasks = [loop.tool_task({'operation': 'radare_disassemble', 'procedure': p}, parent, i)
                 for i, p in enumerate(('stage5a_alpha', 'stage5a_beta'))]
        with self.assertRaises((RecoveryRequired, BudgetExhausted)):
            c.master.run(tasks)
        self.assertEqual(len(ft.calls), 1)

    def test_03_cooperative_safe_step_pause_resumes_idempotently_with_zero_duplicate_tools(self):
        """Req 3: Cooperative safe-step pause finishes current step, records audits, resumes without duplicates."""
        target = self._build_two_func_elf('stage5a_safepause.elf')
        engine = self.root / 'dummy_engine'
        engine.write_bytes(b'not-invoked')
        gate = {'role': 'planner', 'entered': threading.Event(), 'release': threading.Event(), 'done': False}
        srv = _DeterministicLoopbackLmStudio(scenario='simple_pause', pause_gate=gate).start()
        self.addCleanup(srv.stop)

        dlg = GoalDialog(target=str(target), engine=str(engine),
                         settings=dict(provider='lmstudio', server_base=srv.base, model='fixture-gemma4-12b'))
        self.addCleanup(dlg.close)
        self.assertTrue(_drain(self.app, lambda: dlg.role_panel.lmstudio_state() is not None, timeout=5.0))
        _drain(self.app, lambda: not rehkc_role_panel._workers, timeout=3.0)

        dlg.goal_edit.setText('Cooperative safe-step pause & idempotent resume proof')
        dlg.start()
        self.assertIsNotNone(dlg.job_dir, dlg.status_label.text())

        # Wait until planner inference is actively in-flight AND GoalDialog has discovered run_id!
        self.assertTrue(_drain(self.app, lambda: gate['entered'].is_set() and bool(dlg.run_id), timeout=15.0))
        self.assertTrue(dlg.safe_pause_button.isEnabled())

        # Request cooperative pause while planner is mid-flight (idempotent on repeat call)!
        dlg.request_safe_pause()
        self.assertFalse(dlg.safe_pause_button.isEnabled())
        dup = request_safe_pause(dlg.state_path, dlg.run_id, reason='idempotent_repeat')
        self.assertTrue(dup['already_requested'])

        # Release planner response -> planner commits receipt, then coordinator pauses BEFORE analyst!
        gate['release'].set()
        self.assertTrue(_drain(self.app, lambda: not dlg.is_running, timeout=20.0), dlg.log_text.toPlainText())
        dlg._refresh()

        st_paused = read_state(dlg.state_path)
        self.assertEqual(st_paused['state'], 'paused')
        # Zero failed/unknown tasks — in-flight planner completed cleanly!
        self.assertEqual(st_paused['tasks']['decision/planner/0']['state'], 'completed')
        self.assertNotIn('failed', {t['state'] for t in st_paused['tasks'].values()})
        self.assertNotIn('unknown', {t['state'] for t in st_paused['tasks'].values()})
        self.assertEqual(st_paused['tasks']['decision/analyst/0']['state'], 'waiting')
        self.assertEqual(st_paused['tasks']['decision/analyst/0']['attempts'], 0)
        self.assertEqual([c[0] for c in srv.calls], ['planner'])
        # Immutable SQLite audit lineage for pause request & pause reached!
        self.assertTrue(any(e['kind'] == 'operator_pause_requested' for e in st_paused['evidence']))
        self.assertTrue(any(e['kind'] == 'operator_safe_pause_reached' for e in st_paused['evidence']))
        self.assertTrue(st_paused['pause_request']['acknowledged'])
        self.assertFalse(st_paused['pause_request']['active'])
        guidance = build_blocked_guidance(st_paused)
        self.assertTrue(guidance['blocked'])
        self.assertIn('Güvenli adım sınırında duraklatıldı', guidance['reason'])

        # Full restart (new GoalDialog) + resume -> completes with ZERO duplicate planner calls or tools!
        run_json = dlg.job_dir / 'run.json'
        restarted = GoalDialog()
        self.addCleanup(restarted.close)
        restarted.open_record(run_json)
        self.assertEqual(restarted.snapshot['state'], 'paused')
        self.assertTrue(restarted.resume_button.isEnabled())
        restarted.resume()
        self.assertTrue(_drain(self.app, lambda: not restarted.is_running, timeout=20.0), restarted.log_text.toPlainText())
        restarted._refresh()

        st_done = read_state(restarted.state_path)
        self.assertEqual(st_done['state'], 'completed')
        # Planner ran ONCE total across pause + restart + resume!
        self.assertEqual([c[0] for c in srv.calls], ['planner', 'analyst', 'analyst-review', 'critic'])
        tool_results = [e for e in st_done['evidence'] if e['kind'] == 'tool_result']
        self.assertEqual(len(tool_results), 1)

        # Negative: request_safe_pause refuses completed and cancelled runs fail-closed.
        with self.assertRaises(RecoveryRequired):
            request_safe_pause(restarted.state_path, restarted.run_id, reason='cannot_pause_completed')

    def test_04_model_thinking_context_quantization_and_per_role_fallback_preferences_honesty(self):
        """Req 4: Honest Thinking disabled labels/reasons, context/quant readout, per-role fallback preferences (auto OFF)."""
        lm_p = _lm_profile('gemma4-12b', loaded_context=47360, quant='Q4_K_M', bpw=4,
                           declared_r={'allowed_options': ['off', 'on'], 'default': 'on'})
        lm_b1 = _lm_profile('backup-local-1', loaded_context=16384, quant='Q8_0', bpw=8)
        lm_b2 = _lm_profile('backup-local-2', loaded_context=16384, quant='Q4_K_M', bpw=4)
        ol_p = _ollama_profile('qwen3:8b', context=16384)
        cg_p = _cloud_profile(self.root / 'auth', 'gpt-6-sol')

        panel = RolePanel(lambda: ('lmstudio', 'http://127.0.0.1:1234', 'gemma4-12b'))
        self.addCleanup(panel.close)
        entries = [
            dict(id=fingerprint(lm_p), label='gemma4-12b — LM Studio', profile=lm_p),
            dict(id=fingerprint(lm_b1), label='backup-local-1 — LM Studio', profile=lm_b1),
            dict(id=fingerprint(lm_b2), label='backup-local-2 — LM Studio', profile=lm_b2),
            dict(id=fingerprint(ol_p), label='qwen3:8b — Ollama', profile=ol_p, running=False,
                 metadata=dict(quantization='Q4_K_M', max_context=16384, running=False)),
            dict(id=fingerprint(cg_p), label='gpt-6-sol — ChatGPT OAuth', profile=cg_p),
        ]
        panel.set_catalog(entries)

        # LM Studio: Thinking disabled with honest label & reason; context displays client vs server (16384 vs 47360).
        pl = panel.rows['planner']
        self.assertFalse(pl['thinking'].isEnabled())
        self.assertIn('Kapalı', pl['thinking'].currentText())
        self.assertIn('wire: off', pl['thinking'].toolTip())
        self.assertIn('reasoning_effort', pl['thinking'].toolTip())
        self.assertIn('16384', pl['context_opt'].currentText())
        self.assertIn('47360', pl['context_opt'].currentText())
        self.assertIn('Q4_K_M', pl['context_opt'].currentText())
        self.assertFalse(pl['context_opt'].isEnabled())

        # Ollama: Thinking disabled with think=false reason; context editable in manual mode.
        an = panel.rows['analyst']
        an['mode'].setCurrentIndex(an['mode'].findData('manual'))
        an['provider'].setCurrentIndex(an['provider'].findData('ollama'))
        an['model'].setCurrentIndex(an['model'].findData(fingerprint(ol_p)))
        self.assertFalse(an['thinking'].isEnabled())
        self.assertIn('think=false', an['thinking'].currentText())
        self.assertTrue(an['context_opt'].isEnabled())

        # Cloud: Thinking disabled as unsupported; consent OFF blocks validation.
        cr = panel.rows['critic']
        cr['mode'].setCurrentIndex(cr['mode'].findData('manual'))
        cr['provider'].setCurrentIndex(cr['provider'].findData('chatgpt'))
        cr['model'].setCurrentIndex(cr['model'].findData(fingerprint(cg_p)))
        self.assertFalse(cr['thinking'].isEnabled())
        self.assertIn('Desteklenmiyor', cr['thinking'].currentText())
        ok_no_consent, issues = panel.validate_local_setup('a' * 64)
        self.assertFalse(ok_no_consent)
        self.assertTrue(any('Bulut' in m or 'Cloud' in m for m in issues))

        # Per-role ordered fallback preferences (up to 3) NEVER turn on auto_fallback!
        self.assertFalse(panel.auto_fallback.isChecked())
        picked = panel.set_role_fallback_preferences('critic', [fingerprint(lm_b1), fingerprint(lm_b2), fingerprint(ol_p)])
        self.assertEqual(len(picked), 3)
        self.assertFalse(panel.auto_fallback.isChecked())
        self.assertIn('yalnız operatör tercihi', panel.fallback_policy_notice.text())
        self.assertIn('KAPALI', panel.fallback_policy_notice.text())

        # Rejects >3, duplicates, unknown catalog keys, and non-active roles!
        with self.assertRaises(ValueError):
            panel.set_role_fallback_preferences('critic', [fingerprint(lm_b1), fingerprint(lm_b1)])
        with self.assertRaises(ValueError):
            panel.set_role_fallback_preferences('critic', [fingerprint(lm_p), fingerprint(lm_b1), fingerprint(lm_b2), fingerprint(ol_p)])
        with self.assertRaises(ValueError):
            panel.set_role_fallback_preferences('critic', ['nonexistent-key'])
        with self.assertRaises(ValueError):
            panel.set_role_fallback_preferences('semantic', [fingerprint(lm_b1)])

    def test_05_prerun_readiness_view_tool_permissions_and_codex_bican_honest_unavailable(self):
        """Req 1, 5, 6: Pre-run readiness view (incl. unenrolled worker), clear tool permissions, Codex/Bican unavailable."""
        dlg = GoalDialog()
        self.addCleanup(dlg.close)

        # Tool permissions summary explains role execution boundaries clearly.
        summary_txt = dlg.tool_permissions_summary.text()
        self.assertIn('planner=planlar', summary_txt)
        self.assertIn('analyst=izinli statik araçları çalıştırır', summary_txt)
        self.assertIn('Hedef ikili çalıştırılmaz', summary_txt)

        # Restricting tools updates readiness view live; empty allowlist raises error.
        dlg.tool_allowlist_group.setChecked(True)
        for op_name, cb in dlg.tool_allowlist_checks.items():
            cb.setChecked(op_name in ('headers', 'strings', 'functions'))
        self.assertIn('Kısıtlı (3/7)', dlg.readiness_label.text())
        for cb in dlg.tool_allowlist_checks.values():
            cb.setChecked(False)
        with self.assertRaises(ValueError):
            dlg.selected_allowed_tools()

        # Codex/Bican remains OFF, disabled, honest unavailable, zero credential read.
        gw = probe_codex_gateway_status()
        self.assertFalse(gw['gateway_available'])
        self.assertFalse(gw['credentials_read'])
        self.assertEqual(gw['status'], GATEWAY_STATUS_BLOCKED)
        self.assertFalse(dlg.codex_intervention_box.isChecked())
        self.assertFalse(dlg.codex_intervention_box.isEnabled())
        self.assertIn('BAĞLI DEĞİL / KULLANILAMIYOR', dlg.readiness_label.text())

        # Unenrolled VM114-like metadata is treated honestly as unavailable without any network probe!
        unenrolled_readiness = build_prerun_readiness_summary(
            provider='lmstudio',
            base='http://127.0.0.1:1234',
            model='gemma4-12b',
            lmstudio_state={'status': 'loaded', 'models': ('gemma4-12b',)},
            role_policy_enabled=True,
            role_models={'planner': 'lmstudio/gemma4-12b'},
            validation_ok=True,
            validation_issues=[],
            all_local_tools=('headers', 'strings', 'functions'),
            native_dispatch_limit=2,
            lab_context={'selection': {'binding': {'lab_id': 'vm114-linux', 'worker': {'status': 'not_enrolled'}}}},
            codex_status=gw,
            auto_fallback=False,
            cloud_transfer={'allow_goal': False, 'allow_task_scope': False, 'allow_excerpts': False},
        )
        self.assertIn('Worker not enrolled', unenrolled_readiness['text'])
        self.assertIn('KULLANILAMIYOR', unenrolled_readiness['text'])


if __name__ == '__main__':
    unittest.main()
