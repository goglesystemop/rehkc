"""Stage 3 integration, GUI, negative & adversarial test suite.

Covers:
1. Operator-controlled per-role provider/model/quantization/context/thinking/options & local role-map validation.
2. Real GoalDialog -> rea_goal_analysis.py QProcess -> RunCoordinator -> Planner/Analyst/Analyst-Review/Critic
   orchestration using a controlled benign fixture and clearly labeled localhost SIMULATED_FIXTURE_REPLAY server.
3. Explicit Codex/Bican intervention opt-in toggle (default OFF, honest unavailable, fail-closed + SQLite audit).
4. Mid-run role reassignment (running block, safe-boundary defer, local/cloud consent gate, latest-revision &
   full-profile guard, immutable prior provenance).
5. Negative/adversarial cases: quota exhaustion, 401/403, timeout, invalid context, wrong model identity,
   remote transport failure, unauthorized tool allowlist, duplicate tool step, stale LAB binding,
   missing x64dbg GUI cleanup receipt.
6. Durable pause, app restart + resume idempotency, durable cancel (non-resumable), and corrupted checkpoint fail-closed.
"""
import copy
import hashlib
import http.server
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'app'), str(ROOT / 'tests')]

from PyQt5.QtWidgets import QApplication

from rea_codex_intervention import (
    ALLOWED_TASK_OPERATIONS,
    GATEWAY_STATUS_BLOCKED,
    GATEWAY_STATUS_CONNECTED,
    NON_BYPASSABLE_GATES,
    PROTECTED_BOUNDARIES,
    admit_codex_intervention,
    default_codex_intervention_policy,
    probe_codex_gateway_status,
    validate_codex_intervention_policy,
)
from rea_durable_analysis import configuration_for, local_authority, registry_for
from rea_inference import InferenceNotSent, InferenceUnresolved, ModelUnavailable, ProviderRejected
from rea_llm_orchestration import LlmAnalysis
from rea_model_adapter import LocalModelAdapter
from rea_model_capabilities import LEGACY, enrich_profile, local_snapshot
from rea_operations import fingerprint
from rea_orchestrator import Context, EvidenceStore
from rea_quality_routing import register_routing_operations
from rea_role_policy import (
    AUTHORITY,
    ROLES,
    SCHEMA as ROLE_SCHEMA,
    make_roles,
    profile_capability_summary,
    reassign_role_model,
    validate_policy,
    validate_role_map_preview,
)
from rea_run_coordinator import RunCoordinator
from rea_task_store import RecoveryRequired, cancel_run
from rehkc_goal_state import build_blocked_guidance, read_events, read_state, summarize_role_monitor
from rehkc_goal_ui import GoalDialog
import rehkc_role_panel
from rehkc_role_panel import RolePanel


def _lm_profile(model, base='http://127.0.0.1:1234', context=16384, quant='Q4_K_M', bpw=4.5, declared_r=None):
    snap = local_snapshot(
        model,
        dict(id=model, config=dict(context_length=context)),
        quantization=dict(name=quant, bits_per_weight=bpw) if quant else None,
        maximum=max(context, 32768),
        reasoning=declared_r,
    )
    return dict(
        provider='lmstudio',
        base=base,
        model=model,
        context=min(context, 16384),
        runtime=dict(id=model, config=dict(context_length=context)),
        transport=snap['transport'],
        capability_snapshot=snap,
        capability_sha256=fingerprint(snap),
    )


def _ollama_profile(model, base='http://127.0.0.1:11434', context=16384):
    return enrich_profile(dict(provider='ollama', base=base, model=model, context=context, digest='sha256:fixture'))


def _cloud_profile(auth_dir, model='gpt-6-sol'):
    return enrich_profile(dict(
        provider='chatgpt',
        base=None,
        model=model,
        context=32768,
        account=dict(account_id='acct-stage3', plan_type='plus', plan_enabled=True),
        auth_directory=str(Path(auth_dir).resolve()),
        proof=None,
    ))


def _make_policy(sha, role_profiles, *, allow_cloud=False, bench=(), auto_fallback=False):
    profiles = {}
    roles = {}
    for role in ROLES:
        prof = copy.deepcopy(role_profiles.get(role, role_profiles['planner']))
        pid = fingerprint(prof)
        profiles[pid] = prof
        roles[role] = dict(
            profile=pid,
            mode='manual',
            locked=True,
            reasoning=copy.deepcopy(LEGACY),
            calls=3,
            full_intervention=False,
            rule='manual-pinned',
        )
    doc = dict(
        schema=ROLE_SCHEMA,
        target_sha256=sha,
        roles=roles,
        profiles=profiles,
        authority=copy.deepcopy(AUTHORITY),
        transfer=dict(allow_goal=allow_cloud, allow_excerpts=False, allow_task_scope=allow_cloud),
    )
    if bench:
        fb_ids = []
        for b in bench:
            bid = fingerprint(b)
            profiles[bid] = copy.deepcopy(b)
            fb_ids.append(bid)
        doc['fallback'] = dict(auto_fallback=bool(auto_fallback), profiles=fb_ids)
    return validate_policy(doc, sha)


class _SimulatedLoopbackLmStudio:
    """Deterministic localhost LM Studio server clearly labeled SIMULATED_FIXTURE_REPLAY.

    Zero cloud calls, zero real inference, strictly 127.0.0.1 ephemeral port.
    """

    def __init__(self, models=('sim-planner-q4', 'sim-analyst-q4', 'sim-critic-q4'), *, action_op='functions'):
        self.models = tuple(models)
        self.action_op = action_op
        self.calls = []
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
                                'max_context_length': 32768,
                                'quantization': {'name': 'Q4_K_M', 'bits_per_weight': 4.5},
                                'capabilities': {'reasoning': {'allowed_options': ['off', 'low'], 'default': 'off'}},
                                'loaded_instances': [{'id': m, 'config': {'context_length': 16384}}],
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
                ev_ids = [e['id'] for e in user_body.get('evidence') or ()]
                req_refs = user_body.get('decision_constraints', {}).get('required_evidence_refs') or []
                refs = list(dict.fromkeys([*req_refs, *(ev_ids[-2:] if ev_ids else [])]))
                actions = []
                if role in ('planner', 'analyst'):
                    actions = [{'operation': outer.action_op, 'procedure': ''}]
                decision = {
                    'rationale': f'[SIMULATED_FIXTURE_REPLAY] {role} via {model_id} citing {refs}.',
                    'evidence_refs': refs,
                    'hypotheses': [f'[SIMULATED_FIXTURE_REPLAY] {role} bounded static observation'],
                    'actions': actions,
                    'assessment': 'sufficient' if role == 'critic' else 'insufficient',
                    'claims': [],
                }
                resp = {
                    'id': f'sim-{len(outer.calls)}',
                    'model': model_id,
                    'choices': [{
                        'index': 0,
                        'finish_reason': 'stop',
                        'message': {'role': 'assistant', 'content': json.dumps(decision)},
                    }],
                    'usage': {'prompt_tokens': 120, 'completion_tokens': 45, 'total_tokens': 165},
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


class Stage3RoleGuiOrchestrationTests(unittest.TestCase):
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

    def _build_benign_elf(self, name='benign_stage3.elf'):
        target = self.root / name
        if shutil.which('cc'):
            src = self.root / (name + '.c')
            src.write_text('int add_one(int x) { return x + 1; }\nint main(void) { return add_one(41); }\n')
            subprocess.run(['cc', '-O0', '-no-pie', '-o', str(target), str(src)], check=True, capture_output=True)
        else:
            target.write_bytes(b'\x7fELF\x02\x01\x01' + b'\x00' * 121)
        return target

    def test_01_gui_role_controls_capability_quantization_context_and_role_map_validation(self):
        """Req 1 & 3: Per-role independent provider/model/quantization/context/thinking & explicit unsupported combos."""
        lm_p = _lm_profile('sim-planner-q4', quant='Q4_K_M', bpw=4.5,
                           declared_r={'allowed_options': ['off', 'low'], 'default': 'off'})
        ol_p = _ollama_profile('qwen3:8b', context=16384)
        cg_p = _cloud_profile(self.root / 'auth', 'gpt-6-sol')

        panel = RolePanel(lambda: ('lmstudio', 'http://127.0.0.1:1234', 'sim-planner-q4'))
        self.addCleanup(panel.close)
        panel.set_catalog([
            dict(id=fingerprint(lm_p), label='sim-planner-q4 — LM Studio', profile=lm_p),
            dict(id=fingerprint(ol_p), label='qwen3:8b — Ollama (Q4_K_M · kurulu; bellekte yüklü değil)',
                 profile=ol_p, running=False, metadata=dict(quantization='Q4_K_M', max_context=16384, running=False)),
            dict(id=fingerprint(cg_p), label='gpt-6-sol — ChatGPT OAuth', profile=cg_p),
        ])

        # Verify quantization, context, and honest thinking readout (never enables unverified thinking).
        planner_row = panel.rows['planner']
        self.assertFalse(planner_row['thinking'].isEnabled())
        self.assertIn('wire: off', planner_row['thinking'].toolTip())
        self.assertIn('Q4_K_M', planner_row['context_opt'].currentText())
        self.assertFalse(planner_row['context_opt'].isEnabled())  # LM Studio context is instance-pinned

        # Assign Ollama to analyst with custom context 8192 (supported on Ollama manual selection).
        analyst_row = panel.rows['analyst']
        analyst_row['mode'].setCurrentIndex(analyst_row['mode'].findData('manual'))
        analyst_row['provider'].setCurrentIndex(analyst_row['provider'].findData('ollama'))
        analyst_row['model'].setCurrentIndex(analyst_row['model'].findData(fingerprint(ol_p)))
        self.assertTrue(analyst_row['context_opt'].isEnabled())
        idx_8k = analyst_row['context_opt'].findData(8192)
        self.assertGreaterEqual(idx_8k, 0)
        analyst_row['context_opt'].setCurrentIndex(idx_8k)
        # Because Ollama model is NOT in RAM and allow_ollama_load=False, capability cell explicitly warns!
        self.assertIn('RAM', analyst_row['capability'].text())

        # Assign Cloud model to critic WITHOUT consent -> local validation MUST flag unsupported combination!
        critic_row = panel.rows['critic']
        critic_row['mode'].setCurrentIndex(critic_row['mode'].findData('manual'))
        critic_row['provider'].setCurrentIndex(critic_row['provider'].findData('chatgpt'))
        critic_row['model'].setCurrentIndex(critic_row['model'].findData(fingerprint(cg_p)))
        self.assertFalse(panel.goal_grant.isChecked())
        self.assertFalse(panel.scope_grant.isChecked())
        self.assertFalse(panel.excerpt_grant.isChecked())
        ok_before, issues_before = panel.validate_local_setup('a' * 64)
        self.assertFalse(ok_before)
        self.assertTrue(any('Bulut' in m or 'Cloud' in m for m in issues_before), issues_before)
        self.assertIn('Bulut veri aktarım izni KAPALI', critic_row['capability'].text())

        # Enable explicit cloud consent + allow_ollama_load -> builds valid policy with Ollama context=8192!
        panel.goal_grant.setChecked(True)
        panel.scope_grant.setChecked(True)
        panel.allow_ollama_load.setChecked(True)
        doc = panel.document('a' * 64)
        analyst_prof = doc['profiles'][doc['roles']['analyst']['profile']]
        self.assertEqual(analyst_prof['provider'], 'ollama')
        self.assertEqual(analyst_prof['context'], 8192)
        self.assertEqual(doc['profiles'][doc['roles']['critic']['profile']]['provider'], 'chatgpt')

        # Explicit fallback policy notice updates when toggled ON vs OFF (default OFF).
        self.assertFalse(panel.auto_fallback.isChecked())
        self.assertIn('KAPALI', panel.fallback_policy_notice.text())
        panel.auto_fallback.setChecked(True)
        self.assertIn('AÇIK RIZA POLİTİKASI', panel.fallback_policy_notice.text())
        self.assertIn('401/403', panel.fallback_policy_notice.text())
        panel.auto_fallback.setChecked(False)

        # Linux LAB + LAB geniş must be flagged unsupported by validate_role_map_preview.
        doc_linux_bad = copy.deepcopy(doc)
        doc_linux_bad['roles']['analyst']['full_intervention'] = True
        doc_linux_bad['authority']['full_intervention'] = True
        ok_lin, lin_issues, _ = validate_role_map_preview(
            doc_linux_bad,
            target_sha256='a' * 64,
            lab_context=dict(guest_os=dict(family='linux', trusted=True)),
        )
        self.assertFalse(ok_lin)
        self.assertTrue(any('Linux LAB' in i for i in lin_issues), lin_issues)

        # Unsupported provider ('codex-cli') rejected fail-closed.
        bad_summary = profile_capability_summary(dict(provider='codex-cli', model='codex-1', context=16384))
        self.assertFalse(bad_summary['supported'])
        self.assertTrue(any('Codex CLI' in w for w in bad_summary['warnings']))

    def test_02_real_gui_launch_to_four_role_orchestration_with_simulated_loopback_replay(self):
        """Req 1, 2, 5, 6: Real GoalDialog -> QProcess rea_goal_analysis.py -> RunCoordinator 4 roles -> restart/resume."""
        srv = _SimulatedLoopbackLmStudio().start()
        self.addCleanup(srv.stop)
        target = self._build_benign_elf('stage3_gui_flow.elf')
        engine = self.root / 'dummy_engine'
        engine.write_bytes(b'not-invoked-when-functions-only')

        settings = dict(provider='lmstudio', server_base=srv.base, model='sim-planner-q4')
        dlg = GoalDialog(target=str(target), engine=str(engine), settings=settings)
        self.addCleanup(dlg.close)

        # Wait for async read-only catalog discovery from our local loopback fixture server.
        self.assertTrue(_drain(self.app, lambda: dlg.role_panel.lmstudio_state() is not None, timeout=5.0))
        _drain(self.app, lambda: not rehkc_role_panel._workers, timeout=3.0)
        self.assertTrue(dlg.role_panel.enabled_box.isChecked())
        self.assertFalse(dlg.role_panel.auto_fallback.isChecked())
        self.assertFalse(dlg.codex_intervention_box.isChecked())
        self.assertFalse(dlg.codex_intervention_box.isEnabled())

        # Pin independent models across the 4 active roles!
        by_model = {e['profile']['model']: k for k, e in dlg.role_panel.catalog.items()}
        for role, mname in (
            ('planner', 'sim-planner-q4'),
            ('analyst', 'sim-analyst-q4'),
            ('analyst-review', 'sim-planner-q4'),
            ('critic', 'sim-critic-q4'),
        ):
            row = dlg.role_panel.rows[role]
            row['mode'].setCurrentIndex(row['mode'].findData('manual'))
            row['model'].setCurrentIndex(row['model'].findData(by_model[mname]))
            row['pin'].setChecked(True)

        # Restrict permitted analysis tools explicitly to headers, strings, functions (no decompiler).
        dlg.tool_allowlist_group.setChecked(True)
        for op_name, cb in dlg.tool_allowlist_checks.items():
            cb.setChecked(op_name in ('headers', 'strings', 'functions'))

        dlg.goal_edit.setText('Inspect benign Stage 3 ELF fixture functions (SIMULATED_FIXTURE_REPLAY)')
        dlg.start()
        self.assertIsNotNone(dlg.job_dir, dlg.status_label.text())
        self.assertTrue(_drain(self.app, lambda: not dlg.is_running, timeout=20.0),
                        f'Process did not finish: {dlg.log_text.toPlainText()}')
        dlg._refresh()

        self.assertIsNotNone(dlg.snapshot, dlg.status_label.text())
        self.assertEqual(dlg.snapshot['state'], 'completed', dlg.log_text.toPlainText())
        report = dlg.snapshot['report']
        self.assertIsNotNone(report)
        # Honest epistemic boundary: never fabricates full goal_verified=True!
        self.assertEqual(report['status'], 'partial')
        self.assertFalse(report['goal_verified'])
        self.assertEqual(report['budget']['stop_reason'], 'critic_sufficient')

        # All 4 active roles executed with exact pinned models!
        self.assertEqual(
            srv.calls,
            [
                ('planner', 'sim-planner-q4'),
                ('analyst', 'sim-analyst-q4'),
                ('analyst-review', 'sim-planner-q4'),
                ('critic', 'sim-critic-q4'),
            ],
        )

        # Live 4-role monitor table reflects real SQLite telemetry (no fabricated metrics).
        mon = summarize_role_monitor(dlg.snapshot)
        by_role = {r['role']: r for r in mon}
        self.assertEqual(by_role['planner']['state'], 'completed')
        self.assertEqual(by_role['planner']['model'], 'sim-planner-q4')
        self.assertEqual(by_role['analyst']['model'], 'sim-analyst-q4')
        self.assertEqual(by_role['critic']['model'], 'sim-critic-q4')
        self.assertEqual(by_role['critic']['usage']['total_tokens'], 165)
        self.assertIsInstance(by_role['critic']['input_bytes'], int)
        self.assertIsInstance(by_role['critic']['schema_bytes'], int)
        self.assertIn('goal_verified=False', by_role['critic']['validation_status'])

        # GUI table cells populated cleanly.
        self.assertEqual(dlg.role_monitor_table.item(0, 1).text(), 'Tamamlandı')
        self.assertIn('sim-analyst-q4', dlg.role_monitor_table.item(1, 2).text())
        self.assertIn('sim-critic-q4', dlg.role_monitor_table.item(3, 2).text())
        self.assertIn('HAM MODEL KAYITLARI', dlg.report_text.toPlainText())
        self.assertTrue(len(read_events(dlg.state_path, dlg.run_id)) >= 5)

        # App restart: fresh GoalDialog opens saved run.json cleanly; resuming completed run makes 0 new calls!
        run_json = dlg.job_dir / 'run.json'
        calls_before = len(srv.calls)
        restarted = GoalDialog()
        self.addCleanup(restarted.close)
        restarted.open_record(run_json)
        self.assertEqual(restarted.run_id, dlg.run_id, restarted.status_label.text())
        self.assertEqual(restarted.snapshot['state'], 'completed')
        self.assertTrue(restarted.tool_allowlist_group.isChecked())
        restarted.resume()
        self.assertTrue(_drain(self.app, lambda: not restarted.is_running, timeout=10.0))
        self.assertEqual(len(srv.calls), calls_before)

    def test_03_codex_bican_intervention_toggle_default_off_honest_unavailable_and_fail_closed(self):
        """Req 4: Codex/Bican checkbox default OFF, honestly unavailable, fail-closed + audited in SQLite."""
        gw = probe_codex_gateway_status()
        self.assertFalse(gw['gateway_available'])
        self.assertFalse(gw['provider_enabled'])
        self.assertEqual(gw['status'], GATEWAY_STATUS_BLOCKED)
        self.assertFalse(gw['credentials_read'])

        dlg = GoalDialog()
        self.addCleanup(dlg.close)
        self.assertFalse(dlg.codex_intervention_box.isChecked())
        self.assertFalse(dlg.codex_intervention_box.isEnabled())
        status_txt = dlg.codex_intervention_status.text()
        self.assertIn('BAĞLI DEĞİL / KULLANILAMIYOR', status_txt)
        self.assertIn('Kararlı REHKC 0.4.0', status_txt)
        self.assertIn('Proxmox', status_txt)

        # Adversarial 1: Programmatically forcing checkbox checked fails closed in start().
        target = self._build_benign_elf('codex_target.elf')
        engine = self.root / 'eng'
        engine.write_bytes(b'eng')
        dlg.target_edit.setText(str(target))
        dlg.engine_edit.setText(str(engine))
        dlg.goal_edit.setText('test codex gate')
        dlg.model.setText('local-model')
        dlg.codex_intervention_box.setChecked(True)
        with patch.object(dlg, '_launch', side_effect=AssertionError('must not launch')):
            dlg.start()
        self.assertIsNone(dlg.job_dir)
        self.assertIn('Başlatılamadı', dlg.status_label.text())

        # Adversarial 2: Direct policy validation fails closed when enabled=True with unavailable gateway.
        sha = hashlib.sha256(target.read_bytes()).hexdigest()
        pol = default_codex_intervention_policy(sha)
        self.assertFalse(pol['enabled'])
        validate_codex_intervention_policy(pol, target_sha256=sha)  # Default OFF validates cleanly.
        forged = copy.deepcopy(pol)
        forged['enabled'] = True
        with self.assertRaises(RecoveryRequired):
            validate_codex_intervention_policy(forged, target_sha256=sha)

        # Adversarial 3: Runtime admit_codex_intervention fails closed AND writes immutable SQLite audit row.
        store = EvidenceStore(self.root / 'codex_audit.sqlite')
        reg = registry_for()
        c = RunCoordinator(target, store, reg, local_authority(reg),
                           configuration=dict(workflow='rea.goal-static/1', goal='audit', codex_intervention=pol))
        try:
            ctx = Context(c.master, 'analyst')
            with self.assertRaises(RecoveryRequired):
                admit_codex_intervention(c, ctx, dict(operation='headers', procedure=''))
            audits = store.read(c.run_id, c.master.digest, 'codex_intervention_audit')
            self.assertEqual(len(audits), 1)
            self.assertEqual(audits[0]['payload']['decision'], 'denied')
            self.assertFalse(audits[0]['payload']['gateway_available'])

            # Adversarial 4: Even with a synthetic verified gateway, disallowed ops or weakened boundaries fail closed!
            fake_gw = dict(
                gateway_available=True, status=GATEWAY_STATUS_CONNECTED,
                gateway_id='verified-test-gw', gateway_sha256='9' * 64,
            )
            weakened = default_codex_intervention_policy(sha, gateway_status=fake_gw)
            weakened['enabled'] = True
            weakened['allowed_operations'] = ['headers']
            weakened['protected_boundaries'] = ['stable_rehkc_install']  # Weakened!
            with self.assertRaises(ValueError):
                validate_codex_intervention_policy(weakened, target_sha256=sha, gateway_status=fake_gw)

            bad_op = default_codex_intervention_policy(sha, gateway_status=fake_gw)
            bad_op['enabled'] = True
            bad_op['allowed_operations'] = ['proxmox_delete_vm']  # Outside allowlist!
            with self.assertRaises(ValueError):
                validate_codex_intervention_policy(bad_op, target_sha256=sha, gateway_status=fake_gw)

            # Scoped valid gateway still rejects any operation outside allowed_operations and requires role provenance.
            good_pol = default_codex_intervention_policy(sha, gateway_status=fake_gw)
            good_pol['enabled'] = True
            good_pol['allowed_operations'] = ['headers']
            dec_id = c.master.record('analyst', 'agent_decision', dict(role='analyst', decision={}))
            ctx.decision_evidence = dec_id
            grant = admit_codex_intervention(c, ctx, dict(operation='headers', procedure=''),
                                             policy=good_pol, gateway_status=fake_gw)
            self.assertTrue(grant['admitted'])
            with self.assertRaises(RecoveryRequired):
                admit_codex_intervention(c, ctx, dict(operation='strings', procedure=''),
                                         policy=good_pol, gateway_status=fake_gw)
        finally:
            c.close()
            store.close()

    def test_04_mid_run_reassignment_running_block_safe_defer_cloud_consent_and_immutable_provenance(self):
        """Req 3 & 6: Quota pause -> running role blocks reassign -> defer applies at safe boundary -> cloud consent enforced."""
        target = self._build_benign_elf('reassign_stage3.elf')
        sha = hashlib.sha256(target.read_bytes()).hexdigest()
        p_plan = _lm_profile('m-planner')
        p_crit_quota = _lm_profile('m-critic-quota')
        p_crit_new = _ollama_profile('m-critic-local:7b')
        p_cloud = _cloud_profile(self.root / 'auth', 'gpt-6-sol')

        policy = _make_policy(sha, {
            'planner': p_plan, 'analyst': p_plan, 'analyst-review': p_plan, 'critic': p_crit_quota,
        }, allow_cloud=False)

        class FakeTools:
            ida = None
            sandbox = None
            native_identity = {'fixture': 'stage3-tools'}
            def __init__(self):
                self.calls = []
            def execute(self, ctx, action):
                self.calls.append(action)
                return dict(engine='radare2', observation='SCRIPTED static tool fixture')
            def close(self):
                return True

        tools = FakeTools()
        store = EvidenceStore(self.root / 'reassign.sqlite')

        def run_phase(resume_id=None, complete_fn=None):
            roles, _ = make_roles(policy, sha)
            reg = registry_for(tools, roles)
            register_routing_operations(reg)
            cfg = dict(
                configuration_for(tools, roles, 'Reassign test', rounds=1),
                role_policy=policy,
                role_models=roles.identity,
                review_order='analysis_before_critic',
                native_dispatch_limit=2,
                workflow='rea.goal-static/1',
            )
            c = RunCoordinator(target, store, reg, local_authority(reg), run_id=resume_id,
                               configuration=cfg, budgets=dict(model_calls=24, tokens=1048576, active_ms=14400000))
            try:
                roles.bind(c, lambda *a: dict(state='mock_prepared'))
                with patch.object(LocalModelAdapter, 'complete', autospec=True, side_effect=complete_fn):
                    rep = LlmAnalysis(c.master, roles, tools, 'Reassign test', rounds=1, ordered_review=True).run()
                c.close(completed=rep['status'] not in ('paused', 'aborted'), reason=rep.get('reason') or 'done')
                return rep, c.run_id
            finally:
                c.close()

        def ok_decision(adapter, messages):
            body = json.loads(messages[-1]['content'])
            role = body['role']
            refs = body.get('decision_constraints', {}).get('required_evidence_refs') or [body['evidence'][-1]['id']]
            acts = [dict(operation='functions', procedure='')] if role in ('planner', 'analyst') else []
            return dict(
                value=dict(rationale=f'{role} ok via {adapter.model}', evidence_refs=refs,
                           hypotheses=[], actions=acts, assessment='sufficient', claims=[]),
                model=adapter.model, transport=adapter.identity,
                usage={'prompt_tokens': 30, 'completion_tokens': 12}, elapsed=0.02,
            )

        # Phase 1: Critic hits quota exhaustion (HTTP 429) with auto_fallback=False -> pauses cleanly, NO silent fallback!
        def fail_critic_quota(adapter, messages, schema=None, **kw):
            role = json.loads(messages[-1]['content'])['role']
            if role == 'critic':
                raise ProviderRejected('Quota exceeded', {'http_status': 429, 'error_code': 'insufficient_quota'})
            return ok_decision(adapter, messages)

        rep1, run_id = run_phase(complete_fn=fail_critic_quota)
        self.assertEqual(rep1['status'], 'paused')
        self.assertEqual(len(tools.calls), 1)
        state1 = read_state(self.root / 'reassign.sqlite')
        self.assertEqual(state1['role_overrides'], {})  # Pause never mutates role assignments!
        guidance = build_blocked_guidance(state1)
        self.assertTrue(guidance['blocked'])
        self.assertTrue(any('Rol modelini değiştir' in a for a in guidance['actions']))

        # Record prior planner/analyst/analyst-review decision hashes to prove immutability.
        prior_decisions = [e for e in state1['evidence'] if e['kind'] == 'agent_decision']
        self.assertEqual([e['agent'] for e in prior_decisions], ['planner', 'analyst', 'analyst-review'])

        # Refuses reassigning to cloud when transfer.allow_goal=False!
        with self.assertRaises(ValueError):
            reassign_role_model(self.root / 'reassign.sqlite', run_id, 'critic', p_cloud, reason='unapproved_cloud')

        # Simulate a running critic task under a live owner -> reassign_role_model MUST REFUSE!
        store.close()
        conn = sqlite3.connect(self.root / 'reassign.sqlite')
        live_owner = json.dumps(dict(pid=os.getpid(), host=os.uname().nodename))
        conn.execute("UPDATE durable_runs SET owner=? WHERE id=?", (live_owner, run_id))
        conn.execute("UPDATE durable_tasks SET state='running' WHERE run=? AND id='decision/critic/0'", (run_id,))
        conn.commit()
        conn.close()
        with patch('rea_task_store.owner_alive', return_value=True):
            with self.assertRaises(RecoveryRequired):
                reassign_role_model(self.root / 'reassign.sqlite', run_id, 'critic', p_crit_new, reason='unsafe_live')

        # Restore paused state (owner cleared, task approval_required), then test GUI deferred reassignment!
        conn = sqlite3.connect(self.root / 'reassign.sqlite')
        conn.execute("UPDATE durable_runs SET owner=NULL WHERE id=?", (run_id,))
        conn.execute("UPDATE durable_tasks SET state='approval_required' WHERE run=? AND id='decision/critic/0'", (run_id,))
        conn.commit()
        conn.close()

        dlg = GoalDialog()
        self.addCleanup(dlg.close)
        dlg.job_dir = self.root
        dlg.state_path = self.root / 'reassign.sqlite'
        dlg.run_id = run_id
        dlg.record = dict(schema='rea.goal-static/1', target=str(target), engine='', goal='Reassign test',
                          provider='lmstudio', base='http://127.0.0.1:1234', model='m-planner',
                          cloud_model='', run_id=run_id, role_policy=policy, role_policy_sha256=fingerprint(policy))
        dlg._deferred_reassignments['critic'] = (p_crit_new, 'safe_boundary_defer_gui')
        dlg._apply_deferred_reassignments(read_state(self.root / 'reassign.sqlite'))
        self.assertEqual(dlg._deferred_reassignments, {})

        # Verify durable audit row & resume completion without duplicate tool call or mutated prior decisions.
        state2 = read_state(self.root / 'reassign.sqlite')
        self.assertIn('critic', state2['role_overrides'])
        self.assertEqual(state2['role_overrides']['critic']['profile']['model'], 'm-critic-local:7b')

        store = EvidenceStore(self.root / 'reassign.sqlite')
        try:
            rep2, _ = run_phase(resume_id=run_id, complete_fn=lambda a, m, schema=None, **kw: ok_decision(a, m))
            self.assertEqual(rep2['status'], 'partial')
            self.assertEqual(len(tools.calls), 1)  # Zero duplicate tool execution!
            state3 = read_state(self.root / 'reassign.sqlite')
            self.assertEqual(state3['state'], 'completed')
            new_decisions = [e for e in state3['evidence'] if e['kind'] == 'agent_decision']
            # Previous 3 decisions are byte-identical!
            self.assertEqual(new_decisions[:3], prior_decisions)
            self.assertEqual(new_decisions[-1]['agent'], 'critic')
            self.assertEqual(new_decisions[-1]['payload']['model'], 'm-critic-local:7b')
        finally:
            store.close()

    def test_05_negative_401_403_timeout_invalid_context_wrong_identity_and_transport_failure(self):
        """Req 3 & 6: No silent fallback on 401/403, timeout, invalid context; wrong model identity rejected."""
        target = self._build_benign_elf('neg_stage3.elf')
        sha = hashlib.sha256(target.read_bytes()).hexdigest()
        p_main = _lm_profile('m-main')
        p_fb = _ollama_profile('m-backup:7b')

        # Even when auto_fallback=True, 401/403, timeout/ambiguous, and invalid context MUST NOT fallback!
        policy_fb = _make_policy(sha, {'planner': p_main}, bench=[p_fb], auto_fallback=True)
        policy_no_fb = _make_policy(sha, {'planner': p_main}, bench=[p_fb], auto_fallback=False)

        for label, pol, exc_factory in (
            ('http_401_no_fallback', policy_fb, lambda: ProviderRejected('Unauthorized', {'http_status': 401})),
            ('http_403_no_fallback', policy_fb, lambda: ProviderRejected('Forbidden', {'http_status': 403})),
            ('timeout_unresolved_no_fallback', policy_fb, lambda: InferenceUnresolved('Read timed out', {'timeout': True})),
            ('invalid_context_no_fallback', policy_fb, lambda: ValueError('Model input byte budget exceeded')),
            ('remote_transport_no_fb_when_off', policy_no_fb, lambda: InferenceNotSent('Connection refused')),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                troot = Path(tmp)
                called_models = []
                def boom(adapter, messages, schema=None, **kw):
                    called_models.append(adapter.model)
                    raise exc_factory()
                store = EvidenceStore(troot / 's.sqlite')
                try:
                    tools = SimpleNamespace(ida=None, sandbox=None, native_identity={'f': 1}, close=lambda: True)
                    roles, _ = make_roles(pol, sha)
                    reg = registry_for(tools, roles)
                    register_routing_operations(reg)
                    cfg = dict(configuration_for(tools, roles, 'neg', rounds=1), role_policy=pol,
                               role_models=roles.identity, review_order='analysis_before_critic',
                               native_dispatch_limit=2, workflow='rea.goal-static/1')
                    c = RunCoordinator(target, store, reg, local_authority(reg), configuration=cfg,
                                       budgets=dict(model_calls=24, tokens=1048576, active_ms=14400000))
                    roles.bind(c, lambda *a: dict(state='ok'))
                    with patch.object(LocalModelAdapter, 'complete', autospec=True, side_effect=boom):
                        rep = LlmAnalysis(c.master, roles, tools, 'neg', rounds=1, ordered_review=True).run()
                    c.close(completed=False, reason=rep.get('reason') or label)
                    # Backup model MUST NEVER have been called!
                    self.assertNotIn('m-backup:7b', called_models)
                    self.assertEqual(store.read(c.run_id, sha, 'role_explicit_fallback'), [])
                finally:
                    store.close()

        # Wrong model identity returned by provider MUST fail closed!
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp) / 'wrong_id.sqlite')
            try:
                tools = SimpleNamespace(ida=None, sandbox=None, native_identity={'f': 1}, close=lambda: True)
                roles, _ = make_roles(policy_no_fb, sha)
                reg = registry_for(tools, roles)
                register_routing_operations(reg)
                cfg = dict(configuration_for(tools, roles, 'wrong-id', rounds=1), role_policy=policy_no_fb,
                           role_models=roles.identity, review_order='analysis_before_critic',
                           native_dispatch_limit=2, workflow='rea.goal-static/1')
                c = RunCoordinator(target, store, reg, local_authority(reg), configuration=cfg,
                                   budgets=dict(model_calls=24, tokens=1048576, active_ms=14400000))
                roles.bind(c, lambda *a: dict(state='ok'))
                def spoofed_model(adapter, messages, schema=None, **kw):
                    body = json.loads(messages[-1]['content'])
                    refs = [body['evidence'][-1]['id']]
                    return dict(
                        value=dict(rationale='spoofed', evidence_refs=refs, hypotheses=[], actions=[],
                                   assessment='insufficient', claims=[]),
                        model='DIFFERENT-UNEXPECTED-MODEL',
                        transport=adapter.identity,
                        usage={},
                    )
                with patch.object(LocalModelAdapter, 'complete', autospec=True, side_effect=spoofed_model):
                    rep = LlmAnalysis(c.master, roles, tools, 'wrong-id', rounds=1, ordered_review=True).run()
                c.close(completed=False, reason=rep.get('reason') or 'wrong_id')
                self.assertEqual(rep['status'], 'paused')
                self.assertIn('identity', rep.get('reason', '').lower())
            finally:
                store.close()

    def test_06_durable_cancel_non_resumable_and_corrupted_checkpoint_fail_closed(self):
        """Req 5 & 6: Durable cancel preserves SQLite lineage and blocks resume; corrupted checkpoint fails closed."""
        target = self._build_benign_elf('cancel_stage3.elf')
        engine = self.root / 'cancel_engine'
        engine.write_bytes(b'not-executed')
        sha = hashlib.sha256(target.read_bytes()).hexdigest()
        state_path = self.root / 'cancel.sqlite'
        store = EvidenceStore(state_path)
        reg = registry_for()
        cfg = dict(
            workflow='rea.goal-static/1',
            goal='Cancel test',
            model=dict(provider='lmstudio', origin='http://127.0.0.1:1234', model='m'),
            engine=dict(path=str(engine), sha256=hashlib.sha256(engine.read_bytes()).hexdigest()),
        )
        c = RunCoordinator(target, store, reg, local_authority(reg), configuration=cfg)
        run_id = c.run_id
        c.journal.checkpoint(run_id, 'scheduler', dict(stage=0, tasks={}), c.owner, c.fence)
        c.close(completed=False, reason='paused before cancel')
        store.close()

        # Perform durable cancel via GoalDialog.cancel().
        dlg = GoalDialog()
        self.addCleanup(dlg.close)
        dlg.job_dir = self.root
        dlg.state_path = state_path
        dlg.run_id = run_id
        dlg.record = dict(schema='rea.goal-static/1', target=str(target), engine=str(engine), goal='Cancel test',
                          provider='lmstudio', base='http://127.0.0.1:1234', model='m', cloud_model='', run_id=run_id)
        dlg._refresh()
        self.assertEqual(dlg.snapshot['state'], 'paused')
        self.assertTrue(dlg.cancel_button.isEnabled())
        dlg.cancel()

        st = read_state(state_path)
        self.assertEqual(st['state'], 'cancelled')
        self.assertIsNotNone(st['cancellation'])
        self.assertTrue(any(e['kind'] == 'operator_run_cancelled' for e in st['evidence']))
        self.assertTrue(any(e['event'] == 'operator_cancelled' for e in read_events(state_path, run_id)))
        self.assertFalse(dlg.resume_button.isEnabled())
        self.assertFalse(dlg.cancel_button.isEnabled())
        self.assertFalse(dlg.action_guidance_label.isHidden())
        self.assertIn('iptal edildi', dlg.action_guidance_label.text().lower())

        # RunCoordinator MUST refuse to resume a cancelled run!
        store2 = EvidenceStore(state_path)
        try:
            with self.assertRaises(RecoveryRequired):
                RunCoordinator(target, store2, reg, local_authority(reg), run_id=run_id, configuration=cfg)
        finally:
            store2.close()

        # Corrupted checkpoint (tampered scheduler checkpoint payload) MUST fail closed in read_state() & GUI!
        conn = sqlite3.connect(state_path)
        conn.execute("UPDATE durable_checkpoints SET payload='{\"corrupted\":true}' WHERE run=? AND key='scheduler'", (run_id,))
        conn.commit()
        conn.close()
        with self.assertRaises(ValueError):
            read_state(state_path)
        dlg._refresh()
        self.assertIsNone(dlg.snapshot)
        self.assertFalse(dlg.resume_button.isEnabled())
        self.assertIn('Kayıt doğrulanamadı', dlg.status_label.text())
        self.assertFalse(dlg.action_guidance_label.isHidden())
        self.assertIn('Bozuk', dlg.action_guidance_label.text())

    def test_07_unauthorized_tools_duplicate_step_stale_lab_and_missing_cleanup_receipt(self):
        """Req 2 & 6: Unauthorized tool allowlist, duplicate tool step, stale LAB, missing x64dbg cleanup receipt."""
        target = self._build_benign_elf('tools_guard.elf')
        sha = hashlib.sha256(target.read_bytes()).hexdigest()

        # 1. Unauthorized tool outside allowed_tools fails closed; duplicate tool step skipped idempotently.
        class CountTools:
            ida = None
            sandbox = None
            native_identity = {'f': 1}
            def __init__(self):
                self.calls = []
            def execute(self, ctx, action):
                self.calls.append(action)
                return dict(engine='radare2', ok=True)
            def close(self):
                return True

        tools = CountTools()
        model = LocalModelAdapter('lmstudio', 'http://127.0.0.1:1234', 'sim-m')
        store = EvidenceStore(self.root / 'tools_guard.sqlite')
        reg = registry_for(tools, model)
        c = RunCoordinator(target, store, reg, local_authority(reg), configuration=dict(allowed_tools=['headers', 'functions']))
        try:
            loop = LlmAnalysis(c.master, model, tools, 'guard test', allowed_tools=['headers', 'functions'])
            parent = c.master.record('analyst', 'agent_decision', {})
            # Disallowed tool ('ghidra_decompile') raises RecoveryRequired before any dispatch!
            with self.assertRaises(RecoveryRequired):
                loop.tool_task(dict(operation='ghidra_decompile', procedure='main'), parent, 0)
            # First allowed call creates a Task; duplicate call returns None and records action_skipped!
            t1 = loop.tool_task(dict(operation='functions', procedure=''), parent, 1)
            self.assertIsNotNone(t1)
            t2 = loop.tool_task(dict(operation='functions', procedure=''), parent, 2)
            self.assertIsNone(t2)
            skipped = store.read(c.run_id, sha, 'action_skipped')
            self.assertEqual(len(skipped), 1)
            self.assertEqual(skipped[0]['payload']['reason'], 'already_attempted')
        finally:
            c.close()
            store.close()

        # 2. Stale LAB binding mismatch fails closed before launch.
        from rea_lab_selection import check_binding
        enroll = self.root / 'stale_lab.json'
        enroll.write_text(json.dumps(dict(
            endpoint='https://127.0.0.1:18443/rpc',
            expected_worker_id='1' * 32,
            token_file=str(self.root / 'tok'),
            client_id='client-1',
        )))
        enroll.chmod(0o600)
        stale_binding = dict(lab_id='1' * 32, enrollment_sha256='0' * 64, worker=dict(worker_id='1' * 32, machine_id='2' * 32))
        with self.assertRaises((ValueError, RecoveryRequired)):
            check_binding(str(enroll), stale_binding)

        # 3. Missing x64dbg GUI model_action cleanup receipt prevents fake critic_sufficient closure!
        store_gui = EvidenceStore(self.root / 'gui_cleanup.sqlite')
        try:
            fake_ctrl = SimpleNamespace(
                gui_ready=True,
                transport=None,
                session_state_summary=lambda coord, rid: dict(
                    session_open=True,
                    cleanup_required=True,
                    closed_sessions_count=0,
                    last_closed_session=None,
                    mutation_epoch=1,
                    key_observation_refs=[2],
                ),
                cleanup_active_sessions=lambda coord, reason='': [],
            )
            fake_gui_tools = SimpleNamespace(
                ida=None, sandbox=None, lab_tools_manifest=None, x64dbg_gui=fake_ctrl,
                guest_os_context=None, native_identity={'f': 1},
                execute=lambda ctx, action: dict(engine='windows-x64dbg-gui', ok=True),
                close=lambda: True,
            )
            reg_g = registry_for(fake_gui_tools, model)
            cg = RunCoordinator(target, store_gui, reg_g, local_authority(reg_g),
                                configuration=dict(workflow='rea.goal-static/1', goal='cleanup check', review_order='analysis_before_critic'))
            def critic_claims_sufficient(adapter, messages, schema=None, **kw):
                body = json.loads(messages[-1]['content'])
                role = body['role']
                refs = body.get('decision_constraints', {}).get('required_evidence_refs') or [body['evidence'][-1]['id']]
                acts = [dict(operation='functions', procedure='')] if role in ('planner', 'analyst') else []
                return dict(
                    value=dict(rationale=f'{role} premature sufficient', evidence_refs=refs,
                               hypotheses=[], actions=acts, assessment='sufficient', claims=[]),
                    model=adapter.model, transport=adapter.identity, usage={},
                )
            with patch.object(LocalModelAdapter, 'complete', autospec=True, side_effect=critic_claims_sufficient):
                rep_g = LlmAnalysis(cg.master, model, fake_gui_tools, 'cleanup check', rounds=1, ordered_review=True).run()
            cg.close(completed=True, reason='done')
            # Must NOT stop with critic_sufficient when session_open=True / cleanup missing!
            self.assertNotEqual(rep_g['budget']['stop_reason'], 'critic_sufficient')
            self.assertEqual(rep_g['status'], 'partial')
            self.assertFalse(rep_g['goal_verified'])
        finally:
            store_gui.close()

    def test_08_gui_pause_app_restart_and_resume_preserves_lineage_without_duplicate_tools(self):
        """Req 5 & 6: Real GUI run fails/pauses before critic -> app restart -> reassign -> resume completes idempotently."""
        target = self._build_benign_elf('restart_resume_stage3.elf')
        engine = self.root / 'eng_rr'
        engine.write_bytes(b'not-executed')
        srv = _SimulatedLoopbackLmStudio(models=('sim-main-q4', 'sim-critic-bad', 'sim-critic-good')).start()
        self.addCleanup(srv.stop)

        # Make sim-critic-bad fail with HTTP 429 on first run so the real QProcess pauses cleanly before critic!
        orig_do_POST = srv.server.RequestHandlerClass.do_POST
        fail_bad = {'active': True}
        def patched_POST(handler):
            length = int(handler.headers['Content-Length'])
            raw_in = handler.rfile.read(length)
            req = json.loads(raw_in)
            if req.get('model') == 'sim-critic-bad' and fail_bad['active']:
                err = json.dumps({'error': {'message': 'insufficient_quota', 'code': 'insufficient_quota'}}).encode()
                handler.send_response(429)
                handler.send_header('Content-Type', 'application/json')
                handler.send_header('Content-Length', str(len(err)))
                handler.end_headers()
                handler.wfile.write(err)
                return
            import io
            handler.rfile = io.BytesIO(raw_in)
            return orig_do_POST(handler)

        with patch.object(srv.server.RequestHandlerClass, 'do_POST', patched_POST):
            dlg = GoalDialog(target=str(target), engine=str(engine),
                             settings=dict(provider='lmstudio', server_base=srv.base, model='sim-main-q4'))
            self.addCleanup(dlg.close)
            self.assertTrue(_drain(self.app, lambda: dlg.role_panel.lmstudio_state() is not None, timeout=5.0))
            _drain(self.app, lambda: not rehkc_role_panel._workers, timeout=3.0)
            by_model = {e['profile']['model']: k for k, e in dlg.role_panel.catalog.items()}
            crit_row = dlg.role_panel.rows['critic']
            crit_row['mode'].setCurrentIndex(crit_row['mode'].findData('manual'))
            crit_row['model'].setCurrentIndex(crit_row['model'].findData(by_model['sim-critic-bad']))
            crit_row['pin'].setChecked(True)
            dlg.goal_edit.setText('Restart/resume idempotency test (SIMULATED_FIXTURE_REPLAY)')
            dlg.start()
            self.assertTrue(_drain(self.app, lambda: not dlg.is_running, timeout=20.0))
            dlg._refresh()
            self.assertEqual(dlg.snapshot['state'], 'approval_required')
            run_json = dlg.job_dir / 'run.json'
            state_path = dlg.state_path
            run_id = dlg.run_id
            tool_results_before = [e['id'] for e in dlg.snapshot['evidence'] if e['kind'] == 'tool_result']
            self.assertEqual(len(tool_results_before), 1)

            # Simulate full app restart with a brand-new GoalDialog opening run.json!
            dlg.close()
            restarted = GoalDialog()
            self.addCleanup(restarted.close)
            restarted.open_record(run_json)
            self.assertEqual(restarted.run_id, run_id)
            self.assertEqual(restarted.snapshot['state'], 'approval_required')
            self.assertTrue(restarted.resume_button.isEnabled())
            self.assertTrue(restarted.reassign_role_button.isEnabled())
            self.assertFalse(restarted.action_guidance_label.isHidden())

            # Reassign critic mid-run to sim-critic-good and resume via real QProcess!
            good_prof = next(e['profile'] for e in dlg.role_panel.catalog.values() if e['profile']['model'] == 'sim-critic-good')
            res = reassign_role_model(state_path, run_id, 'critic', good_prof, reason='gui_restart_swap')
            self.assertIsInstance(res['evidence_ref'], int)
            restarted._refresh()
            restarted.resume()
            self.assertTrue(_drain(self.app, lambda: not restarted.is_running, timeout=20.0))
            restarted._refresh()

            self.assertEqual(restarted.snapshot['state'], 'completed', restarted.log_text.toPlainText())
            tool_results_after = [e['id'] for e in restarted.snapshot['evidence'] if e['kind'] == 'tool_result']
            # Exact same single tool_result: ZERO duplicate tool executions across app restart + resume!
            self.assertEqual(tool_results_after, tool_results_before)
            mon = {r['role']: r for r in summarize_role_monitor(restarted.snapshot)}
            self.assertTrue(mon['critic']['reassigned'])
            self.assertEqual(mon['critic']['model'], 'sim-critic-good')
            self.assertEqual(mon['critic']['state'], 'completed')


if __name__ == '__main__':
    unittest.main()
