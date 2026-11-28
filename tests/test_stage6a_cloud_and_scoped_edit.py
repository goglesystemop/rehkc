"""Stage 6A comprehensive tests:
(A) Reproducible operator-authorized single-fixture live cloud acceptance governance & contracts;
(B) Scoped, reviewable, POSIX race-safe source-code editing mode (`scoped_code_edit`) for
    optional Yardımcı Mühendis (isolated scratch, O_NOFOLLOW/dirfd/hardlink/TOCTOU guards,
    per-hunk approval, AST/JSON static validation, atomic write + backup + rollback,
    disabled-by-default consented promotion, cloud allow_excerpts gate, and real
    GoalDialog -> QProcess -> RunCoordinator -> TaskStore end-to-end verification).

STRICT RULES: ZERO live external cloud calls in unit tests (real live cloud proof runs
separately with explicit operator consent), ZERO Ollama, ZERO credential scraping,
ZERO mutations to live AnkaRe DEV source, stable REHKC 0.4.0, or prior archives.
"""
import copy
import hashlib
import http.server
import io
import json
import os
from pathlib import Path
import stat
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

from PyQt5.QtWidgets import QApplication

from rea_agent_tools import AgentTools
from rea_analysis import digest_file
from rea_chatgpt import ChatGPTStore, ISSUER, PLAN_SCOPES
from rea_cloud_live_acceptance import run_single_provider_live_acceptance
from rea_durable_analysis import configuration_for, local_authority, registry_for
from rea_engineer_code_edit import (
    ANKARE_DEV_REPO_ROOT,
    PROJECT_KIND_ANKARE_DEV,
    PROJECT_KIND_EXTERNAL,
    apply_patch_to_isolated_scratch,
    build_source_edit_config,
    normalize_relative_source_path,
    preview_patch_proposal,
    promote_scratch_file_to_source,
    read_regular_text_file_nofollow,
    register_engineer_code_edit_operations,
    stage_isolated_scratch,
    static_validate_source,
    validate_source_edit_config,
    validate_source_root,
)
from rea_engineer_gateway import (
    ENGINEER_MODES,
    ENGINEER_ROLE,
    MODE_FULL_AUTHORIZED,
    MODE_OFF,
    MODE_SCOPED_CODE_EDIT,
    admit_engineer_patch,
    apply_engineer_patch,
    default_engineer_policy,
    invoke_engineer,
    promote_engineer_patch,
    record_engineer_patch_decision,
    record_engineer_promotion_decision,
    validate_engineer_policy,
)
from rea_model_adapter import LocalModelAdapter
from rea_model_capabilities import enrich_profile, local_snapshot
from rea_operations import fingerprint
from rea_orchestrator import EvidenceStore
from rea_quality_routing import register_routing_operations
from rea_role_policy import ROLES
from rea_run_coordinator import RunCoordinator
from rea_task_store import BudgetExhausted, RecoveryRequired, cancel_run
from rehkc_goal_state import (
    format_evidence_drilldown_text,
    read_state,
    summarize_engineer_activity,
    summarize_evidence_drilldown,
)
from rehkc_goal_ui import GoalDialog


FAKE_OAUTH_ACCESS = 'eyJFAKE_6A_OAUTH_ACCESS_NEVER_LEAK'
FAKE_OAUTH_REFRESH = 'rt_FAKE_6A_OAUTH_REFRESH_NEVER_LEAK'
FAKE_USER_EMAIL = 'synthetic-6a-never-leak@example.invalid'
FAKE_GEMINI_KEY = 'AIzaSyFAKE_6A_GEMINI_NEVER_LEAK_998877'


def _drain(app, predicate, timeout=25.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        app.processEvents()
        if predicate():
            app.processEvents()
            return True
        time.sleep(0.02)
    app.processEvents()
    return bool(predicate())


def _lm_profile(model, base='http://127.0.0.1:1234', loaded_context=32768):
    snap = local_snapshot(
        model,
        dict(id=model, config=dict(context_length=loaded_context)),
        quantization=dict(name='Q4_K_M', bits_per_weight=4),
        maximum=131072,
        reasoning={'allowed_options': ['off', 'on'], 'default': 'off'},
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


def _create_mock_chatgpt_store(auth_dir):
    store = ChatGPTStore(auth_dir)
    acct = dict(
        client_id='client_stage6a_12345678',
        issuer=ISSUER,
        subject='sub-stage6a-synthetic',
        email=FAKE_USER_EMAIL,
        name='Synthetic Operator 6A',
        scopes=list(PLAN_SCOPES),
        access_token=FAKE_OAUTH_ACCESS,
        refresh_token=FAKE_OAUTH_REFRESH,
        id_token='id_FAKE_6A_TOKEN_NEVER_LEAK',
        expires_at=time.time() + 3600,
    )
    with store.locked():
        store._write(dict(host_id='urn:uuid:stage6a-host', active='acct-6a', accounts={'acct-6a': acct}))
    return store


def _compile_fixture_elf(directory):
    src = directory / 'benign_stage6a.c'
    elf = directory / 'benign_stage6a.elf'
    src.write_text(
        'int stage6a_fn(int x) { return x * 5 + 3; }\n'
        'int main(void) { return stage6a_fn(2); }\n',
        encoding='utf-8',
    )
    subprocess.run(['gcc', '-O0', '-fno-inline', '-o', str(elf), str(src)], check=True)
    return elf


def _make_dummy_engine(directory):
    eng = directory / 'fake-rea-engine'
    eng.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
    eng.chmod(0o755)
    return eng


def _make_sample_python_project(directory: Path):
    proj = directory / 'sample_py_proj'
    proj.mkdir(mode=0o700, parents=True, exist_ok=True)
    calc = proj / 'calc.py'
    calc.write_text(
        '"""Tiny owned Python fixture for Stage 6A scoped code-editing tests."""\n\n'
        'def add_numbers(a: int, b: int) -> int:\n'
        '    # Buggy implementation for testing\n'
        '    return a - b\n\n'
        'def multiply_numbers(a: int, b: int) -> int:\n'
        '    return a * b\n',
        encoding='utf-8',
    )
    calc.chmod(0o600)
    utils = proj / 'utils.py'
    utils.write_text(
        'def greet(name: str) -> str:\n'
        '    return "Hi " + name\n',
        encoding='utf-8',
    )
    utils.chmod(0o600)
    cfg = proj / 'config.json'
    cfg.write_text('{"version": 1, "mode": "safe"}\n', encoding='utf-8')
    cfg.chmod(0o600)
    return proj


class _MockHttpResp(io.BytesIO):
    def __init__(self, raw, status=200, headers=None):
        super().__init__(raw)
        self.status = status
        self._headers = headers or {}

    def getheader(self, name, default=None):
        for k, v in self._headers.items():
            if k.lower() == name.lower():
                return v
        return default


class _ControlledLMStudioServer:
    def __init__(self, loaded_models, *, responder):
        self.loaded_models = list(loaded_models)
        self.responder = responder
        self.requests = []
        self.lock = threading.Lock()
        server_ref = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path == '/api/v1/models':
                    with server_ref.lock:
                        cur = list(server_ref.loaded_models)
                    models_payload = [{
                        'key': m,
                        'type': 'llm',
                        'max_context_length': 131072,
                        'quantization': {'name': 'Q4_K_M', 'bits_per_weight': 4},
                        'capabilities': {'reasoning': {'allowed_options': ['off', 'on'], 'default': 'off'}},
                        'loaded_instances': [{'id': m, 'config': {'context_length': 32768}}],
                    } for m in cur]
                    raw = json.dumps({'models': models_payload}).encode()
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.send_header('Content-Length', str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self):
                length = int(self.headers.get('Content-Length', '0'))
                body = json.loads(self.rfile.read(length).decode('utf-8'))
                with server_ref.lock:
                    server_ref.requests.append(copy.deepcopy(body))
                status, resp_obj = server_ref.responder(body)
                raw = json.dumps(resp_obj, ensure_ascii=False).encode('utf-8')
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.httpd = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.port = self.httpd.server_address[1]
        self.base = f'http://127.0.0.1:{self.port}'
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class TestStage6ACloudAndScopedEdit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def _make_coord(self, run_dir, elf, eng_bin, engineer_policy, *, lm_base='http://127.0.0.1:1234', lm_model='fixture-6a'):
        state_path = run_dir / 'state.sqlite'
        store = EvidenceStore(state_path)
        tools = AgentTools(str(eng_bin))
        model = LocalModelAdapter('lmstudio', lm_base, lm_model, context=16384, output_tokens=1024)
        reg = registry_for(tools, model)
        register_routing_operations(reg)
        if engineer_policy and engineer_policy.get('mode') == MODE_SCOPED_CODE_EDIT:
            register_engineer_code_edit_operations(reg)
        cfg = configuration_for(tools, model, 'Stage 6A scoped code-edit test goal', rounds=2)
        cfg['workflow'] = 'rea.goal-static/1'
        cfg['engineer_policy'] = copy.deepcopy(engineer_policy)
        auth = local_authority(reg)
        coord = RunCoordinator(elf, store, reg, auth, configuration=cfg, window_seconds=120)
        ev1 = coord.master.record('headers', 'header_observation', {'format': 'ELF64', 'machine': 'x86-64'})
        return state_path, store, tools, reg, auth, cfg, coord, ev1

    def test_01_live_cloud_acceptance_runner_governance_and_mock_contracts(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1. Explicit consent is mandatory.
            with self.assertRaises(ValueError):
                run_single_provider_live_acceptance('gemini', work_dir=root, explicit_consent=False)

            # 2. Gemini with unset GEMINI_API_KEY -> BLOCKED_NO_CREDENTIAL, 0 external calls!
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop('GEMINI_API_KEY', None)
                with patch('rea_gemini_adapter.http.client.HTTPSConnection', side_effect=AssertionError('No network call allowed!')):
                    rec_g = run_single_provider_live_acceptance('gemini', work_dir=root, explicit_consent=True)
            self.assertEqual(rec_g['status'], 'BLOCKED_NO_CREDENTIAL')
            self.assertEqual(rec_g['live_calls_attempted'], 0)
            self.assertFalse(rec_g['user_target_data_transmitted'])
            self.assertFalse(rec_g['consent']['allow_excerpts'])
            self.assertFalse(rec_g['consent']['global_default_changed'])

            # 3a. Antigravity without explicit expected_account -> BLOCKED_NO_EXPECTED_ACCOUNT, 0 calls!
            rec_a0 = run_single_provider_live_acceptance('antigravity', work_dir=root, explicit_consent=True)
            self.assertEqual(rec_a0['status'], 'BLOCKED_NO_EXPECTED_ACCOUNT')
            self.assertEqual(rec_a0['live_calls_attempted'], 0)

            # 3b. Antigravity with expected_account when agy CLI unavailable -> BLOCKED_CLI_UNAVAILABLE, 0 calls!
            with patch('rea_cloud_live_acceptance.ag_probe_health', side_effect=RuntimeError('catalogue unavailable')):
                rec_a = run_single_provider_live_acceptance(
                    'antigravity', work_dir=root, explicit_consent=True,
                    expected_account='normal.stage6a@example.invalid',
                )
            self.assertEqual(rec_a['status'], 'BLOCKED_CLI_UNAVAILABLE')
            self.assertEqual(rec_a['live_calls_attempted'], 0)

            # 4. ChatGPT OAuth deterministic mock: LIVE_VERIFIED receipt + allow_excerpts=False + 0 secret leaks!
            auth_dir = root / 'cg-auth'
            _create_mock_chatgpt_store(auth_dir)
            tc = self

            class _MockCGConn:
                def __init__(self, *a, **kw):
                    self.sock = self
                    self._body = None

                def connect(self): pass
                def settimeout(self, *a): pass
                def shutdown(self, *a): pass
                def close(self): pass

                def request(self, method, path, body=None, headers=None):
                    self._body = json.loads(body.decode()) if body else None

                def getresponse(self):
                    user_item = next(i for i in self._body['input'] if i.get('role') == 'user')
                    user_body = json.loads(user_item['content'])
                    for ev in user_body['evidence']:
                        tc.assertEqual(ev['data_excerpt'], '[withheld by transfer policy]')
                    reply = {
                        'diagnosis': 'Synthetic benign fixture cloud check OK.',
                        'critique': 'Minimal read-only check.',
                        'evidence_refs': [user_body['evidence'][0]['id']],
                        'proposed_actions': [],
                        'recommended_next_steps': ['Done'],
                        'limitations': ['Synthetic fixture only'],
                    }
                    events = [
                        {'type': 'response.created', 'response': {'id': 'resp_6a_live_1', 'model': 'gpt-6-luna', 'status': 'in_progress'}},
                        {'type': 'response.completed', 'response': {
                            'id': 'resp_6a_live_1', 'model': 'gpt-6-luna', 'status': 'completed',
                            'output': [{'type': 'function_call', 'namespace': 'rea_tools', 'name': 'submit_decision',
                                        'call_id': 'call_6a_1', 'arguments': json.dumps(reply)}],
                            'usage': {'input_tokens': 85, 'output_tokens': 30, 'total_tokens': 115},
                        }},
                    ]
                    raw = ''.join('data: ' + json.dumps(e) + '\n\n' for e in events).encode()
                    return _MockHttpResp(raw, 200, {'Content-Type': 'text/event-stream', 'x-request-id': 'req_6a_1'})

            with patch.object(ChatGPTStore, 'models', return_value=[{'slug': 'gpt-6-luna'}]):
                with patch('rea_chatgpt.http.client.HTTPSConnection', side_effect=_MockCGConn):
                    rec_c = run_single_provider_live_acceptance(
                        'chatgpt', work_dir=root, explicit_consent=True, auth_directory=auth_dir,
                    )
            self.assertEqual(rec_c['status'], 'LIVE_VERIFIED')
            self.assertEqual(rec_c['response_id'], 'resp_6a_live_1')
            self.assertEqual(rec_c['http_request_id'], 'req_6a_1')
            self.assertEqual(rec_c['actual_model'], 'gpt-6-luna')
            self.assertTrue(rec_c['actual_model_verified'])
            self.assertEqual(rec_c['terminal_event'], 'response.completed')
            self.assertTrue(rec_c['zero_ambient_tools'])
            # Zero secret leaks in receipt JSON or SQLite!
            dump_c = json.dumps(rec_c)
            db_bytes = Path(rec_c['sqlite_path']).read_bytes()
            for sec in (FAKE_OAUTH_ACCESS, FAKE_OAUTH_REFRESH, FAKE_USER_EMAIL):
                self.assertNotIn(sec, dump_c)
                self.assertNotIn(sec.encode(), db_bytes)

            # 5. HTTP 429 from ChatGPT catalog -> BLOCKED_QUOTA_429, no silent reroute!
            with patch.object(ChatGPTStore, 'models', side_effect=ValueError('ChatGPT plan kullanım sınırı (429)')):
                rec_429 = run_single_provider_live_acceptance(
                    'chatgpt', work_dir=root / 'r429', explicit_consent=True, auth_directory=auth_dir,
                )
            self.assertEqual(rec_429['status'], 'BLOCKED_QUOTA_429')
            self.assertEqual(rec_429['live_calls_attempted'], 0)

    def test_02_source_edit_denylist_symlinks_hardlinks_permissions_binary_and_ankare_dev_guards(self):
        self.assertNotIn(ENGINEER_ROLE, ROLES)
        self.assertTrue(ENGINEER_MODES[MODE_SCOPED_CODE_EDIT]['enabled'])
        self.assertFalse(ENGINEER_MODES[MODE_FULL_AUTHORIZED]['enabled'])

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proj = _make_sample_python_project(root)
            scr = root / 'scratch_isolated'

            # 1. Denylist roots ALWAYS rejected (system, Proxmox, stable, home, archives, config/ssh).
            forbidden_dirs = [
                Path('/'),
                Path('/etc'),
                Path.home(),
                Path.home() / '.config',
                Path.home() / '.local/share/rehkc',
                Path.home() / '.local/share/rehkc/current',
                ROOT.parent / 'ankare-product-stage5b2-general-engineer-gateway-20261123',
            ]
            for fd in forbidden_dirs:
                if fd.exists():
                    with self.assertRaises((ValueError, RecoveryRequired), msg=f'Should reject {fd}'):
                        validate_source_root(fd, project_kind=PROJECT_KIND_EXTERNAL)

            # 2. AnkaRe DEV tree CANNOT be silently selected under external_source_project or without allow_ankare_dev!
            with self.assertRaises(RecoveryRequired):
                validate_source_root(ANKARE_DEV_REPO_ROOT, project_kind=PROJECT_KIND_EXTERNAL, allow_ankare_dev=False)
            with self.assertRaises(RecoveryRequired):
                validate_source_root(ANKARE_DEV_REPO_ROOT, project_kind=PROJECT_KIND_ANKARE_DEV, allow_ankare_dev=False)
            # Explicit manual selection of AnkaRe DEV succeeds cleanly for scratch-only staging!
            dev_ok = validate_source_root(ANKARE_DEV_REPO_ROOT, project_kind=PROJECT_KIND_ANKARE_DEV, allow_ankare_dev=True)
            self.assertEqual(dev_ok, ANKARE_DEV_REPO_ROOT)

            # 3. Path traversal, hidden files, binary extensions, shell meta rejected!
            for bad_rel in (
                '../etc/passwd', '/etc/passwd', 'a/../../b.py', 'a\\b.py',
                '.env', '.git/config', '.hidden.py', '__pycache__/a.py',
                'target.elf', 'prog.exe', 'lib.dll', 'mod.so', 'run.sh', 'state.sqlite',
                'foo;rm -rf /.py', 'calc.py\x00.txt',
            ):
                with self.assertRaises(ValueError, msg=f'Should reject rel_path {bad_rel!r}'):
                    normalize_relative_source_path(bad_rel)

            # 4. Binary magic / NUL bytes disguised with .py extension rejected!
            disguised = proj / 'disguised.py'
            disguised.write_bytes(b'\x7fELF\x02\x01\x01\x00fake-elf')
            disguised.chmod(0o600)
            with self.assertRaises(RecoveryRequired):
                read_regular_text_file_nofollow(proj, 'disguised.py')

            # 5. Symlinked file inside project rejected (O_NOFOLLOW)!
            outside = root / 'outside_secret.py'
            outside.write_text('SECRET = 1\n', encoding='utf-8')
            outside.chmod(0o600)
            sym_file = proj / 'evil_link.py'
            sym_file.symlink_to(outside)
            with self.assertRaises(RecoveryRequired):
                read_regular_text_file_nofollow(proj, 'evil_link.py')

            # 6. Symlinked source root rejected!
            sym_root = root / 'sym_proj'
            sym_root.symlink_to(proj)
            with self.assertRaises(RecoveryRequired):
                validate_source_root(sym_root, project_kind=PROJECT_KIND_EXTERNAL)

            # 7. Hardlinked file (st_nlink == 2) rejected!
            hl_target = root / 'hardlink_outside.py'
            hl_target.write_text('X = 1\n', encoding='utf-8')
            hl_target.chmod(0o600)
            hl_in = proj / 'hardlinked.py'
            os.link(hl_target, hl_in)
            with self.assertRaises(RecoveryRequired):
                read_regular_text_file_nofollow(proj, 'hardlinked.py')

            # 8. World-writable file rejected!
            ww = proj / 'world_writable.py'
            ww.write_text('Y = 2\n', encoding='utf-8')
            ww.chmod(0o666)
            with self.assertRaises(RecoveryRequired):
                read_regular_text_file_nofollow(proj, 'world_writable.py')

            # 9. Scratch colliding with source root rejected!
            with self.assertRaises(RecoveryRequired):
                build_source_edit_config(proj, ['calc.py'], proj / 'sub_scratch')

            # 10. Clean build + stage of external project works, leaving live source untouched!
            cfg = build_source_edit_config(proj, ['calc.py', 'utils.py'], scr)
            validate_source_edit_config(cfg)
            self.assertFalse(cfg['allow_promotion'])
            self.assertFalse(cfg['binary_patching_enabled'])
            manifest = stage_isolated_scratch(cfg)
            self.assertEqual(manifest['files']['calc.py']['status'], 'staged_fresh')
            self.assertEqual((scr / 'calc.py').read_text(encoding='utf-8'), (proj / 'calc.py').read_text(encoding='utf-8'))

            # 11. Explicit AnkaRe DEV scratch staging copies ONLY allowlisted file, leaves live DEV untouched!
            dev_scr = root / 'dev_scratch_only'
            dev_target_file = ANKARE_DEV_REPO_ROOT / 'app' / 'rea_native_guard.py'
            dev_sha_before = digest_file(dev_target_file)
            dev_cfg = build_source_edit_config(
                ANKARE_DEV_REPO_ROOT, ['app/rea_native_guard.py'], dev_scr,
                project_kind=PROJECT_KIND_ANKARE_DEV, allow_ankare_dev=True, allow_promotion=False,
            )
            stage_isolated_scratch(dev_cfg)
            self.assertEqual(digest_file(dev_scr / 'app' / 'rea_native_guard.py'), dev_sha_before)
            self.assertEqual(digest_file(dev_target_file), dev_sha_before)

    def test_03_static_validation_fuzzing_per_hunk_approval_rollback_idempotency_and_promotion(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proj = _make_sample_python_project(root)
            elf = _compile_fixture_elf(root)
            eng_bin = _make_dummy_engine(root)
            sha = digest_file(elf)
            orig_calc_sha = digest_file(proj / 'calc.py')
            orig_utils_sha = digest_file(proj / 'utils.py')

            # 1. Static validation & fuzzing tests (ZERO execution of edited code!).
            self.assertTrue(static_validate_source('calc.py', 'x = 1\n', 'x = 2\n')['ok'])
            bad_py = static_validate_source('calc.py', 'x = 1\n', 'def broken(:\n    pass\n')
            self.assertFalse(bad_py['ok'])
            self.assertEqual(bad_py['engine'], 'python_ast_parse')
            bad_json = static_validate_source('config.json', '{}', '{broken json')
            self.assertFalse(bad_json['ok'])
            inj_pve = static_validate_source('calc.py', 'x = 1\n', 'p = "/etc/pve/qemu-server/116.conf"\n')
            self.assertFalse(inj_pve['ok'])
            inj_codex = static_validate_source('calc.py', 'x = 1\n', 'p = "/home/u/.codex/auth.json"\n')
            self.assertFalse(inj_codex['ok'])

            # 2. Controlled LM Studio server returning a 2-hunk patch on calc.py + an invalid syntax patch on utils.py.
            mode_flag = {'kind': 'normal'}

            def responder(body):
                self.assertNotIn('tools', body)
                user_body = json.loads(body['messages'][1]['content'])
                ev_ids = [e['id'] for e in user_body.get('evidence') or ()]
                refs = ev_ids[-1:] if ev_ids else [1]
                # Extract current_scratch_sha256 from instruction JSON block
                instr = user_body['instruction']
                jstart = instr.index('[{"rel_path"')
                jend = instr.index('\nReturn ONLY JSON', jstart)
                files_list = json.loads(instr[jstart:jend])
                by_rel = {f['rel_path']: f['current_scratch_sha256'] for f in files_list}

                if mode_flag['kind'] == 'stale_digest':
                    patches = [{
                        'rel_path': 'calc.py',
                        'expected_base_sha256': '0' * 64,
                        'purpose': 'Stale digest patch',
                        'expected_effect': 'Should be marked inadmissible',
                        'evidence_refs': refs,
                        'hunks': [{'rationale': 'stale', 'expected_original': 'return a - b', 'replacement': 'return a + b'}],
                    }]
                elif mode_flag['kind'] == 'bad_syntax':
                    patches = [{
                        'rel_path': 'utils.py',
                        'expected_base_sha256': by_rel['utils.py'],
                        'purpose': 'Broken Python syntax',
                        'expected_effect': 'Must fail AST parse',
                        'evidence_refs': refs,
                        'hunks': [{'rationale': 'syntax err', 'expected_original': 'return "Hi " + name', 'replacement': 'return ("Hi " + name'}],
                    }]
                else:
                    patches = [
                        {
                            'rel_path': 'calc.py',
                            'expected_base_sha256': by_rel['calc.py'],
                            'purpose': 'Fix add_numbers subtraction bug and annotate multiply_numbers',
                            'expected_effect': 'add_numbers returns a + b',
                            'evidence_refs': refs,
                            'hunks': [
                                {
                                    'rationale': 'Fix add_numbers bug',
                                    'expected_original': '    # Buggy implementation for testing\n    return a - b',
                                    'replacement': '    # Fixed addition\n    return a + b',
                                },
                                {
                                    'rationale': 'Add docstring to multiply_numbers',
                                    'expected_original': 'def multiply_numbers(a: int, b: int) -> int:\n    return a * b',
                                    'replacement': 'def multiply_numbers(a: int, b: int) -> int:\n    """Multiply two ints."""\n    return a * b',
                                },
                            ],
                        },
                    ]
                    if 'utils.py' in by_rel:
                        patches.append({
                            'rel_path': 'utils.py',
                            'expected_base_sha256': by_rel['utils.py'],
                            'purpose': 'Change greeting to Hello',
                            'expected_effect': 'greet returns Hello + name',
                            'evidence_refs': refs,
                            'hunks': [{
                                'rationale': 'Polite greeting',
                                'expected_original': '    return "Hi " + name',
                                'replacement': '    return "Hello " + name',
                            }],
                        })
                reply = {
                    'diagnosis': 'Found subtraction bug in calc.py:add_numbers.',
                    'critique': 'Isolated scratch patch proposed for operator review.',
                    'evidence_refs': refs,
                    'proposed_patches': patches,
                    'recommended_next_steps': ['Review unified diff and approve hunk 0'],
                    'limitations': ['Isolated scratch only; no live source mutation'],
                }
                return 200, {
                    'model': body['model'],
                    'choices': [{'message': {'role': 'assistant', 'content': json.dumps(reply)}, 'finish_reason': 'stop'}],
                    'usage': {'prompt_tokens': 200, 'completion_tokens': 110, 'total_tokens': 310},
                }

            srv = _ControlledLMStudioServer(['fixture-6a'], responder=responder)
            try:
                prof = _lm_profile('fixture-6a', base=srv.base)
                run_dir = root / 'run_main'
                run_dir.mkdir(mode=0o700)
                scr_dir = run_dir / 'engineer-scratch'
                se_cfg = build_source_edit_config(proj, ['calc.py', 'utils.py'], scr_dir, allow_promotion=False)
                pol = default_engineer_policy(
                    sha, mode=MODE_SCOPED_CODE_EDIT, profile=prof,
                    max_invocations=4, max_executed_actions=1, source_edit=se_cfg,
                )
                validate_engineer_policy(pol, target_sha256=sha)

                sp, st, tl, reg, auth, cfg, coord, ev1 = self._make_coord(run_dir, elf, eng_bin, pol, lm_base=srv.base)
                run_id = coord.run_id
                try:
                    # 2a. Stale base digest proposal -> marked inadmissible!
                    mode_flag['kind'] = 'stale_digest'
                    inv_stale = invoke_engineer(coord, 'Test stale base digest', focus_refs=(ev1,), request_nonce='stale1')
                    self.assertFalse(inv_stale['proposal']['proposed_patches'][0]['admissible'])
                    self.assertIn('stale_base_digest', inv_stale['proposal']['proposed_patches'][0]['rejection_reason'])

                    # 2b. Broken Python syntax proposal -> caught by ast.parse, marked inadmissible!
                    mode_flag['kind'] = 'bad_syntax'
                    inv_syn = invoke_engineer(coord, 'Test syntax check', focus_refs=(ev1,), request_nonce='syn1')
                    self.assertFalse(inv_syn['proposal']['proposed_patches'][0]['admissible'])
                    self.assertIn('static_validation_failed', inv_syn['proposal']['proposed_patches'][0]['rejection_reason'])

                    # 2c. Valid 2-patch proposal (0 files modified yet!).
                    mode_flag['kind'] = 'normal'
                    inv_ok = invoke_engineer(coord, 'Fix add_numbers bug in calc.py', focus_refs=(ev1,), request_nonce='ok1')
                    prop_ref = inv_ok['proposal_ref']
                    p0 = inv_ok['proposal']['proposed_patches'][0]
                    self.assertTrue(p0['admissible'])
                    self.assertEqual(len(p0['hunks']), 2)
                    self.assertIn('-    return a - b', p0['unified_diff'])
                    self.assertIn('+    return a + b', p0['unified_diff'])
                    # Unapproved patch apply MUST fail closed!
                    with self.assertRaises(RecoveryRequired):
                        apply_engineer_patch(coord, prop_ref, 0)
                finally:
                    coord.close(completed=False); tl.close(); st.close()

                # 3. Operator rejects patch 1 (utils.py) and approves ONLY HUNK [0] of patch 0 (calc.py)!
                den1 = record_engineer_patch_decision(sp, run_id, prop_ref, 1, 'denied', reason='skip_utils')
                self.assertEqual(den1['decision'], 'denied')
                # Flipping denied -> approved MUST fail closed!
                with self.assertRaises(RecoveryRequired):
                    record_engineer_patch_decision(sp, run_id, prop_ref, 1, 'approved', reason='flip_attempt')
                # Approving inadmissible syntax patch MUST fail closed!
                with self.assertRaises(RecoveryRequired):
                    record_engineer_patch_decision(sp, run_id, inv_syn['proposal_ref'], 0, 'approved', reason='try_bad')

                app0 = record_engineer_patch_decision(
                    sp, run_id, prop_ref, 0, 'approved', approved_hunk_indices=[0], reason='only_hunk_0',
                )
                self.assertEqual(app0['approved_hunk_indices'], [0])

                # 4. Test automatic rollback on simulated post-write failure FIRST (on a standalone apply call)!
                scr_before_rb = (scr_dir / 'calc.py').read_text(encoding='utf-8')
                with self.assertRaises(RecoveryRequired):
                    apply_patch_to_isolated_scratch(
                        se_cfg, p0['patch'], backup_dir=run_dir / 'rb-test', backup_tag='rb',
                        selected_hunk_indices=[0], _inject_post_write_failure=True,
                    )
                self.assertEqual((scr_dir / 'calc.py').read_text(encoding='utf-8'), scr_before_rb)

                # 5. Apply approved hunk [0] through RunCoordinator -> isolated scratch ONLY!
                st2 = EvidenceStore(sp); tl2 = AgentTools(str(eng_bin))
                coord2 = RunCoordinator(elf, st2, reg, auth, run_id=run_id, configuration=cfg)
                try:
                    # Denied patch 1 fails closed!
                    with self.assertRaises(RecoveryRequired):
                        apply_engineer_patch(coord2, prop_ref, 1)
                    res0 = apply_engineer_patch(coord2, prop_ref, 0, approval_ref=app0['decision_ref'])
                    self.assertEqual(res0['status'], 'applied_to_scratch')
                    self.assertEqual(res0['applied_to'], 'isolated_scratch_only')
                    self.assertFalse(res0['live_source_modified'])
                    self.assertTrue(Path(res0['backup_path']).is_file())
                    # Verify ONLY hunk 0 applied in scratch (hunk 1 NOT applied!), and LIVE source untouched!
                    scr_calc = (scr_dir / 'calc.py').read_text(encoding='utf-8')
                    self.assertIn('return a + b', scr_calc)
                    self.assertNotIn('Multiply two ints.', scr_calc)
                    self.assertEqual(digest_file(proj / 'calc.py'), orig_calc_sha)
                    self.assertEqual(digest_file(proj / 'utils.py'), orig_utils_sha)
                    # Promotion MUST fail closed when allow_promotion=False (default)!
                    with self.assertRaises(RecoveryRequired):
                        promote_engineer_patch(coord2, prop_ref, 0)
                finally:
                    coord2.close(completed=False); tl2.close(); st2.close()

                # Promotion decision also fails closed when allow_promotion=False!
                with self.assertRaises(RecoveryRequired):
                    record_engineer_promotion_decision(sp, run_id, prop_ref, 0, 'approved', reason='try_default_promo')

                # 6. Crash/reopen idempotency: re-calling apply_engineer_patch runs ZERO duplicate writes!
                st3 = EvidenceStore(sp); tl3 = AgentTools(str(eng_bin))
                coord3 = RunCoordinator(elf, st3, reg, auth, run_id=run_id, configuration=cfg)
                try:
                    with patch('rea_engineer_code_edit.apply_patch_to_isolated_scratch', side_effect=AssertionError('Duplicate write!')):
                        replay = apply_engineer_patch(coord3, prop_ref, 0, approval_ref=app0['decision_ref'])
                    self.assertEqual(replay, res0)
                finally:
                    coord3.close(completed=False); tl3.close(); st3.close()

                # Verify read_state & drilldown summarize patches cleanly!
                sv = read_state(sp)
                ea = summarize_engineer_activity(sv)
                self.assertEqual(ea['patches_applied'], 1)
                dd_txt = format_evidence_drilldown_text(summarize_evidence_drilldown(sv))
                self.assertIn('Yama [0] calc.py', dd_txt)

                # 7. Consented targeted promotion on disposable external project (allow_promotion=True):
                #    backup + rollback on error + atomic promote + idempotency + stale source rejection!
                promo_dir = root / 'run_promo'
                promo_dir.mkdir(mode=0o700)
                promo_scr = promo_dir / 'engineer-scratch'
                se_promo = build_source_edit_config(proj, ['calc.py'], promo_scr, allow_promotion=True)
                pol_promo = default_engineer_policy(
                    sha, mode=MODE_SCOPED_CODE_EDIT, profile=prof,
                    max_invocations=2, max_executed_actions=2, source_edit=se_promo,
                )
                sp_p, st_p, tl_p, reg_p, auth_p, cfg_p, coord_p, ev1_p = self._make_coord(
                    promo_dir, elf, eng_bin, pol_promo, lm_base=srv.base,
                )
                rid_p = coord_p.run_id
                try:
                    inv_p = invoke_engineer(coord_p, 'Fix calc.py for promotion test', focus_refs=(ev1_p,), request_nonce='pr1')
                    pref_p = inv_p['proposal_ref']
                finally:
                    coord_p.close(completed=False); tl_p.close(); st_p.close()

                app_p = record_engineer_patch_decision(sp_p, rid_p, pref_p, 0, 'approved', approved_hunk_indices=[0], reason='ok_scratch')
                st_p2 = EvidenceStore(sp_p); tl_p2 = AgentTools(str(eng_bin))
                coord_p2 = RunCoordinator(elf, st_p2, reg_p, auth_p, run_id=rid_p, configuration=cfg_p)
                try:
                    scratch_res = apply_engineer_patch(coord_p2, pref_p, 0, approval_ref=app_p['decision_ref'])
                    # Live source STILL untouched before separate promotion decision!
                    self.assertEqual(digest_file(proj / 'calc.py'), orig_calc_sha)
                    with self.assertRaises(RecoveryRequired):
                        promote_engineer_patch(coord_p2, pref_p, 0)
                finally:
                    coord_p2.close(completed=False); tl_p2.close(); st_p2.close()

                # Promotion rollback check on simulated post-write failure: live source preserved!
                with self.assertRaises(RecoveryRequired):
                    promote_scratch_file_to_source(
                        se_promo, 'calc.py', expected_scratch_sha256=scratch_res['after_sha256'],
                        backup_dir=promo_dir / 'rb-promo', backup_tag='rb_p', _inject_post_write_failure=True,
                    )
                self.assertEqual(digest_file(proj / 'calc.py'), orig_calc_sha)

                # Record separate explicit operator promotion approval and execute promotion!
                pdec = record_engineer_promotion_decision(sp_p, rid_p, pref_p, 0, 'approved', reason='operator_approved_promo')
                st_p3 = EvidenceStore(sp_p); tl_p3 = AgentTools(str(eng_bin))
                coord_p3 = RunCoordinator(elf, st_p3, reg_p, auth_p, run_id=rid_p, configuration=cfg_p)
                try:
                    promo_res = promote_engineer_patch(
                        coord_p3, pref_p, 0, promotion_approval_ref=pdec['promotion_decision_ref'],
                    )
                    self.assertEqual(promo_res['status'], 'promoted_to_source')
                    self.assertEqual(promo_res['before_source_sha256'], orig_calc_sha)
                    self.assertEqual(promo_res['after_source_sha256'], scratch_res['after_sha256'])
                    self.assertTrue(Path(promo_res['backup_path']).is_file())
                    self.assertIn('return a + b', (proj / 'calc.py').read_text(encoding='utf-8'))
                    # Idempotent promotion replay -> 0 duplicate writes!
                    with patch('rea_engineer_code_edit.promote_scratch_file_to_source', side_effect=AssertionError('Duplicate promo!')):
                        promo_replay = promote_engineer_patch(
                            coord_p3, pref_p, 0, promotion_approval_ref=pdec['promotion_decision_ref'],
                        )
                    self.assertEqual(promo_replay, promo_res)
                finally:
                    coord_p3.close(completed=False); tl_p3.close(); st_p3.close()

                # 8. Stale live-source digest rejects promotion fail-closed!
                stale_dir = root / 'run_stale_promo'
                stale_dir.mkdir(mode=0o700)
                se_stale = build_source_edit_config(proj, ['utils.py'], stale_dir / 'scr', allow_promotion=True)
                stage_isolated_scratch(se_stale)
                # Mutate live source externally AFTER pinning!
                (proj / 'utils.py').write_text('def greet(name: str) -> str:\n    return "Drifted " + name\n', encoding='utf-8')
                scr_u_sha = digest_file(stale_dir / 'scr' / 'utils.py')
                with self.assertRaises(RecoveryRequired):
                    promote_scratch_file_to_source(
                        se_stale, 'utils.py', expected_scratch_sha256=scr_u_sha,
                        backup_dir=stale_dir / 'bak', backup_tag='stale_src',
                    )
                # 9. AnkaRe DEV promotion refused without confirm_dev_merge=True (never mutates live DEV!).
                dev_scr_p = root / 'dev_scr_promo_refuse'
                dev_cfg_p = build_source_edit_config(
                    ANKARE_DEV_REPO_ROOT, ['app/rea_native_guard.py'], dev_scr_p,
                    project_kind=PROJECT_KIND_ANKARE_DEV, allow_ankare_dev=True, allow_promotion=True,
                )
                stage_isolated_scratch(dev_cfg_p)
                dev_sha = digest_file(dev_scr_p / 'app' / 'rea_native_guard.py')
                with self.assertRaises(RecoveryRequired):
                    promote_scratch_file_to_source(
                        dev_cfg_p, 'app/rea_native_guard.py', expected_scratch_sha256=dev_sha,
                        backup_dir=root / 'dev_bak', backup_tag='dev_no_confirm', confirm_dev_merge=False,
                    )
            finally:
                srv.close()

    def test_04_cloud_code_edit_requires_allow_excerpts_and_real_gui_qprocess_lifecycle(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proj = _make_sample_python_project(root)
            elf = _compile_fixture_elf(root)
            eng_bin = _make_dummy_engine(root)
            sha = digest_file(elf)
            orig_calc_sha = digest_file(proj / 'calc.py')
            orig_utils_sha = digest_file(proj / 'utils.py')

            # 1. Cloud provider in scoped_code_edit WITHOUT allow_excerpts=True MUST fail closed!
            gm_prof = enrich_profile(dict(provider='gemini', base=None, model='gemini-2.5-pro', context=65536, api_key_env='GEMINI_API_KEY'))
            se_cloud = build_source_edit_config(proj, ['calc.py'], root / 'cloud_scr')
            pol_no_ex = default_engineer_policy(
                sha, mode=MODE_SCOPED_CODE_EDIT, profile=gm_prof,
                transfer={'allow_goal': True, 'allow_task_scope': True, 'allow_excerpts': False},
                source_edit=se_cloud,
            )
            with self.assertRaises(ValueError):
                validate_engineer_policy(pol_no_ex, target_sha256=sha)
            pol_yes_ex = default_engineer_policy(
                sha, mode=MODE_SCOPED_CODE_EDIT, profile=gm_prof,
                transfer={'allow_goal': True, 'allow_task_scope': True, 'allow_excerpts': True},
                source_edit=se_cloud,
            )
            validate_engineer_policy(pol_yes_ex, target_sha256=sha)

            # 2. Real GoalDialog -> QProcess(rea_engineer_cli.py invoke + apply-patch) against owned tiny Python project!
            cfg_dir = root / 'cfg'
            dat_dir = root / 'dat'
            cfg_dir.mkdir(); dat_dir.mkdir()

            def gui_responder(body):
                user_body = json.loads(body['messages'][1]['content'])
                role = user_body.get('role')
                if role == ENGINEER_ROLE:
                    self.assertNotIn('tools', body)
                    instr = user_body['instruction']
                    jstart = instr.index('[{"rel_path"')
                    jend = instr.index('\nReturn ONLY JSON', jstart)
                    files_list = json.loads(instr[jstart:jend])
                    by_rel = {f['rel_path']: f['current_scratch_sha256'] for f in files_list}
                    ev_ids = [e['id'] for e in user_body.get('evidence') or ()]
                    refs = ev_ids[-1:] if ev_ids else [1]
                    reply = {
                        'diagnosis': 'calc.py has subtraction instead of addition.',
                        'critique': 'Proposing two isolated scratch patches for operator review.',
                        'evidence_refs': refs,
                        'proposed_patches': [
                            {
                                'rel_path': 'utils.py',
                                'expected_base_sha256': by_rel['utils.py'],
                                'purpose': 'Optional greeting tweak (to reject)',
                                'expected_effect': 'Changes Hi to Hello',
                                'evidence_refs': refs,
                                'hunks': [{'rationale': 'tweak', 'expected_original': 'return "Hi " + name', 'replacement': 'return "Hello " + name'}],
                            },
                            {
                                'rel_path': 'calc.py',
                                'expected_base_sha256': by_rel['calc.py'],
                                'purpose': 'Fix add_numbers bug in calc.py',
                                'expected_effect': 'add_numbers returns a + b',
                                'evidence_refs': refs,
                                'hunks': [{'rationale': 'fix add', 'expected_original': '    return a - b', 'replacement': '    return a + b'}],
                            },
                        ],
                        'recommended_next_steps': ['Review diff and approve calc.py patch in scratch'],
                        'limitations': ['Scratch copy only; live source untouched'],
                    }
                    return 200, {
                        'model': body['model'],
                        'choices': [{'message': {'role': 'assistant', 'content': json.dumps(reply)}, 'finish_reason': 'stop'}],
                        'usage': {'prompt_tokens': 210, 'completion_tokens': 120, 'total_tokens': 330},
                    }
                if role == 'analyst':
                    return 429, {'error': {'code': 'rate_limit_exceeded', 'message': 'Pause for scoped code edit test'}}
                ev_ids = [e['id'] for e in user_body.get('evidence') or ()]
                req_refs = user_body.get('decision_constraints', {}).get('required_evidence_refs') or []
                refs = list(dict.fromkeys([*req_refs, *(ev_ids[-2:] if ev_ids else [])]))
                dec = {
                    'rationale': f'[GUI-6A] {role} grounded',
                    'evidence_refs': refs,
                    'hypotheses': ['Static check'],
                    'actions': [],
                    'assessment': 'insufficient',
                    'claims': [],
                    'missing_requirements': [],
                }
                return 200, {
                    'model': body['model'],
                    'choices': [{'message': {'role': 'assistant', 'content': json.dumps(dec)}, 'finish_reason': 'stop'}],
                    'usage': {'prompt_tokens': 90, 'completion_tokens': 40, 'total_tokens': 130},
                }

            srv = _ControlledLMStudioServer(['fixture-roles-6a', 'fixture-eng-6a'], responder=gui_responder)
            try:
                with patch.dict(os.environ, {'REHKC_CONFIG_DIR': str(cfg_dir), 'REHKC_DATA_DIR': str(dat_dir)}, clear=False):
                    dlg = GoalDialog(
                        None, str(elf), str(eng_bin),
                        settings={'provider': 'lmstudio', 'server_base': srv.base, 'model': 'fixture-roles-6a'},
                    )
                    try:
                        self.assertEqual(dlg.engineer_mode_combo.currentData(), MODE_OFF)
                        self.assertTrue(_drain(self.app, lambda: len(dlg.role_panel.catalog) >= 2, timeout=10.0))
                        dlg.goal_edit.setText('Scoped code-edit GUI E2E on sample Python project')
                        sc_idx = dlg.engineer_mode_combo.findData(MODE_SCOPED_CODE_EDIT)
                        self.assertGreaterEqual(sc_idx, 0)
                        dlg.engineer_mode_combo.setCurrentIndex(sc_idx)
                        eng_idx = dlg.engineer_model_combo.findText('fixture-eng-6a')
                        self.assertGreaterEqual(eng_idx, 0)
                        dlg.engineer_model_combo.setCurrentIndex(eng_idx)
                        dlg.engineer_source_root_edit.setText(str(proj))
                        dlg.engineer_allowed_files_edit.setText('calc.py, utils.py')
                        self.assertIn('scoped_code_edit', dlg.readiness_label.text())

                        dlg.start()
                        self.assertTrue(_drain(self.app, lambda: not dlg.is_running and dlg.snapshot is not None, timeout=25.0))
                        self.assertTrue((dlg.job_dir / 'engineer-scratch' / 'calc.py').is_file())
                        self.assertTrue(dlg.engineer_invoke_button.isEnabled())

                        dlg.engineer_purpose_edit.setText('Fix add_numbers subtraction bug in isolated scratch')
                        self.assertTrue(dlg.invoke_assistant_engineer())
                        self.assertTrue(_drain(self.app, lambda: not dlg.engineer_running, timeout=25.0))
                        self.assertEqual(dlg.engineer_proposals_table.rowCount(), 2)

                        # Select patch 1 (calc.py) -> readable diff preview shown!
                        dlg.engineer_proposals_table.selectRow(1)
                        self.app.processEvents()
                        diff_txt = dlg.engineer_diff_preview.toPlainText()
                        self.assertIn('-    return a - b', diff_txt)
                        self.assertIn('+    return a + b', diff_txt)
                        self.assertIn('python_ast_parse: OK', diff_txt)

                        # Reject patch 0 (utils.py), approve & apply patch 1 (calc.py) via QProcess!
                        dlg.engineer_proposals_table.selectRow(0)
                        self.assertTrue(dlg._reject_engineer_action(reason='gui_reject_utils'))
                        dlg.engineer_proposals_table.selectRow(1)
                        self.assertTrue(dlg._approve_and_execute_engineer_action(reason='gui_approve_calc'))
                        self.assertTrue(_drain(self.app, lambda: not dlg.engineer_running, timeout=25.0))

                        # Verify isolated scratch modified, backup exists, LIVE source 100% UNCHANGED!
                        self.assertIn('return a + b', (dlg.job_dir / 'engineer-scratch' / 'calc.py').read_text(encoding='utf-8'))
                        self.assertEqual(digest_file(proj / 'calc.py'), orig_calc_sha)
                        self.assertEqual(digest_file(proj / 'utils.py'), orig_utils_sha)
                        ea = summarize_engineer_activity(dlg.snapshot)
                        self.assertEqual(ea['patches_applied'], 1)
                        self.assertEqual(ea['patch_results'][0]['applied_to'], 'isolated_scratch_only')
                        self.assertFalse(ea['patch_results'][0]['live_source_modified'])
                        run_json_path = dlg.job_dir / 'run.json'
                    finally:
                        dlg.close()

                    # Reopen in fresh GoalDialog -> full diff/receipts preserved, zero side effects!
                    dlg2 = GoalDialog(None, '', str(eng_bin))
                    try:
                        dlg2.open_record(run_json_path)
                        self.assertEqual(dlg2.engineer_mode_combo.currentData(), MODE_SCOPED_CODE_EDIT)
                        self.assertEqual(dlg2.engineer_proposals_table.rowCount(), 2)
                        self.assertIn('İZOLE SCRATCH YAMA SONUÇLARI', dlg2.engineer_trail_text.toPlainText())
                    finally:
                        dlg2.close()
            finally:
                srv.close()


if __name__ == '__main__':
    unittest.main(verbosity=2)
