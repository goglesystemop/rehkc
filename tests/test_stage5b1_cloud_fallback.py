"""Stage 5B-1 comprehensive tests: Cloud provider role integration + audited per-role optional fallback.

Strictly deterministic mock wire contracts & local loopback fixtures — ZERO live cloud calls,
ZERO Ollama inference/model tests, ZERO credential scraping, ZERO VM/Proxmox/host mutations.
"""
import copy
import hashlib
import http.server
import io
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
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'app'), str(ROOT / 'tests')]

from PyQt5.QtWidgets import QApplication

from rea_antigravity_adapter import AntigravityMcpAdapter, BRIDGE_SHA256, DEFAULT_BRIDGE
from rea_chatgpt import ChatGPTStore, ISSUER, PLAN_SCOPES, RESOURCE
from rea_cloud_adapter import ChatGPTModelAdapter, CloudConsent
from rea_codex_intervention import GATEWAY_STATUS_BLOCKED, probe_codex_gateway_status
from rea_durable_analysis import configuration_for, local_authority, registry_for
from rea_gemini_adapter import GeminiApiAdapter, gemini_catalog
from rea_inference import InferenceNotSent, InferenceUnresolved, ModelUnavailable, ProviderRejected
from rea_llm_orchestration import LlmAnalysis
from rea_model_adapter import LocalModelAdapter, ModelOutputError, object_schema
from rea_model_capabilities import LEGACY, enrich_profile, local_snapshot
from rea_operations import fingerprint
from rea_orchestrator import EvidenceStore
from rea_quality_routing import register_routing_operations
from rea_role_models import RoleModels, classify_fallback_eligibility, transfer_direction
from rea_role_policy import (
    ACTIVE_FALLBACK_ROLES,
    AUTHORITY,
    ROLES,
    SCHEMA as ROLE_SCHEMA,
    inspect_provider_health,
    make_roles,
    profile_capability_summary,
    reassign_role_model,
    validate_policy,
)
from rea_run_coordinator import RunCoordinator
from rea_task_store import BudgetExhausted, RecoveryRequired, cancel_run
from rehkc_goal_state import (
    build_blocked_guidance,
    build_prerun_readiness_summary,
    format_evidence_drilldown_text,
    read_state,
    summarize_evidence_drilldown,
    summarize_role_monitor,
)
from rehkc_goal_ui import GoalDialog
import rehkc_role_panel
from rehkc_role_panel import RolePanel


FAKE_GEMINI_SECRET = 'AIzaSyFAKE_UNIT_TEST_NEVER_LEAK_9876543210'
FAKE_OAUTH_ACCESS = 'eyJFAKE_OAUTH_ACCESS_TOKEN_NEVER_LEAK_123456'
FAKE_OAUTH_REFRESH = 'rt_FAKE_OAUTH_REFRESH_TOKEN_NEVER_LEAK_789012'
FAKE_USER_EMAIL = 'synthetic-operator-never-leak@example.invalid'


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


def _lm_profile(model, base='http://127.0.0.1:1234', loaded_context=32768):
    snap = local_snapshot(
        model,
        dict(id=model, config=dict(context_length=loaded_context)),
        quantization=dict(name='Q4_K_M', bits_per_weight=4),
        maximum=131072,
        reasoning={'allowed_options': ['off', 'on'], 'default': 'on'},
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


def _create_mock_chatgpt_store(auth_dir, *, expires_in=3600, scopes=None, refresh_token=FAKE_OAUTH_REFRESH):
    store = ChatGPTStore(auth_dir)
    acct = dict(
        client_id='client_stage5b1_abcdefgh',
        issuer=ISSUER,
        subject='sub-stage5b1-synthetic',
        email=FAKE_USER_EMAIL,
        name='Synthetic Operator',
        scopes=list(PLAN_SCOPES if scopes is None else scopes),
        access_token=FAKE_OAUTH_ACCESS,
        refresh_token=refresh_token,
        id_token='id_FAKE_TOKEN_NEVER_LEAK',
        expires_at=time.time() + expires_in,
    )
    with store.locked():
        store._write(dict(host_id='urn:uuid:stage5b1-host', active='acct-stage5b1', accounts={'acct-stage5b1': acct}))
    return store


def _chatgpt_profile(auth_dir, model='gpt-6-sol'):
    store = ChatGPTStore(auth_dir)
    binding = store.binding()
    return enrich_profile(dict(
        provider='chatgpt',
        base=None,
        model=model,
        context=32768,
        account=binding,
        auth_directory=str(Path(auth_dir).resolve()),
        proof=None,
    ))


def _gemini_profile(model='gemini-2.5-pro', env_name='GEMINI_API_KEY'):
    return enrich_profile(dict(
        provider='gemini',
        base=None,
        model=model,
        context=65536,
        api_key_env=env_name,
    ))


def _antigravity_profile(model='claude-sonnet-5-5-medium'):
    return enrich_profile(dict(
        provider='antigravity',
        base=None,
        model=model,
        context=32768,
        bridge_path=str(DEFAULT_BRIDGE.resolve()),
        bridge_sha256=BRIDGE_SHA256,
    ))


def _build_policy(sha, role_profiles, *, auto_fallback=False, per_role=None, shared_bench=(),
                  allow_goal=False, allow_task_scope=False, allow_excerpts=False):
    profiles = {}
    roles = {}
    for role in ROLES:
        prof = copy.deepcopy(role_profiles.get(role, role_profiles['planner']))
        pid = fingerprint(prof)
        profiles[pid] = prof
        roles[role] = dict(
            profile=pid, mode='manual', locked=False,
            reasoning=copy.deepcopy(LEGACY), calls=3, full_intervention=False, rule='manual-pinned',
        )
    doc = dict(
        schema=ROLE_SCHEMA,
        target_sha256=sha,
        roles=roles,
        profiles=profiles,
        authority=copy.deepcopy(AUTHORITY),
        transfer=dict(allow_goal=allow_goal, allow_task_scope=allow_task_scope, allow_excerpts=allow_excerpts),
    )
    fb_per_role = {}
    if per_role:
        for r, plist in per_role.items():
            ids = []
            for p in plist:
                pid = fingerprint(p)
                profiles[pid] = copy.deepcopy(p)
                ids.append(pid)
            fb_per_role[r] = ids
    fb_shared = []
    for p in shared_bench:
        pid = fingerprint(p)
        profiles[pid] = copy.deepcopy(p)
        fb_shared.append(pid)
    if auto_fallback or fb_per_role or fb_shared:
        fb_doc = dict(auto_fallback=auto_fallback, profiles=fb_shared)
        if fb_per_role:
            fb_doc['per_role'] = fb_per_role
        doc['fallback'] = fb_doc
    return validate_policy(doc, sha)


def _decision_payload(body, *, model_tag='mock', extra_claim=False):
    role = body['role']
    ev_ids = [e['id'] for e in body.get('evidence') or ()]
    req_refs = body.get('decision_constraints', {}).get('required_evidence_refs') or []
    refs = list(dict.fromkeys([*req_refs, *(ev_ids[-2:] if ev_ids else [])]))
    attempted = {tuple(x) for x in (body.get('already_attempted') or ())}
    actions = []
    claims = []
    if role in ('planner', 'analyst'):
        if ('functions', '') not in attempted:
            actions = [{'operation': 'functions', 'procedure': ''}]
        elif ('radare_disassemble', 'stage5b1_fn') not in attempted:
            actions = [{'operation': 'radare_disassemble', 'procedure': 'stage5b1_fn'}]
    elif role in ('analyst-review', 'critic') and extra_claim:
        claims = [{
            'kind': 'function_return',
            'abi': 'sysv_amd64_int32_1arg',
            'procedure': 'stage5b1_fn',
            'arguments': [5],
            'expected_return': 29,
            'evidence_refs': refs[:2],
        }]
    return dict(
        rationale=f'[STAGE5B1_MOCK:{model_tag}] {role} grounded on {refs[:3]}',
        evidence_refs=refs,
        hypotheses=[f'Bounded static hypothesis from {model_tag}'],
        actions=actions,
        assessment='sufficient' if role == 'critic' else 'insufficient',
        claims=claims,
        missing_requirements=[],
    )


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


class _MockChatGPTConn:
    """Deterministic wire-contract mock for ChatGPT Responses SSE (/v1/responses)."""
    def __init__(self, *, model='gpt-6-sol', actual_model=None, status=200, error_body=None,
                 terminal_kind='response.completed', call_name='submit_decision',
                 bad_json=False, fail=None, observed_bodies=None):
        self.model = model
        self.actual_model = actual_model or model
        self.status = status
        self.error_body = error_body
        self.terminal_kind = terminal_kind
        self.call_name = call_name
        self.bad_json = bad_json
        self.fail = fail
        self.observed_bodies = observed_bodies if observed_bodies is not None else []
        self.sock = self
        self._last_body = None

    def connect(self):
        if self.fail == 'connect':
            raise OSError('mock connect refused')

    def settimeout(self, *args):
        pass

    def shutdown(self, *args):
        pass

    def request(self, method, path, body=None, headers=None):
        self._last_body = json.loads(body.decode()) if body else None
        self.observed_bodies.append((method, path, self._last_body))

    def getresponse(self):
        if self.fail == 'timeout':
            raise TimeoutError('mock post-dispatch timeout')
        if self.status != 200:
            raw = self.error_body if self.error_body is not None else json.dumps({'error': {'code': 'request_failed'}}).encode()
            return _MockHttpResp(raw, status=self.status, headers={'x-request-id': 'req_stage5b1'})
        user_item = next(i for i in self._last_body['input'] if i.get('role') == 'user')
        user_body = json.loads(user_item['content'])
        if self.bad_json:
            args_str = '{"broken_schema": true}'
        else:
            args_str = json.dumps(_decision_payload(user_body, model_tag='chatgpt-mock'))
        events = [
            {'type': 'response.created', 'response': {'id': 'resp_stage5b1_cg', 'model': self.actual_model, 'status': 'in_progress'}},
            {
                'type': self.terminal_kind,
                'response': {
                    'id': 'resp_stage5b1_cg',
                    'model': self.actual_model,
                    'status': 'completed' if self.terminal_kind == 'response.completed' else 'incomplete',
                    'output': [{
                        'type': 'function_call',
                        'namespace': 'rea_tools',
                        'name': self.call_name,
                        'call_id': 'call_stage5b1_1',
                        'arguments': args_str,
                    }],
                    'usage': {'input_tokens': 120, 'output_tokens': 45, 'total_tokens': 165},
                    'error': {'code': 'content_filter'} if self.terminal_kind != 'response.completed' else None,
                },
            },
        ]
        raw = ''.join('data: ' + json.dumps(e) + '\n\n' for e in events).encode()
        return _MockHttpResp(raw, status=200, headers={'Content-Type': 'text/event-stream', 'x-request-id': 'req_stage5b1'})

    def close(self):
        pass


class _MockGeminiConn:
    """Deterministic wire-contract mock for Gemini REST API (/v1beta/models/...)."""
    def __init__(self, *, catalog_models=('gemini-2.5-pro', 'gemini-2.5-flash'),
                 status=200, catalog_status=200, finish_reason='STOP', block_reason=None,
                 model_version=None, bad_json=False, fail=None, observed_headers=None, observed_bodies=None):
        self.catalog_models = catalog_models
        self.status = status
        self.catalog_status = catalog_status
        self.finish_reason = finish_reason
        self.block_reason = block_reason
        self.model_version = model_version
        self.bad_json = bad_json
        self.fail = fail
        self.observed_headers = observed_headers if observed_headers is not None else []
        self.observed_bodies = observed_bodies if observed_bodies is not None else []
        self.sock = self
        self._path = ''
        self._body = None

    def connect(self):
        if self.fail == 'connect':
            raise OSError('mock gemini connect refused')

    def settimeout(self, *args):
        pass

    def shutdown(self, *args):
        pass

    def request(self, method, path, body=None, headers=None):
        self._path = path
        self._body = json.loads(body.decode()) if body else None
        self.observed_headers.append(dict(headers or {}))
        self.observed_bodies.append((method, path, self._body))

    def getresponse(self):
        if self.fail == 'timeout' and ':generateContent' in self._path:
            raise TimeoutError('mock gemini post-dispatch timeout')
        if self._path.startswith('/v1beta/models?'):
            if self.catalog_status != 200:
                return _MockHttpResp(b'{"error":{"message":"mock"}}', status=self.catalog_status)
            body = {
                'models': [
                    {
                        'name': f'models/{m}',
                        'displayName': m,
                        'supportedGenerationMethods': ['generateContent'],
                        'inputTokenLimit': 1048576,
                        'outputTokenLimit': 8192,
                    }
                    for m in self.catalog_models
                ]
            }
            return _MockHttpResp(json.dumps(body).encode(), status=200)
        if self.status != 200:
            return _MockHttpResp(b'{"error":{"message":"mock error"}}', status=self.status)
        user_text = self._body['contents'][0]['parts'][0]['text']
        user_body = json.loads(user_text)
        req_model = self._path.split('/models/')[1].split(':')[0]
        if self.block_reason:
            resp_obj = {'promptFeedback': {'blockReason': self.block_reason}, 'candidates': [], 'responseId': 'gem_refused'}
            return _MockHttpResp(json.dumps(resp_obj).encode(), status=200)
        text = '{"wrong_field": 1}' if self.bad_json else json.dumps(_decision_payload(user_body, model_tag='gemini-mock'))
        resp_obj = {
            'responseId': 'gem_resp_stage5b1',
            'modelVersion': self.model_version or (req_model + '-001'),
            'candidates': [{
                'finishReason': self.finish_reason,
                'content': {'role': 'model', 'parts': [{'text': text}]},
            }],
            'usageMetadata': {'promptTokenCount': 140, 'candidatesTokenCount': 55, 'totalTokenCount': 195},
        }
        return _MockHttpResp(json.dumps(resp_obj).encode(), status=200)

    def close(self):
        pass


class _LoopbackLmStudioServer:
    """Controlled deterministic loopback LM Studio fixture server for real QProcess GUI proofs."""
    def __init__(self, models=('fixture-primary', 'fixture-critic-backup', 'fixture-planner-backup'),
                 *, unloaded_models=(), fail_429_models=()):
        self.models = list(models)
        self.unloaded_models = set(unloaded_models)
        self.fail_429_models = set(fail_429_models)
        self.calls = []
        self.lock = threading.Lock()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == '/api/v1/models':
                    with outer.lock:
                        loaded = [m for m in outer.models if m not in outer.unloaded_models]
                    body = {
                        'models': [
                            {
                                'key': m,
                                'type': 'llm',
                                'max_context_length': 131072,
                                'quantization': {'name': 'Q4_K_M', 'bits_per_weight': 4},
                                'capabilities': {'reasoning': {'allowed_options': ['off', 'on'], 'default': 'on'}},
                                'loaded_instances': [{'id': m, 'config': {'context_length': 32768}}],
                            }
                            for m in loaded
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
                    is_429 = model_id in outer.fail_429_models
                    call_n = len(outer.calls)
                if is_429:
                    raw = json.dumps({'error': {'code': 'rate_limit_exceeded', 'message': 'quota reached'}}).encode()
                    self.send_response(429)
                    self.send_header('Content-Type', 'application/json')
                    self.send_header('Content-Length', str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                dec = _decision_payload(user_body, model_tag=model_id, extra_claim=(role == 'critic'))
                resp = {
                    'id': f'lm-5b1-{call_n}',
                    'model': model_id,
                    'choices': [{
                        'index': 0,
                        'finish_reason': 'stop',
                        'message': {'role': 'assistant', 'content': json.dumps(dec)},
                    }],
                    'usage': {
                        'prompt_tokens': 300 + call_n,
                        'completion_tokens': 80,
                        'total_tokens': 380 + call_n,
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


class Stage5B1CloudFallbackTests(unittest.TestCase):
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
            'GEMINI_API_KEY': '',
        })
        self.env.start()
        self.addCleanup(self.env.stop)
        self.addCleanup(lambda: _drain(self.app, lambda: not rehkc_role_panel._workers, timeout=3.0))

    def _build_elf(self, name='benign_stage5b1.elf'):
        target = self.root / name
        if not shutil.which('cc'):
            self.skipTest('cc compiler required')
        src = self.root / (name + '.c')
        src.write_text(
            'const char *MARKER = "ANKARE_STAGE5B1_OWNED_FIXTURE";\n'
            'int stage5b1_fn(int x) { return x * 4 + 9; }\n'
            'int main(void) { return stage5b1_fn(5) + MARKER[0]; }\n'
        )
        subprocess.run(['cc', '-O1', '-fno-pie', '-no-pie', '-o', str(target), str(src)],
                       check=True, capture_output=True)
        return target

    def test_01_provider_health_safe_identity_no_secret_leaks_and_codex_disabled(self):
        """Req 1, 2, 4: Safe read-only provider health/onboarding without secrets, billable calls, or Codex enablement."""
        auth_ok = self.root / 'cg-ok'
        _create_mock_chatgpt_store(auth_ok, expires_in=3600)
        auth_exp = self.root / 'cg-exp'
        _create_mock_chatgpt_store(auth_exp, expires_in=-120)
        auth_noscope = self.root / 'cg-noscope'
        _create_mock_chatgpt_store(auth_noscope, expires_in=3600, scopes=['openid'])

        # 1. With GEMINI_API_KEY missing and valid OAuth store (consent OFF)
        h1 = inspect_provider_health(
            lmstudio_state={'status': 'loaded', 'models': ('m1',)},
            auth_directory=auth_ok,
            transfer={'allow_goal': False, 'allow_task_scope': False, 'allow_excerpts': False},
        )
        self.assertEqual(h1['billable_calls_made'], 0)
        self.assertFalse(h1['secret_leaks'])
        self.assertEqual(h1['providers']['gemini']['state'], 'blocked_missing_api_key')
        self.assertFalse(h1['providers']['gemini']['available'])
        self.assertEqual(h1['providers']['chatgpt']['state'], 'ready_oauth_consent_needed')
        self.assertTrue(h1['providers']['chatgpt']['account_sha256'])
        self.assertFalse(h1['providers']['codex_bican']['available'])
        self.assertEqual(h1['providers']['codex_bican']['state'], GATEWAY_STATUS_BLOCKED)
        # Never leak access_token, refresh_token, email, or id_token!
        dumped1 = json.dumps(h1)
        for secret in (FAKE_OAUTH_ACCESS, FAKE_OAUTH_REFRESH, FAKE_USER_EMAIL, 'id_FAKE_TOKEN_NEVER_LEAK'):
            self.assertNotIn(secret, dumped1)

        # 2. Expired token -> honest refresh_required (ZERO refresh attempt!)
        h_exp = inspect_provider_health(auth_directory=auth_exp)
        self.assertEqual(h_exp['providers']['chatgpt']['state'], 'token_expired_refresh_required')
        self.assertFalse(h_exp['providers']['chatgpt']['available'])

        # 3. Missing plan scopes -> blocked_missing_plan_scopes
        h_ns = inspect_provider_health(auth_directory=auth_noscope)
        self.assertEqual(h_ns['providers']['chatgpt']['state'], 'blocked_missing_plan_scopes')

        # 4. With GEMINI_API_KEY set -> ready_api_key_untested, and key value NEVER leaked!
        with patch.dict(os.environ, {'GEMINI_API_KEY': FAKE_GEMINI_SECRET}):
            h2 = inspect_provider_health(
                auth_directory=auth_ok,
                transfer={'allow_goal': True, 'allow_task_scope': True, 'allow_excerpts': False},
            )
            self.assertEqual(h2['providers']['gemini']['state'], 'ready_api_key_untested')
            self.assertNotIn(FAKE_GEMINI_SECRET, json.dumps(h2))

        # 5. Profile capability summaries expose safe endpoint/account identity and NO fabricated Thinking!
        for prof in (
            _lm_profile('local-m'),
            _chatgpt_profile(auth_ok, 'gpt-6-sol'),
            _gemini_profile('gemini-2.5-pro'),
            _antigravity_profile('claude-sonnet-5-5-medium'),
        ):
            s = profile_capability_summary(prof, transfer={'allow_goal': True, 'allow_task_scope': True, 'allow_excerpts': False})
            self.assertFalse(s['thinking_supported'])
            self.assertTrue(s['endpoint_identity'])
            self.assertTrue(s['account_identity'])
            for secret in (FAKE_OAUTH_ACCESS, FAKE_OAUTH_REFRESH, FAKE_USER_EMAIL, FAKE_GEMINI_SECRET):
                self.assertNotIn(secret, json.dumps(s))

    def test_02_all_four_roles_distinct_providers_mock_wire_contracts_and_idempotent_replay(self):
        """Req 1, 2, 5: Planner=ChatGPT SSE, Analyst=Gemini REST, Analyst-Review=Antigravity MCP, Critic=LM Studio."""
        target = self._build_elf('four_providers.elf')
        sha = hashlib.sha256(target.read_bytes()).hexdigest()
        auth_dir = self.root / 'auth-4p'
        _create_mock_chatgpt_store(auth_dir)

        srv = _LoopbackLmStudioServer(models=('critic-local',)).start()
        self.addCleanup(srv.stop)

        p_cg = _chatgpt_profile(auth_dir, 'gpt-6-sol')
        p_gm = _gemini_profile('gemini-2.5-pro')
        p_ag = _antigravity_profile('claude-sonnet-5-5-medium')
        p_lm = _lm_profile('critic-local', base=srv.base)

        policy = _build_policy(
            sha,
            {'planner': p_cg, 'analyst': p_gm, 'analyst-review': p_ag, 'critic': p_lm},
            auto_fallback=False,
            allow_goal=True, allow_task_scope=True, allow_excerpts=False,
        )

        cg_bodies = []
        gm_headers = []
        gm_bodies = []
        ag_calls = []

        def fake_ag_mcp(path, name, arguments=None, *, timeout=40):
            ag_calls.append((name, arguments))
            if name == 'antigravity_models':
                return {'models': {'claude-sonnet-5-5-medium': 'Sonnet 5.5'}}
            user_body = json.loads(json.loads(arguments['input'])['messages'][1]['content'])
            return {
                'requested_model': arguments['model'],
                'role': arguments['role'],
                'structured_output': _decision_payload(user_body, model_tag='antigravity-mock'),
                'usage': {'total_tokens': 88},
            }

        class FakeTools:
            ida = None
            sandbox = None
            native_identity = {'fixture': 'stage5b1-static'}
            def __init__(self): self.calls = []
            def execute(self, ctx, action):
                self.calls.append(action)
                return dict(engine='radare2', observation=f'mock static {action["operation"]}')
            def close(self): return True

        tools = FakeTools()
        store = EvidenceStore(self.root / 'four_providers.sqlite')
        self.addCleanup(store.close)
        with patch.dict(os.environ, {'GEMINI_API_KEY': FAKE_GEMINI_SECRET}):
            roles, role_prepare = make_roles(policy, sha)
            reg = registry_for(tools, roles)
            register_routing_operations(reg)
            cfg = dict(
                configuration_for(tools, roles, 'Analyze stage5b1_fn across 4 distinct providers', rounds=1),
                role_policy=policy,
                role_models=roles.identity,
                review_order='analysis_before_critic',
                native_dispatch_limit=2,
                workflow='rea.goal-static/1',
            )
            c = RunCoordinator(target, store, reg, local_authority(reg), configuration=cfg,
                               budgets=dict(model_calls=24, tokens=1048576, active_ms=14400000))
            self.addCleanup(c.close)
            roles.bind(c, role_prepare)

            def route_https(host, *a, **kw):
                if host == 'api.openai.com':
                    return _MockChatGPTConn(observed_bodies=cg_bodies)
                if host == 'generativelanguage.googleapis.com':
                    return _MockGeminiConn(observed_headers=gm_headers, observed_bodies=gm_bodies)
                raise AssertionError(f'Unexpected HTTPS host: {host}')

            with patch.object(ChatGPTStore, 'models', return_value=[{'slug': 'gpt-6-sol', 'display_name': 'GPT-6 Sol', 'visibility': 'list'}]), \
                 patch('http.client.HTTPSConnection', side_effect=route_https), \
                 patch('rea_antigravity_adapter.mcp_call', side_effect=fake_ag_mcp):
                report = LlmAnalysis(c.master, roles, tools, 'Analyze stage5b1_fn across 4 distinct providers',
                                     rounds=1, ordered_review=True).run()
                c.close(completed=True)

            self.assertEqual(report['status'], 'partial')
            self.assertFalse(report['goal_verified'])
            # Verify each role ran on its exact assigned provider!
            decs = {e['payload']['role']: e['payload'] for e in report['evidence'] if e['kind'] == 'agent_decision'}
            self.assertEqual(decs['planner']['transport']['provider'], 'chatgpt')
            self.assertEqual(decs['analyst']['transport']['provider'], 'gemini')
            self.assertEqual(decs['analyst-review']['transport']['provider'], 'antigravity')
            self.assertEqual(decs['critic']['transport']['provider'], 'lmstudio')
            self.assertIs(decs['analyst-review']['transport']['actual_model_verified'], False)
            # Verify allow_excerpts=False withheld excerpts on cloud wire!
            self.assertTrue(cg_bodies)
            self.assertIn('[withheld by transfer policy]', json.dumps(cg_bodies[0][2]))
            # Verify Gemini received x-goog-api-key header AND never leaked secret into SQLite!
            self.assertTrue(any(h.get('x-goog-api-key') == FAKE_GEMINI_SECRET for h in gm_headers))
            sqlite_bytes = (self.root / 'four_providers.sqlite').read_bytes()
            for secret in (FAKE_GEMINI_SECRET, FAKE_OAUTH_ACCESS, FAKE_OAUTH_REFRESH, FAKE_USER_EMAIL):
                self.assertNotIn(secret.encode(), sqlite_bytes)
            # Verify Gemini emitted safe observing() provider events!
            self.assertTrue(any(e['kind'] == 'model_provider_event' and e['payload'].get('transport') == 'https://generativelanguage.googleapis.com/v1beta/generateContent'
                                for e in report['evidence']))

            # Completed replay -> ZERO new LLM or tool calls!
            before_counts = (len(cg_bodies), len(gm_bodies), len(ag_calls), len(srv.calls), len(tools.calls))
            c2 = RunCoordinator(target, store, reg, local_authority(reg), run_id=c.run_id, configuration=cfg,
                                budgets=dict(model_calls=24, tokens=1048576, active_ms=14400000))
            self.addCleanup(c2.close)
            roles.bind(c2, role_prepare)
            rep2 = LlmAnalysis(c2.master, roles, tools, 'Analyze stage5b1_fn across 4 distinct providers',
                               rounds=1, ordered_review=True).run()
            self.assertEqual(rep2['run_id'], report['run_id'])
            self.assertEqual((len(cg_bodies), len(gm_bodies), len(ag_calls), len(srv.calls), len(tools.calls)), before_counts)

    def test_03_negative_matrix_fail_closed_and_eligibility_guardrails(self):
        """Req 3, 5: Exhaustive negative matrix — 401/403, timeout, schema, context, mismatch, refusal, consent, order, crossover."""
        # 3a. Eligibility classification allowlist check
        self.assertEqual(classify_fallback_eligibility(ModelUnavailable('not loaded')), (True, 'model_not_loaded'))
        self.assertEqual(classify_fallback_eligibility(InferenceNotSent('connect failed')), (True, 'connection_not_sent'))
        self.assertEqual(classify_fallback_eligibility(ProviderRejected('quota 429', {'http_status': 429, 'error_code': 'resource_exhausted'})), (True, 'quota_exhausted'))
        self.assertEqual(classify_fallback_eligibility(ProviderRejected('absent', {'http_status': 404, 'error_code': 'model_not_found'})), (True, 'model_not_found'))

        # Strictly INELIGIBLE (fail-closed) cases:
        ineligible_cases = [
            (ProviderRejected('401', {'http_status': 401, 'error_code': 'invalid_api_key'}), 'auth_failure'),
            (ProviderRejected('403', {'http_status': 403, 'error_code': 'permission_denied'}), 'auth_failure'),
            (ProviderRejected('wrong model', {'error_code': 'model_identity_mismatch'}), 'identity_mismatch'),
            (ProviderRejected('safety block', {'error_code': 'provider_refusal', 'finish_reason': 'SAFETY'}), 'provider_refusal'),
            (ProviderRejected('incomplete', {'terminal_event': 'response.incomplete'}), 'provider_refusal'),
            (ProviderRejected('post completed', {'terminal_event': 'response.completed'}), 'post_completed_rejection'),
            (ProviderRejected('bad req 400', {'http_status': 400, 'error_code': 'invalid_request'}), 'context_or_request_invalid'),
            (ModelOutputError('invalid json', {}), 'model_output_error'),
            (InferenceUnresolved('timeout after POST', {'phase': 'dispatch_started'}), 'ambiguous_unresolved'),
            (TimeoutError('socket timeout'), 'non_fallback_error'),
            (ValueError('Cloud input budget exceeded'), 'context_or_request_invalid'),
            (BudgetExhausted('group limit'), 'budget_exhausted'),
        ]
        for exc, expected_cat in ineligible_cases:
            with self.subTest(category=expected_cat):
                elig, cat = classify_fallback_eligibility(exc)
                self.assertFalse(elig, f'{exc!r} must NOT be eligible for fallback')
                self.assertEqual(cat, expected_cat)

        # 3b. Wire-level Gemini negative tests: missing key, 401, 403, 400, 429, 503, SAFETY refusal, MAX_TOKENS, model mismatch!
        sha = 'a' * 64
        consent = CloudConsent(sha, allow_goal=True, allow_excerpts=False, allow_task_scope=True)
        schema = object_schema({'ok': {'type': 'boolean'}})
        msgs = [
            {'role': 'system', 'content': 'Return JSON ok=true.'},
            {'role': 'user', 'content': json.dumps({'target_sha256': sha, 'goal': 'g', 'role': 'planner', 'instruction': 'i', 'evidence': []})},
        ]
        g_ad = GeminiApiAdapter('gemini-2.5-pro', consent)
        # Missing API key -> ProviderRejected(401, invalid_api_key) -> NOT eligible for fallback!
        with self.assertRaises(ProviderRejected) as ctx:
            g_ad.prepare()
        self.assertFalse(classify_fallback_eligibility(ctx.exception)[0])
        self.assertEqual(ctx.exception.provenance.get('http_status'), 401)

        with patch.dict(os.environ, {'GEMINI_API_KEY': FAKE_GEMINI_SECRET}):
            for status, expect_elig in ((401, False), (403, False), (400, False), (429, True), (404, True)):
                with self.subTest(gemini_http=status):
                    g = GeminiApiAdapter('gemini-2.5-pro', consent)
                    with patch('rea_gemini_adapter.http.client.HTTPSConnection', return_value=_MockGeminiConn(status=status)):
                        with self.assertRaises(ProviderRejected) as raised:
                            g.complete(msgs, schema)
                    self.assertEqual(classify_fallback_eligibility(raised.exception)[0], expect_elig)
            # 503 -> InferenceUnresolved (never fallback)
            g503 = GeminiApiAdapter('gemini-2.5-pro', consent)
            with patch('rea_gemini_adapter.http.client.HTTPSConnection', return_value=_MockGeminiConn(status=503)):
                with self.assertRaises(InferenceUnresolved) as r503:
                    g503.complete(msgs, schema)
            self.assertFalse(classify_fallback_eligibility(r503.exception)[0])
            # SAFETY refusal -> ProviderRejected (never fallback)
            gsafe = GeminiApiAdapter('gemini-2.5-pro', consent)
            with patch('rea_gemini_adapter.http.client.HTTPSConnection', return_value=_MockGeminiConn(finish_reason='SAFETY')):
                with self.assertRaises(ProviderRejected) as rsafe:
                    gsafe.complete(msgs, schema)
            self.assertEqual(classify_fallback_eligibility(rsafe.exception), (False, 'provider_refusal'))
            # promptFeedback blockReason -> ProviderRejected (never fallback)
            gblk = GeminiApiAdapter('gemini-2.5-pro', consent)
            with patch('rea_gemini_adapter.http.client.HTTPSConnection', return_value=_MockGeminiConn(block_reason='SAFETY')):
                with self.assertRaises(ProviderRejected) as rblk:
                    gblk.complete(msgs, schema)
            self.assertEqual(classify_fallback_eligibility(rblk.exception), (False, 'provider_refusal'))
            # MAX_TOKENS -> ProviderRejected (never fallback)
            gmax = GeminiApiAdapter('gemini-2.5-pro', consent)
            with patch('rea_gemini_adapter.http.client.HTTPSConnection', return_value=_MockGeminiConn(finish_reason='MAX_TOKENS')):
                with self.assertRaises(ProviderRejected) as rmax:
                    gmax.complete(msgs, schema)
            self.assertEqual(classify_fallback_eligibility(rmax.exception), (False, 'provider_refusal'))
            # Wrong modelVersion -> identity_mismatch (never fallback, never relabeled)
            gmis = GeminiApiAdapter('gemini-2.5-pro', consent)
            with patch('rea_gemini_adapter.http.client.HTTPSConnection', return_value=_MockGeminiConn(model_version='gemini-1.5-flash')):
                with self.assertRaises(ProviderRejected) as rmis:
                    gmis.complete(msgs, schema)
            self.assertEqual(classify_fallback_eligibility(rmis.exception), (False, 'identity_mismatch'))
            # Timeout after dispatch -> InferenceUnresolved (never fallback)
            gto = GeminiApiAdapter('gemini-2.5-pro', consent)
            with patch('rea_gemini_adapter.http.client.HTTPSConnection', return_value=_MockGeminiConn(fail='timeout')):
                with self.assertRaises(InferenceUnresolved) as rto:
                    gto.complete(msgs, schema)
            self.assertFalse(classify_fallback_eligibility(rto.exception)[0])

        # 3c. Policy schema negative guards: >3, duplicates, wrong role, unconsented cloud auto_fallback, empty auto_fallback
        lm1, lm2, lm3, lm4 = _lm_profile('m1'), _lm_profile('m2'), _lm_profile('m3'), _lm_profile('m4')
        gm = _gemini_profile('gemini-2.5-pro')
        # Wrong role ('semantic') in per_role
        with self.assertRaises(ValueError):
            _build_policy(sha, {'planner': lm1}, auto_fallback=True, per_role={'semantic': [lm2]})
        # >3 backups in per_role
        with self.assertRaises(ValueError):
            _build_policy(sha, {'planner': lm1}, auto_fallback=True, per_role={'planner': [lm1, lm2, lm3, lm4]})
        # Duplicates in per_role
        with self.assertRaises(ValueError):
            _build_policy(sha, {'planner': lm1}, auto_fallback=True, per_role={'planner': [lm2, lm2]})
        # auto_fallback=True with empty per_role & empty shared_bench
        with self.assertRaises(ValueError):
            _build_policy(sha, {'planner': lm1}, auto_fallback=True, per_role={'planner': []})
        # Local->Cloud fallback with consent OFF must be rejected when auto_fallback=True!
        with self.assertRaises(ValueError):
            _build_policy(sha, {'planner': lm1}, auto_fallback=True, per_role={'planner': [gm]},
                          allow_goal=False, allow_task_scope=False)
        # Same preference with auto_fallback=False is stored as preference-only and builds ZERO fallback adapters!
        pref_only = _build_policy(sha, {'planner': lm1}, auto_fallback=False, per_role={'planner': [gm]},
                                  allow_goal=False, allow_task_scope=False)
        roles_off, _ = make_roles(pref_only, sha)
        self.assertFalse(roles_off.fallback['auto_fallback'])
        self.assertEqual(roles_off.fallback['per_role_adapters'], {})

    def test_04_per_role_fallback_cloud_to_local_local_to_cloud_no_crossover_and_idempotent_resume(self):
        """Req 3, 5: Per-role opt-in routing (Cloud->Local, Local->Cloud), zero role crossover, auto OFF pause, idempotent resume."""
        target = self.root / 'benign_bytes.bin'
        target.write_bytes(b'owned synthetic bytes for stage5b1 routing proof')
        sha = hashlib.sha256(target.read_bytes()).hexdigest()
        auth_dir = self.root / 'auth-fb'
        _create_mock_chatgpt_store(auth_dir)

        lm_primary = _lm_profile('local-primary')
        lm_backup_c = _lm_profile('critic-local-backup')
        cg_backup_p = _chatgpt_profile(auth_dir, 'gpt-6-sol')
        gm_primary_c = _gemini_profile('gemini-2.5-pro')
        schema = object_schema({'ok': {'type': 'boolean'}})

        def make_msg(role, nonce=0):
            return [
                {'role': 'system', 'content': 'Return JSON ok=true.'},
                {'role': 'user', 'content': json.dumps({
                    'target_sha256': sha, 'goal': 'Test fallback routing', 'role': role,
                    'instruction': f'Step {nonce}',
                    'evidence': [{'id': 1, 'agent': 'static', 'kind': 'header_observation',
                                  'data_excerpt': 'SENSITIVE_LOCAL_EXCERPT_DO_NOT_LEAK', 'truncated': False}],
                })},
            ]

        # 4A. Per-role routing ON:
        #   - planner: Local -> Cloud (lm_primary ModelUnavailable -> cg_backup_p succeeds; allow_excerpts=False!)
        #   - critic:  Cloud -> Local (gm_primary_c 429 quota -> dup skipped -> lm_backup_c succeeds!)
        #   - analyst: NO per_role entry -> must NOT borrow planner's or critic's backups (zero role crossover)!
        policy_on = _build_policy(
            sha,
            {'planner': lm_primary, 'analyst': lm_primary, 'analyst-review': lm_primary, 'critic': gm_primary_c},
            auto_fallback=True,
            per_role={
                'planner': [cg_backup_p],
                'critic': [gm_primary_c, lm_backup_c],  # first entry duplicates primary -> must skip without retry!
            },
            allow_goal=True, allow_task_scope=True, allow_excerpts=False,
        )
        store = EvidenceStore(self.root / 'fb_on.sqlite')
        self.addCleanup(store.close)
        with patch.dict(os.environ, {'GEMINI_API_KEY': FAKE_GEMINI_SECRET}):
            roles, _ = make_roles(policy_on, sha)
            reg = registry_for(model=roles)
            register_routing_operations(reg)
            cfg = dict(role_policy=policy_on, role_models=roles.identity, workflow='rea.goal-static/1')
            c = RunCoordinator(target, store, reg, local_authority(reg), configuration=cfg,
                               budgets=dict(model_calls=24, tokens=1048576, active_ms=14400000))
            self.addCleanup(c.close)
            roles.bind(c, lambda *a: dict(state='mock_ok'))

            cg_seen = []
            def fake_local_complete(adapter, messages, sch=None, **kw):
                if adapter.model == 'local-primary':
                    raise ModelUnavailable('local-primary not loaded')
                return dict(value={'ok': True}, model=adapter.model, transport=adapter.identity, usage={'total_tokens': 12}, elapsed=0.02)

            def fake_cg_complete(adapter, messages, sch=None, **kw):
                proj = adapter.consent.project(messages, sch)
                cg_seen.append(proj)
                return dict(value={'ok': True}, model=adapter.model, transport=adapter.identity, usage={'total_tokens': 20}, elapsed=0.03)

            gm_calls = []
            def fake_gm_complete(adapter, messages, sch=None, **kw):
                gm_calls.append(adapter.model)
                raise ProviderRejected('Gemini quota 429', {'http_status': 429, 'error_code': 'resource_exhausted'})

            with patch.object(LocalModelAdapter, 'complete', autospec=True, side_effect=fake_local_complete), \
                 patch.object(ChatGPTModelAdapter, 'complete', autospec=True, side_effect=fake_cg_complete), \
                 patch.object(GeminiApiAdapter, 'complete', autospec=True, side_effect=fake_gm_complete):
                # Planner: Local -> Cloud
                res_p = roles.complete(make_msg('planner', 1), schema)
                self.assertEqual(res_p['transport']['provider'], 'chatgpt')
                self.assertEqual(len(cg_seen), 1)
                self.assertNotIn('SENSITIVE_LOCAL_EXCERPT_DO_NOT_LEAK', json.dumps(cg_seen[0]))
                self.assertIn('[withheld by transfer policy]', json.dumps(cg_seen[0]))

                # Idempotent resume for planner: calling complete() again returns saved fallback receipt with ZERO new calls!
                res_p_replay = roles.complete(make_msg('planner', 1), schema)
                self.assertEqual(res_p_replay, res_p)
                self.assertEqual(len(cg_seen), 1)

                # Critic: Cloud -> Local (duplicate primary skipped; Gemini called ONCE only!)
                res_c = roles.complete(make_msg('critic', 1), schema)
                self.assertEqual(res_c['transport']['provider'], 'lmstudio')
                self.assertEqual(res_c['model'], 'critic-local-backup')
                self.assertEqual(gm_calls, ['gemini-2.5-pro'])

                # Analyst: NO fallback entry -> fails closed without crossing over to planner/critic backups!
                with self.assertRaises(ModelUnavailable):
                    roles.complete(make_msg('analyst', 1), schema)
                self.assertEqual(len(cg_seen), 1)  # Never borrowed planner's ChatGPT backup!

            ev = store.read(c.run_id, sha)
            fb_rows = [e['payload'] for e in ev if e['kind'] == 'role_explicit_fallback']
            self.assertEqual(len(fb_rows), 2)
            p_fb = next(x for x in fb_rows if x['role'] == 'planner')
            c_fb = next(x for x in fb_rows if x['role'] == 'critic')
            self.assertEqual(p_fb['fallback_scope'], 'per_role')
            self.assertEqual(p_fb['transfer_direction'], 'local_to_cloud')
            self.assertIs(p_fb['committed_response'], False)
            self.assertIs(p_fb['committed_tool_side_effects'], False)
            self.assertEqual(c_fb['fallback_scope'], 'per_role')
            self.assertEqual(c_fb['transfer_direction'], 'cloud_to_local')
            self.assertEqual(c_fb['bench_index'], 2)  # slot 1 was duplicate of primary, skipped!
            self.assertEqual(len(c_fb['skipped_duplicates']), 1)

            # Verify analyst blocked audit recorded!
            blk_rows = [e['payload'] for e in ev if e['kind'] == 'role_fallback_blocked' and e['payload']['role'] == 'analyst']
            self.assertEqual(len(blk_rows), 1)
            self.assertEqual(blk_rows[0]['block_reason'], 'no_role_fallback_candidates')

        # 4B. auto_fallback=OFF with per_role configured -> pauses with role_fallback_blocked & manual_alternatives, 0 fallback calls!
        policy_off = _build_policy(
            sha,
            {'planner': lm_primary, 'analyst': lm_primary, 'analyst-review': lm_primary, 'critic': gm_primary_c},
            auto_fallback=False,
            per_role={'critic': [lm_backup_c]},
            allow_goal=True, allow_task_scope=True, allow_excerpts=False,
        )
        store_off = EvidenceStore(self.root / 'fb_off.sqlite')
        self.addCleanup(store_off.close)
        with patch.dict(os.environ, {'GEMINI_API_KEY': FAKE_GEMINI_SECRET}):
            roles_off, _ = make_roles(policy_off, sha)
            reg_off = registry_for(model=roles_off)
            register_routing_operations(reg_off)
            c_off = RunCoordinator(target, store_off, reg_off, local_authority(reg_off),
                                   configuration=dict(role_policy=policy_off, role_models=roles_off.identity, workflow='rea.goal-static/1'),
                                   budgets=dict(model_calls=24, tokens=1048576, active_ms=14400000))
            self.addCleanup(c_off.close)
            roles_off.bind(c_off, lambda *a: dict(state='mock_ok'))
            local_called = []
            with patch.object(GeminiApiAdapter, 'complete', side_effect=ProviderRejected('429 quota', {'http_status': 429})), \
                 patch.object(LocalModelAdapter, 'complete', side_effect=lambda *a, **kw: local_called.append(1)):
                with self.assertRaises(ProviderRejected):
                    roles_off.complete(make_msg('critic', 1), schema)
            self.assertEqual(local_called, [])
            ev_off = store_off.read(c_off.run_id, sha)
            blk = [e['payload'] for e in ev_off if e['kind'] == 'role_fallback_blocked']
            self.assertEqual(len(blk), 1)
            self.assertFalse(blk[0]['auto_fallback_enabled'])
            self.assertEqual(blk[0]['block_reason'], 'auto_fallback_disabled')
            self.assertEqual(blk[0]['manual_alternatives'][0]['model'], 'critic-local-backup')

        # 4C. Account binding drift right before Local->Cloud fallback -> blocked fail-closed!
        store_drift = EvidenceStore(self.root / 'fb_drift.sqlite')
        self.addCleanup(store_drift.close)
        roles_dr, _ = make_roles(policy_on, sha)
        reg_dr = registry_for(model=roles_dr)
        register_routing_operations(reg_dr)
        c_dr = RunCoordinator(target, store_drift, reg_dr, local_authority(reg_dr),
                              configuration=dict(role_policy=policy_on, role_models=roles_dr.identity, workflow='rea.goal-static/1'),
                              budgets=dict(model_calls=24, tokens=1048576, active_ms=14400000))
        self.addCleanup(c_dr.close)
        roles_dr.bind(c_dr, lambda *a: dict(state='mock_ok'))
        # Mutate stored ChatGPT account client_id on disk before fallback fires!
        cg_store = ChatGPTStore(auth_dir)
        with cg_store.locked():
            d = cg_store._read()
            d['accounts']['acct-stage5b1']['client_id'] = 'client_MUTATED_DRIFT'
            cg_store._write(d)
        with patch.object(LocalModelAdapter, 'complete', side_effect=ModelUnavailable('local down')):
            with self.assertRaises(RecoveryRequired):
                roles_dr.complete(make_msg('planner', 9), schema)
        ev_dr = store_drift.read(c_dr.run_id, sha)
        self.assertTrue(any(e['kind'] == 'role_fallback_blocked' and e['payload'].get('category') == 'consent_or_identity_gate_failed' for e in ev_dr))

    def test_05_production_gui_qprocess_per_role_fallback_off_manual_reassign_and_optin_on(self):
        """Req 1, 3, 4, 5: Full GoalDialog -> QProcess -> RunCoordinator -> TaskStore flow for OFF/manual + ON/per-role."""
        target = self._build_elf('gui_stage5b1.elf')
        engine = self.root / 'dummy_engine'
        engine.write_bytes(b'not-invoked')
        srv = _LoopbackLmStudioServer(
            models=('fixture-primary', 'fixture-critic-primary', 'fixture-critic-backup'),
        ).start()
        self.addCleanup(srv.stop)

        # --- Flow A: auto_fallback=OFF (default) + per_role preference stored in manifest ---
        # Make fixture-critic-primary fail with HTTP 429 -> pauses -> operator reassigns -> resumes -> 0 duplicate tools!
        dlg = GoalDialog(target=str(target), engine=str(engine),
                         settings=dict(provider='lmstudio', server_base=srv.base, model='fixture-primary'))
        self.addCleanup(dlg.close)
        self.assertTrue(_drain(self.app, lambda: dlg.role_panel.lmstudio_state() is not None, timeout=5.0))
        _drain(self.app, lambda: not rehkc_role_panel._workers, timeout=3.0)

        # Assign critic manually to fixture-critic-primary; set critic per-role preference to fixture-critic-backup; keep auto_fallback OFF!
        by_model = {e['profile']['model']: k for k, e in dlg.role_panel.catalog.items()}
        cr = dlg.role_panel.rows['critic']
        cr['mode'].setCurrentIndex(cr['mode'].findData('manual'))
        cr['model'].setCurrentIndex(cr['model'].findData(by_model['fixture-critic-primary']))
        dlg.role_panel.set_role_fallback_preferences('critic', [by_model['fixture-critic-backup']])
        self.assertFalse(dlg.role_panel.auto_fallback.isChecked())
        self.assertIn('Bulut sağlayıcı hazırlığı', dlg.readiness_label.text())
        self.assertIn('BAĞLI DEĞİL / KULLANILAMIYOR', dlg.readiness_label.text())

        # Now mark fixture-critic-primary as unloaded BEFORE run starts so critic hits ModelUnavailable!
        with srv.lock:
            srv.unloaded_models.add('fixture-critic-primary')

        dlg.goal_edit.setText('Inspect stage5b1_fn with auto_fallback OFF then manual reassign')
        dlg.start()
        self.assertIsNotNone(dlg.job_dir, dlg.status_label.text())
        self.assertTrue(_drain(self.app, lambda: not dlg.is_running, timeout=25.0), dlg.log_text.toPlainText())
        dlg._refresh()

        # Verify persisted run manifest contains per_role with auto_fallback=False!
        self.assertFalse(dlg.record['role_policy']['fallback']['auto_fallback'])
        self.assertEqual(dlg.record['role_policy']['fallback']['per_role']['critic'], [by_model['fixture-critic-backup']])
        # Run paused because auto_fallback is OFF; backup was NEVER called!
        self.assertIn(dlg.snapshot['state'], ('paused', 'approval_required', 'failed'))
        self.assertFalse(any(m == 'fixture-critic-backup' for _, m in srv.calls))
        # SQLite recorded role_fallback_blocked with manual_alternatives!
        blk_ev = [e for e in dlg.snapshot['evidence'] if e['kind'] == 'role_fallback_blocked']
        self.assertTrue(blk_ev)
        self.assertEqual(blk_ev[-1]['payload']['block_reason'], 'auto_fallback_disabled')
        guidance = build_blocked_guidance(dlg.snapshot)
        self.assertTrue(guidance['blocked'])
        self.assertIn('fixture-critic-backup', guidance['reason'])

        # Negative check: reassigning local-only run to unconsented cloud profile MUST fail closed!
        with self.assertRaises(ValueError):
            reassign_role_model(dlg.state_path, dlg.run_id, 'critic', _gemini_profile('gemini-2.5-pro'), reason='unconsented')

        # Operator manually reassigns critic to fixture-critic-backup and resumes in fresh GoalDialog!
        backup_prof = dlg.role_panel.catalog[by_model['fixture-critic-backup']]['profile']
        reassign_role_model(dlg.state_path, dlg.run_id, 'critic', backup_prof, reason='operator_manual_route')
        tools_before_resume = len([e for e in dlg.snapshot['evidence'] if e['kind'] == 'tool_result'])

        run_json = dlg.job_dir / 'run.json'
        restarted = GoalDialog()
        self.addCleanup(restarted.close)
        restarted.open_record(run_json)
        self.assertEqual(restarted.run_id, dlg.run_id, restarted.status_label.text())
        self.assertEqual(restarted.role_panel.role_fallback_preferences['critic'], [by_model['fixture-critic-backup']])
        restarted.resume()
        self.assertTrue(_drain(self.app, lambda: not restarted.is_running, timeout=25.0), restarted.log_text.toPlainText())
        restarted._refresh()

        self.assertEqual(restarted.snapshot['state'], 'completed')
        tools_after_resume = len([e for e in restarted.snapshot['evidence'] if e['kind'] == 'tool_result'])
        # ZERO duplicate tool executions across pause + reassign + resume!
        self.assertEqual(tools_after_resume, tools_before_resume)
        # Earlier planner/analyst/analyst-review decisions keep immutable fixture-primary attribution!
        decs_a = {e['payload']['role']: e['payload']['model'] for e in restarted.snapshot['evidence'] if e['kind'] == 'agent_decision'}
        self.assertEqual(decs_a['planner'], 'fixture-primary')
        self.assertEqual(decs_a['analyst'], 'fixture-primary')
        self.assertEqual(decs_a['analyst-review'], 'fixture-primary')
        self.assertEqual(decs_a['critic'], 'fixture-critic-backup')
        self.assertIn('OPERATÖR YENİDEN ATAMA', restarted.drilldown_text.toPlainText())

        # Negative check: reassign on completed run fails closed; corrupt SQLite fails closed on open_record!
        with self.assertRaises(RecoveryRequired):
            reassign_role_model(restarted.state_path, restarted.run_id, 'critic', backup_prof, reason='after_done')
        corrupt_dir = self.root / 'corrupt-job'
        corrupt_dir.mkdir(mode=0o700)
        for f in dlg.job_dir.iterdir():
            if f.is_file():
                dst = corrupt_dir / f.name
                dst.write_bytes(f.read_bytes())
                os.chmod(dst, 0o600)
        (corrupt_dir / 'state.sqlite').write_bytes(b'NOT A VALID SQLITE DATABASE')
        bad_dlg = GoalDialog()
        self.addCleanup(bad_dlg.close)
        bad_dlg.open_record(corrupt_dir / 'run.json')
        self.assertIsNone(bad_dlg.job_dir)
        self.assertIn('Kayıt açılamadı', bad_dlg.status_label.text())

        # --- Flow B: auto_fallback=ON (explicit opt-in) + per_role['critic'] routes automatically ---
        with srv.lock:
            srv.unloaded_models.clear()
            srv.calls.clear()

        dlg_b = GoalDialog(target=str(target), engine=str(engine),
                           settings=dict(provider='lmstudio', server_base=srv.base, model='fixture-primary'))
        self.addCleanup(dlg_b.close)
        self.assertTrue(_drain(self.app, lambda: dlg_b.role_panel.lmstudio_state() is not None, timeout=5.0))
        _drain(self.app, lambda: not rehkc_role_panel._workers, timeout=3.0)

        by_model_b = {e['profile']['model']: k for k, e in dlg_b.role_panel.catalog.items()}
        cr_b = dlg_b.role_panel.rows['critic']
        cr_b['mode'].setCurrentIndex(cr_b['mode'].findData('manual'))
        cr_b['model'].setCurrentIndex(cr_b['model'].findData(by_model_b['fixture-critic-primary']))
        dlg_b.role_panel.set_role_fallback_preferences('critic', [by_model_b['fixture-critic-backup']])
        dlg_b.role_panel.auto_fallback.setChecked(True)  # Explicit operator opt-in ON!
        self.assertIn('AÇIK (rol-bazlı denetimli', dlg_b.readiness_label.text())

        # Unload critic primary BEFORE run starts -> opt-in per-role fallback automatically routes critic to backup!
        with srv.lock:
            srv.unloaded_models.add('fixture-critic-primary')

        dlg_b.goal_edit.setText('Inspect stage5b1_fn with opt-in per-role fallback ON')
        dlg_b.start()
        self.assertIsNotNone(dlg_b.job_dir, dlg_b.status_label.text())
        self.assertTrue(_drain(self.app, lambda: not dlg_b.is_running, timeout=25.0), dlg_b.log_text.toPlainText())
        dlg_b._refresh()

        self.assertEqual(dlg_b.snapshot['state'], 'completed')
        self.assertTrue(dlg_b.record['role_policy']['fallback']['auto_fallback'])
        fb_b = [e['payload'] for e in dlg_b.snapshot['evidence'] if e['kind'] == 'role_explicit_fallback']
        self.assertEqual(len(fb_b), 1)
        self.assertEqual(fb_b[0]['role'], 'critic')
        self.assertEqual(fb_b[0]['fallback_scope'], 'per_role')
        self.assertEqual(fb_b[0]['transfer_direction'], 'local_to_local')
        self.assertIs(fb_b[0]['committed_response'], False)
        self.assertEqual(fb_b[0]['to_model']['model'], 'fixture-critic-backup')
        self.assertIn('YEDEK GEÇİŞİ', dlg_b.drilldown_text.toPlainText())
        self.assertIn('YEDEK GEÇİŞİ', dlg_b.report_text.toPlainText())

        # Verify cancelled run rejects reassign_role_model!
        cancel_store_path = self.root / 'cancel_check.sqlite'
        st_c = EvidenceStore(cancel_store_path)
        self.addCleanup(st_c.close)
        pol_c = _build_policy(hashlib.sha256(target.read_bytes()).hexdigest(), {'planner': _lm_profile('m1', base=srv.base)})
        roles_c, _ = make_roles(pol_c, pol_c['target_sha256'])
        reg_c = registry_for(model=roles_c)
        register_routing_operations(reg_c)
        coord_c = RunCoordinator(target, st_c, reg_c, local_authority(reg_c),
                                 configuration=dict(role_policy=pol_c, role_models=roles_c.identity, workflow='rea.goal-static/1'))
        run_c_id = coord_c.run_id
        coord_c.close(completed=False)
        cancel_run(cancel_store_path, run_c_id, reason='test_cancel')
        with self.assertRaises(RecoveryRequired):
            reassign_role_model(cancel_store_path, run_c_id, 'critic', backup_prof, reason='cannot_reassign_cancelled')


if __name__ == '__main__':
    unittest.main()
