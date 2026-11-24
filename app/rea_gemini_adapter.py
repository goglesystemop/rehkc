"""Direct Google Gemini REST API decision adapter (explicit GEMINI_API_KEY only).

Never extracts browser/CLI OAuth tokens or assumes Antigravity/Gemini web
subscription grants direct API access. Never logs or persists API keys.
"""
import copy
from contextlib import contextmanager
import hashlib
import http.client
import json
import os
import re
import socket
import threading
import time

from rea_inference import InferenceNotSent, InferenceUnresolved, ProviderRejected
from rea_model_adapter import ModelOutputError, validate

GEMINI_HOST = 'generativelanguage.googleapis.com'
GEMINI_TRANSPORT = 'https://generativelanguage.googleapis.com/v1beta/generateContent'
DEFAULT_ENV_KEY = 'GEMINI_API_KEY'
_REFUSAL_FINISH_REASONS = frozenset(('SAFETY', 'RECITATION', 'PROHIBITED_CONTENT', 'BLOCKLIST', 'SPII', 'OTHER'))


def _api_key(env_name=DEFAULT_ENV_KEY):
    if not isinstance(env_name, str) or not re.fullmatch(r'[A-Z][A-Z0-9_]{0,63}', env_name):
        raise ValueError('Geçersiz Gemini API anahtarı ortam değişkeni adı')
    key = os.environ.get(env_name, '').strip()
    if not key:
        raise ValueError(f'{env_name} ortam değişkeni tanımlı değil; doğrudan Gemini API erişimi yok')
    if any(ord(c) <= 32 or ord(c) >= 127 for c in key):
        raise ValueError(f'{env_name} ortam değişkeni geçersiz biçimde; doğrudan Gemini API erişimi yok')
    return key


def _local_credential_rejection(msg, *, model, api_key_env):
    """Map local pre-send API key configuration failures to non-fallback ProviderRejected.

    Explicitly marks `request_sent=False` and `credential_state` so callers can distinguish
    an absent/malformed local environment variable from a remote HTTP 401/403 rejection
    without ever making the error eligible for automatic model switching (`InferenceNotSent`).
    """
    if 'Geçersiz Gemini API' in msg:
        prov = {
            'phase': 'prepared',
            'http_status': 401,
            'error_code': 'invalid_api_key_env',
            'credential_state': 'invalid_env_name',
            'request_sent': False,
            'model': model,
        }
    elif 'geçersiz biçimde' in msg:
        prov = {
            'phase': 'prepared',
            'http_status': 401,
            'error_code': 'invalid_api_key_format',
            'credential_state': 'malformed_value',
            'request_sent': False,
            'api_key_env': api_key_env,
            'model': model,
        }
    else:
        prov = {
            'phase': 'prepared',
            'http_status': 401,
            'error_code': 'missing_api_key',
            'credential_state': 'missing_env',
            'request_sent': False,
            'api_key_env': api_key_env,
            'model': model,
        }
    return ProviderRejected(msg, prov)


def _model_version_matches(requested, actual):
    if not isinstance(actual, str) or not actual.strip():
        return True
    actual = actual.strip()
    if actual.startswith('models/'):
        actual = actual.removeprefix('models/')
    return actual == requested or actual.startswith(requested + '-')


def _gemini_schema(schema):
    """Project AnkaRe's JSON schema subset into Gemini responseSchema.

    Local validate(value, schema) remains authoritative on every response.
    """
    if not isinstance(schema, dict):
        return {'type': 'OBJECT'}
    if 'anyOf' in schema:
        return {'anyOf': [_gemini_schema(b) for b in schema['anyOf']]}
    kind = schema.get('type')
    mapping = {'object': 'OBJECT', 'array': 'ARRAY', 'string': 'STRING',
               'integer': 'INTEGER', 'boolean': 'BOOLEAN'}
    out = {'type': mapping.get(kind, 'STRING')}
    if 'enum' in schema and kind == 'string':
        out['enum'] = list(schema['enum'])
    if kind == 'object':
        props = {k: _gemini_schema(v) for k, v in schema.get('properties', {}).items()}
        out['properties'] = props
        if schema.get('required'):
            out['required'] = list(schema['required'])
    elif kind == 'array':
        out['items'] = _gemini_schema(schema.get('items', {}))
    return out


def gemini_catalog(api_key_env=DEFAULT_ENV_KEY, *, timeout=15):
    """List live generateContent-capable models via official Gemini REST API."""
    try:
        key = _api_key(api_key_env)
    except ValueError as exc:
        raise _local_credential_rejection(str(exc), model='*', api_key_env=api_key_env) from exc
    conn = http.client.HTTPSConnection(GEMINI_HOST, timeout=timeout)
    try:
        try:
            conn.request('GET', '/v1beta/models?pageSize=100', headers={
                'Accept': 'application/json',
                'x-goog-api-key': key,
            })
            resp = conn.getresponse()
            raw = resp.read(2 * 1024 * 1024 + 1)
        except (OSError, TimeoutError) as exc:
            raise InferenceNotSent('Gemini API bağlantısı kurulamadı: ' + type(exc).__name__) from exc
        if len(raw) > 2 * 1024 * 1024:
            raise ValueError('Gemini model kataloğu boyut sınırını aştı')
        if resp.status == 429:
            raise ProviderRejected('Gemini API kullanım kotası aşıldı (HTTP 429)',
                                   {'phase': 'prepared', 'http_status': 429, 'error_code': 'resource_exhausted'})
        if resp.status in (401, 403):
            raise ProviderRejected(
                f'Gemini API kimlik/yetki reddedildi (HTTP {resp.status})',
                {'phase': 'prepared', 'http_status': resp.status,
                 'error_code': 'invalid_api_key' if resp.status == 401 else 'permission_denied',
                 'credential_state': 'remote_rejected', 'request_sent': True},
            )
        if resp.status != 200:
            raise ValueError(f'Gemini API model kataloğu alınamadı (HTTP {resp.status})')
        data = json.loads(raw)
    finally:
        conn.close()
    models = []
    for row in data.get('models', []):
        if not isinstance(row, dict):
            continue
        methods = row.get('supportedGenerationMethods') or []
        name = str(row.get('name', ''))
        if 'generateContent' not in methods or not name.startswith('models/'):
            continue
        slug = name.removeprefix('models/')
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}', slug):
            continue
        models.append(dict(
            slug=slug,
            display_name=str(row.get('displayName') or slug)[:128],
            input_token_limit=row.get('inputTokenLimit'),
            output_token_limit=row.get('outputTokenLimit'),
        ))
    if not models:
        raise ValueError('Gemini API kullanılabilir generateContent modeli döndürmedi')
    return models


class GeminiApiAdapter:
    """Target-scoped structured decision adapter over official Gemini REST API."""

    provider = 'gemini'

    def __init__(self, model, consent, *, api_key_env=DEFAULT_ENV_KEY,
                 context=65536, max_calls=12, decision_binding=None):
        from rea_cloud_adapter import CloudConsent
        if not isinstance(consent, CloudConsent):
            raise ValueError('Explicit cloud consent required')
        if not isinstance(model, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}', model):
            raise ValueError('Invalid Gemini model identifier')
        if not 1 <= max_calls <= 24 or not 4096 <= context <= 1048576:
            raise ValueError('Invalid Gemini budget')
        if decision_binding is not None:
            from rea_model_capabilities import validate_binding
            validate_binding(decision_binding, GEMINI_TRANSPORT)
        self.model = model
        self.consent = consent
        self.api_key_env = api_key_env
        self.context = context
        # Cloud service controls output/thinking limits; no artificial AnkaRe cap.
        self.output_tokens = 4096
        self.max_calls = max_calls
        self.calls = 0
        self._dispatch_seq = 0
        self.request_timeout = 180
        self.decision_binding = copy.deepcopy(decision_binding)
        self.unresolved = None
        self.observation = threading.local()
        self.lock = threading.Lock()
        self.gate = threading.BoundedSemaphore(1)

    @contextmanager
    def observing(self, callback):
        prior = getattr(self.observation, 'callback', None)
        self.observation.callback = callback
        try:
            yield
        finally:
            self.observation.callback = prior

    def _emit(self, event):
        cb = getattr(self.observation, 'callback', None)
        if cb:
            cb(copy.deepcopy(event))

    @property
    def identity(self):
        value = dict(
            provider=self.provider,
            model=self.model,
            origin='https://' + GEMINI_HOST,
            transport=GEMINI_TRANSPORT,
            authentication='env_api_key:' + self.api_key_env,
            reasoning_requested=None,
            input_context_budget=self.context,
            output_limit='provider_managed',
            transfer={
                'target_sha256': self.consent.target_sha256,
                'goal': self.consent.allow_goal,
                'task_scope': self.consent.allow_task_scope,
                'evidence_excerpts': self.consent.allow_excerpts,
            },
        )
        if self.decision_binding is not None:
            value['decision_binding'] = copy.deepcopy(self.decision_binding)
        return value

    def prepare(self, *, check=None):
        if callable(check):
            check()
        try:
            models = gemini_catalog(self.api_key_env, timeout=15)
        except ProviderRejected as exc:
            if isinstance(getattr(exc, 'provenance', None), dict) and exc.provenance.get('model') == '*':
                raise ProviderRejected(str(exc), dict(exc.provenance, model=self.model)) from exc
            raise
        except InferenceNotSent:
            raise
        except ValueError as exc:
            msg = str(exc)
            if 'tanımlı değil' in msg or 'Geçersiz Gemini API' in msg or 'geçersiz biçimde' in msg:
                raise _local_credential_rejection(msg, model=self.model, api_key_env=self.api_key_env) from exc
            raise ProviderRejected(
                'Gemini API hazırlık hatası: ' + msg[:240],
                {'phase': 'prepared', 'error_code': 'catalog_error', 'model': self.model},
            ) from exc
        except Exception as exc:
            raise InferenceNotSent('Gemini API kullanılamıyor: ' + type(exc).__name__) from exc
        match = next((m for m in models if m['slug'] == self.model), None)
        if match is None:
            raise ProviderRejected(
                'Seçilen Gemini modeli canlı katalogda bulunamadı',
                {'phase': 'prepared', 'http_status': 404, 'error_code': 'model_not_found', 'model': self.model},
            )
        return dict(state='api_catalog_verified', model=self.model,
                    input_token_limit=match.get('input_token_limit'),
                    output_token_limit=match.get('output_token_limit'))

    def complete(self, messages, schema=None, *, tools=None, check=lambda: None, timeout=None):
        if tools or not isinstance(schema, dict):
            raise ValueError('Gemini role adapter accepts one schema-constrained decision only')
        started = time.monotonic()
        timeout = self.request_timeout if timeout is None else timeout
        check()
        projected = self.consent.project(messages, schema)
        try:
            key = _api_key(self.api_key_env)
        except ValueError as exc:
            raise _local_credential_rejection(str(exc), model=self.model, api_key_env=self.api_key_env) from exc
        payload = {
            'systemInstruction': {'parts': [{'text': projected[0]['content']}]},
            'contents': [{'role': 'user', 'parts': [{'text': projected[1]['content']}]}],
            'generationConfig': {
                'responseMimeType': 'application/json',
                'responseSchema': _gemini_schema(schema),
            },
        }
        raw_body = json.dumps(payload, ensure_ascii=False).encode('utf-8')
        if len(raw_body) > self.context:
            raise ValueError('Gemini input budget exceeded')
        while not self.gate.acquire(timeout=0.05):
            check()
            if time.monotonic() - started >= timeout:
                raise TimeoutError('Gemini queue deadline expired')
        try:
            check()
            if self.unresolved is not None:
                raise InferenceUnresolved('Previous Gemini request unresolved', self.unresolved)
            with self.lock:
                if self.calls >= self.max_calls:
                    raise InferenceNotSent('Gemini model call budget exhausted')
                self.calls += 1
                ordinal = self.calls
            prov_base = dict(
                transport=GEMINI_TRANSPORT,
                requested_model=self.model,
                call=ordinal,
                transfer_sha256=hashlib.sha256(raw_body).hexdigest(),
            )
            self._emit(dict(prov_base, phase='prepared'))
            conn = http.client.HTTPSConnection(GEMINI_HOST, timeout=min(15, timeout))
            done = threading.Event()
            failures = []
            sockets = []

            def monitor():
                while not done.wait(0.05):
                    try:
                        check()
                        if time.monotonic() - started >= timeout:
                            raise TimeoutError('Gemini request deadline expired')
                    except Exception as exc:
                        failures.append(exc)
                        sock = sockets[0] if sockets else conn.sock
                        if sock:
                            try:
                                sock.shutdown(socket.SHUT_RDWR)
                            except OSError:
                                pass
                        return

            watcher = threading.Thread(target=monitor, name='rea-gemini-cancel', daemon=True)
            watcher.start()
            sent = False
            try:
                check()
                conn.connect()
                sockets.append(conn.sock)
                conn.sock.settimeout(max(0.1, timeout - (time.monotonic() - started)))
                check()
                self._emit(dict(prov_base, phase='dispatch_started'))
                check()
                with self.lock:
                    self._dispatch_seq += 1
                sent = True
                conn.request(
                    'POST',
                    f'/v1beta/models/{self.model}:generateContent',
                    raw_body,
                    {'Content-Type': 'application/json', 'Accept': 'application/json', 'x-goog-api-key': key},
                )
                resp = conn.getresponse()
                raw = resp.read(2 * 1024 * 1024 + 1)
                if failures:
                    raise failures[0]
                check()
                self._emit(dict(prov_base, phase='http_response', http_status=resp.status))
                if len(raw) > 2 * 1024 * 1024:
                    raise InferenceUnresolved('Gemini response exceeded 2 MiB', {'model': self.model, 'call': ordinal})
                if resp.status == 429:
                    prov = dict(prov_base, phase='rejected', http_status=429, error_code='resource_exhausted', model=self.model)
                    self._emit(prov)
                    raise ProviderRejected('Gemini API kullanım kotası aşıldı (HTTP 429)', prov)
                if resp.status in (401, 403):
                    code = 'invalid_api_key' if resp.status == 401 else 'permission_denied'
                    prov = dict(prov_base, phase='rejected', http_status=resp.status, error_code=code,
                                credential_state='remote_rejected', request_sent=True, model=self.model)
                    self._emit(prov)
                    raise ProviderRejected(f'Gemini API kimlik/yetki reddedildi (HTTP {resp.status})', prov)
                if resp.status == 404:
                    prov = dict(prov_base, phase='rejected', http_status=404, error_code='model_not_found', model=self.model)
                    self._emit(prov)
                    raise ProviderRejected('Gemini modeli bulunamadı (HTTP 404)', prov)
                if resp.status == 400:
                    prov = dict(prov_base, phase='rejected', http_status=400, error_code='invalid_request', model=self.model)
                    self._emit(prov)
                    raise ProviderRejected('Gemini API isteği reddetti (HTTP 400)', prov)
                if resp.status != 200:
                    prov = dict(prov_base, phase='unresolved', http_status=resp.status, model=self.model)
                    self.unresolved = prov
                    raise InferenceUnresolved(f'Gemini API HTTP {resp.status}; outcome unknown', prov)
                data = json.loads(raw)
            except (ProviderRejected, InferenceNotSent, InferenceUnresolved):
                raise
            except Exception as exc:
                from rea_orchestrator import AnalysisStopped
                from rea_task_store import BudgetExhausted, SafePauseReached
                if not sent and isinstance(exc, (AnalysisStopped, BudgetExhausted, SafePauseReached)):
                    with self.lock:
                        if self.calls == ordinal:
                            self.calls -= 1
                    raise
                if not sent:
                    raise InferenceNotSent('Gemini bağlantısı kurulamadı: ' + type(exc).__name__) from exc
                prov = dict(prov_base, phase='unresolved', model=self.model)
                self.unresolved = prov
                raise InferenceUnresolved('Gemini response outcome unknown after dispatch', prov) from exc
            finally:
                done.set()
                conn.close()
                watcher.join(timeout=1)

            prompt_feedback = data.get('promptFeedback') or {}
            block_reason = prompt_feedback.get('blockReason') if isinstance(prompt_feedback, dict) else None
            candidates = data.get('candidates') or []
            if block_reason or not candidates:
                prov = dict(prov_base, phase='completed', error_code='provider_refusal',
                            block_reason=block_reason, model=self.model, response_id=data.get('responseId'))
                self._emit(prov)
                raise ProviderRejected('Gemini returned no candidates or blocked request', prov)
            finish_reason = candidates[0].get('finishReason')
            if finish_reason in _REFUSAL_FINISH_REASONS:
                prov = dict(prov_base, phase='completed', error_code='provider_refusal',
                            finish_reason=finish_reason, model=self.model, response_id=data.get('responseId'))
                self._emit(prov)
                raise ProviderRejected(f'Gemini refused generation (finishReason={finish_reason})', prov)
            if finish_reason == 'MAX_TOKENS':
                prov = dict(prov_base, phase='completed', error_code='output_truncated',
                            finish_reason=finish_reason, model=self.model, response_id=data.get('responseId'))
                self._emit(prov)
                raise ProviderRejected('Gemini output truncated (MAX_TOKENS)', prov)
            actual_model = data.get('modelVersion') or self.model
            if not _model_version_matches(self.model, actual_model):
                prov = dict(prov_base, phase='completed', error_code='model_identity_mismatch',
                            actual_model=actual_model, model=self.model, response_id=data.get('responseId'))
                self._emit(prov)
                raise ProviderRejected('Gemini returned a different model identity', prov)
            parts = (candidates[0].get('content') or {}).get('parts') or []
            text = ''.join(p.get('text', '') for p in parts if isinstance(p, dict))
            usage_meta = data.get('usageMetadata') or {}
            usage = dict(
                prompt_tokens=usage_meta.get('promptTokenCount'),
                completion_tokens=usage_meta.get('candidatesTokenCount'),
                total_tokens=usage_meta.get('totalTokenCount'),
            )
            try:
                value = json.loads(text)
                validate(value, schema)
            except (ValueError, TypeError) as exc:
                raise ModelOutputError(str(exc), dict(content=text[:8000], model=actual_model,
                                                      transport=self.identity, usage=usage)) from exc
            completed_prov = dict(
                requested_model=self.model,
                actual_model=actual_model,
                finish_reason=finish_reason,
                response_id=data.get('responseId'),
                transfer_sha256=prov_base['transfer_sha256'],
                phase='completed',
            )
            self._emit(completed_prov)
            return dict(
                value=value,
                model=self.model,
                transport=self.identity,
                provenance=completed_prov,
                usage=usage,
                call=ordinal,
                elapsed=round(time.monotonic() - started, 3),
            )
        finally:
            self.gate.release()
