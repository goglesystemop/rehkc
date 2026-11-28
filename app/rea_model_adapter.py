"""Local-only, bounded model interface. No ambient credentials or cloud transport."""
import hashlib
import http.client
import copy
import ipaddress
import json
import re
import socket
import threading
import time
from urllib.parse import urlsplit


def validate(value, schema):
    """Validate the deliberately small JSON Schema subset emitted by this module's callers."""
    if 'anyOf' in schema:
        for branch in schema['anyOf']:
            try:
                validate(value, branch)
                return
            except ValueError:
                pass
        raise ValueError('No allowed schema branch matched')
    kind = schema['type']
    valid = {'object': isinstance(value, dict), 'array': isinstance(value, list),
             'string': isinstance(value, str), 'integer': type(value) is int,
             'boolean': type(value) is bool}[kind]
    if not valid or ('enum' in schema and value not in schema['enum']):
        raise ValueError('Model value does not match schema')
    if kind == 'object':
        if set(schema.get('required', [])) - value.keys():
            raise ValueError('Missing model fields')
        if schema.get('additionalProperties') is False and value.keys() - schema['properties'].keys():
            raise ValueError('Unexpected model fields')
        for key, item in value.items():
            validate(item, schema['properties'][key])
    if kind == 'array':
        if not schema.get('minItems', 0) <= len(value) <= schema.get('maxItems', 100):
            raise ValueError('Model array budget exceeded')
        for item in value:
            validate(item, schema['items'])
    if kind == 'string' and not schema.get('minLength', 0) <= len(value) <= schema.get('maxLength', 4096):
        raise ValueError('Model string budget exceeded')
    if kind == 'string' and 'pattern' in schema and not re.fullmatch(schema['pattern'], value):
        raise ValueError('Model string pattern rejected')
    if kind == 'integer' and not schema.get('minimum', 0) <= value <= schema.get('maximum', 2**63):
        raise ValueError('Model integer out of range')


def object_schema(properties):
    return {'type':'object', 'properties':properties, 'required':list(properties), 'additionalProperties':False}


class ModelOutputError(ValueError):
    def __init__(self, reason, response):
        super().__init__(reason)
        self.response = response


class LocalModelAdapter:
    """Same role-independent interface for existing LM Studio and Ollama services.

    Ollama uses its native structured-output endpoint; LM Studio uses the same
    OpenAI-compatible endpoint as the existing Copilot. GUI transports stay intact.
    """
    _gates = {}
    _gates_lock = threading.Lock()

    def __init__(self, provider, base, model, max_calls=12, output_tokens=768, context=8192, *, decision_binding=None):
        if provider not in ('ollama', 'lmstudio'):
            raise ValueError('Cloud disabled here; existing OAuth is not an API key')
        u = urlsplit(base)
        if u.scheme != 'http' or u.username or u.password or u.query or u.fragment or u.path not in ('', '/'):
            raise ValueError('Expected local HTTP origin')
        try:
            local = ipaddress.ip_address(u.hostname).is_loopback
        except ValueError:
            local = False
        if not local:
            raise ValueError('Only literal loopback addresses allowed; no cloud data transfer')
        if not 1 <= max_calls <= 24 or not 64 <= output_tokens <= 4096 or not 4096 <= context <= 65536:
            raise ValueError('Invalid model budgets')
        self.provider, self.base, self.model = provider, base, model
        if decision_binding is not None:
            from rea_model_capabilities import validate_binding
            expected_transport = '/api/chat' if provider == 'ollama' else '/v1/chat/completions'
            validate_binding(decision_binding, expected_transport)
        self.decision_binding=copy.deepcopy(decision_binding)
        self.host, self.port = u.hostname, u.port
        self.max_calls, self.output_tokens, self.context = max_calls, output_tokens, context
        self.calls = 0
        self.request_timeout = 360 if provider == 'ollama' else 120
        # One client-side Ollama lane per origin, across adapters/models.
        with self._gates_lock:
            self.gate = self._gates.setdefault((provider, str(ipaddress.ip_address(u.hostname)), u.port or 80), threading.BoundedSemaphore(1 if provider == 'ollama' else 2))
        self.lock = threading.Lock()

    @property
    def identity(self):
        identity={'provider':self.provider, 'model':self.model, 'origin':self.base,
                'transport':'/api/chat' if self.provider == 'ollama' else '/v1/chat/completions',
                'authentication':'local_no_credentials', 'reasoning_requested':'off',
                'output_token_limit':self.output_tokens, 'input_context_budget':self.context}
        if self.decision_binding is not None:identity['decision_binding']=copy.deepcopy(self.decision_binding)
        return identity

    def request(self, path, payload, check=lambda:None, timeout=120):
        check()
        connection = http.client.HTTPConnection(self.host, self.port, timeout=min(8, timeout))
        done = threading.Event()
        failures = []
        sockets = []
        started = time.monotonic()
        def monitor():
            while not done.wait(.05):
                try:
                    check()
                    if time.monotonic()-started >= timeout:
                        raise TimeoutError('Model request deadline expired')
                except Exception as exc:
                    failures.append(exc)
                    sock = sockets[0] if sockets else connection.sock
                    if sock:
                        try: sock.shutdown(socket.SHUT_RDWR)
                        except OSError: pass
                    return
        watcher = threading.Thread(target=monitor, name='rea-model-cancel', daemon=True)
        watcher.start()
        try:
            try:
                connection.connect()
            except OSError as exc:
                if failures:
                    raise failures[0] from exc
                from rea_inference import InferenceNotSent
                raise InferenceNotSent(f'{self.provider} sunucusuna bağlanılamadı: {exc}') from exc
            sockets.append(connection.sock)
            connection.sock.settimeout(timeout)
            connection.request('POST' if payload is not None else 'GET', path,
                None if payload is None else json.dumps(payload).encode(), {'Content-Type':'application/json'})
            response = connection.getresponse()
            raw = response.read(1024*1024+1)
            if failures:
                raise failures[0]
            check()
            if len(raw)>1024*1024:
                raise ValueError('Model response exceeded 1 MiB')
            if response.status != 200:
                raise ValueError('Model HTTP '+str(response.status)+': '+raw[:500].decode(errors='replace'))
            return json.loads(raw)
        except Exception as exc:
            if failures:
                raise failures[0] from exc
            raise
        finally:
            done.set()
            connection.close()
            watcher.join(timeout=1)

    def complete(self, messages, schema=None, *, tools=None, check=lambda:None, timeout=None, retry_admit=None):
        timeout = self.request_timeout if timeout is None else timeout
        queued = time.monotonic()
        while not self.gate.acquire(timeout=.05):
            check()
            if time.monotonic()-queued >= timeout:
                raise TimeoutError(f'{self.provider} model queue deadline expired')
        try:
            check()
            result = self._complete(messages, schema, tools=tools, check=check, timeout=timeout,
                                    **({'retry_admit': retry_admit} if retry_admit is not None else {}))
            result['queue_seconds'] = max(0,round(time.monotonic()-queued-result['elapsed'], 3))
            return result
        finally:
            self.gate.release()

    def _completion_payload(self, messages, schema, tools=None):
        if self.provider == 'ollama':
            payload = {'model': self.model, 'messages': messages, 'stream': False, 'think': False,
                       'options': {'temperature': 0, 'num_predict': self.output_tokens, 'num_ctx': self.context},
                       'keep_alive': '5m'}
            if schema:
                payload['format'] = schema
            if tools:
                payload['tools'] = tools
            return payload
        payload = {'model': self.model, 'messages': messages, 'stream': False,
                   'temperature': 0, 'max_tokens': self.output_tokens, 'reasoning_effort': 'none'}
        if schema:
            payload['response_format'] = {'type': 'json_schema', 'json_schema': {
                'name': 'rea_decision', 'strict': True, 'schema': schema}}
        if tools:
            payload.update(tools=tools, tool_choice='required')
        return payload

    def describe_decision_request(self, messages, schema):
        return json.dumps(self._completion_payload(messages, schema)).encode(), self.output_tokens, 256

    def _complete(self, messages, schema=None, *, tools=None, check=lambda:None, timeout=120, retry_admit=None):
        started = time.monotonic()
        # Byte bound conservatively limits input; exact tokenizer limits remain model-specific.
        if len(json.dumps(messages).encode()) + len(json.dumps(schema or tools).encode()) > self.context - self.output_tokens - 256:
            raise ValueError('Model input byte budget exceeded')
        payload = self._completion_payload(messages, schema, tools)
        from rea_request_budget import wire_reservation
        wire_reservation(hashlib.sha256(json.dumps(payload).encode()).hexdigest(), self.provider)
        with self.lock:
            if self.calls >= self.max_calls:
                raise ValueError('Model call/token reservation budget exhausted')
            self.calls += 1
            call = self.calls
        if self.provider == 'ollama':
            transport_retries = 0
            try:
                data = self.request('/api/chat', payload, check, timeout)
            except (http.client.RemoteDisconnected, ConnectionResetError, BrokenPipeError):
                # A lost generation response has not executed any tool. Retry once,
                # charged to the call budget and the original inference deadline.
                check()
                remaining = timeout-(time.monotonic()-started)
                if remaining <= 0:raise TimeoutError('Ollama inference deadline expired after disconnect')
                with self.lock:
                    if self.calls >= self.max_calls:raise ValueError('Model retry call budget exhausted')
                    if retry_admit is not None:
                        retry_admit()
                    self.calls += 1
                transport_retries = 1
                from rea_inference import InferenceNotSent, InferenceUnresolved
                try:
                    data = self.request('/api/chat', payload, check, remaining)
                except InferenceNotSent as exc:
                    if retry_admit is None:
                        raise
                    raise InferenceUnresolved('Initial Ollama dispatch is unresolved after a pre-send retry failure') from exc
            message = data.get('message', {})
            usage = {'prompt_tokens':data.get('prompt_eval_count'), 'completion_tokens':data.get('eval_count')}
            finish = data.get('done_reason')
        else:
            data = self.request('/v1/chat/completions', payload, check, timeout)
            choice = data['choices'][0]
            message, finish, usage = choice['message'], choice.get('finish_reason'), data.get('usage', {})
        try:
            if finish == 'length':
                raise ValueError('Model output truncated; decision rejected')
            value = json.loads(message.get('content', '')) if schema else message
            if schema: validate(value, schema)
        except ValueError as exc:
            raise ModelOutputError(str(exc), {'model':data.get('model',self.model),
                'content':str(message.get('content',''))[:8000], 'usage':usage,
                'finish_reason':finish, 'transport':self.identity}) from exc
        return {'value':value, 'model':data.get('model', self.model), 'transport':self.identity,
                'usage':usage, 'transport_retries':transport_retries if self.provider == 'ollama' else 0, 'server_timing':{k:data.get(k) for k in ('load_duration','prompt_eval_duration','eval_duration','total_duration')} if self.provider == 'ollama' else {}, 'call':call, 'elapsed':round(time.monotonic()-started, 3)}

    def capabilities(self, check=lambda:None):
        """Observed behavior, not capability flags alone. Probe tools never executed."""
        report = {'identity':self.identity, 'context_configured':self.context, 'probes':{}}
        if self.provider == 'ollama':
            try:
                info = self.request('/api/show', {'model':self.model}, check, 20)
                report['declared_capabilities'] = info.get('capabilities')
                report['declared_context'] = {k:v for k,v in info.get('model_info',{}).items() if 'context_length' in k}
            except Exception as exc: report['metadata_error'] = str(exc)
        else:
            try:
                info = self.request('/api/v1/models', None, check, 10)
                report['metadata'] = [m for m in info.get('models',[]) if m.get('key') == self.model or any(i.get('id') == self.model for i in m.get('loaded_instances',[]))]
            except Exception as exc: report['metadata_error'] = str(exc)
        schema = object_schema({'marker':{'type':'string', 'enum':['REA_PROBE_OK']}})
        for name, prompt, tools in [
            ('structured_output','Return marker REA_PROBE_OK in JSON.',None),
            ('context_recall','Remember marker REA_PROBE_OK.\n'+('neutral padding. '*240)+'\nReturn the marker in JSON.',None),
            ('tool_calling','Call report_marker with marker REA_PROBE_OK.',[
                {'type':'function','function':{'name':'report_marker','description':'Record a probe marker; no side effects.','parameters':schema}}])]:
            try:
                result = self.complete([{'role':'user','content':prompt}], None if tools else schema,
                                       tools=tools, check=check)
                if tools:
                    calls = result['value'].get('tool_calls',[])
                    if len(calls)!=1 or calls[0]['function']['name']!='report_marker':
                        raise ValueError('Expected probe tool call was not returned')
                    args = calls[0]['function']['arguments']
                    validate(json.loads(args) if isinstance(args,str) else args, schema)
                report['probes'][name] = {'ok':True, 'response':result}
            except Exception as exc:
                check()
                report['probes'][name] = {'ok':False,'error':str(exc)}
        report['context_limit_verified'] = False
        report['context_note'] = 'Bounded recall probe only; advertised maximum was not stress-tested.'
        return report
