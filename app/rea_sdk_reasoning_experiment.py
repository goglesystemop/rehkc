"""Explicit opt-in SDK acceptance, never imported by normal provider factories."""
import copy
import hashlib
import json
import selectors
import subprocess
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from rea_model_adapter import LocalModelAdapter, validate
from rea_native_reasoning_experiment import strict_json
from rea_inference import InferenceNotSent, InferenceUnresolved
from rea_inference_receipts import SCHEMA, NegativeInference
from rea_operations import fingerprint
from rea_task_store import RecoveryRequired
from rea_usage_measurement import sdk_usage, reasoning_measurement

MAX_BYTES = 4 * 1024 * 1024
OPTIONS = dict(enableThinking=True, reasoningBudget=1024, maxTokens=4096,
    rawTools={'type':'none'}, toolChoice={'type':'generic','mode':'none'}, contextOverflowPolicy='stopAtLimit')


def artifact_hash(path): return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def bridge_events(payload, check=lambda: None, timeout=240, *, public=False):
    """Only fixed reviewed bridge, JSON stdin, no shell or model-generated code."""
    bridge = Path(__file__).with_name('rea_sdk_public_bridge.cjs' if public else 'rea_sdk_bridge.cjs')
    started = time.monotonic()
    process = subprocess.Popen(['node', str(bridge)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    selector = selectors.DefaultSelector(); buffers = {}; total = 0
    try:
        process.stdin.write(json.dumps(payload).encode()+(b'\n' if public else b'')); process.stdin.flush()
        if not public: process.stdin.close()
        for stream in (process.stdout, process.stderr): selector.register(stream, selectors.EVENT_READ); buffers[stream] = b''
        while selector.get_map():
            check()
            if time.monotonic() - started > timeout: raise InferenceUnresolved('SDK bridge deadline; no resend')
            for key, _ in selector.select(.05):
                raw = key.fileobj.read1(65536)
                if not raw:
                    selector.unregister(key.fileobj)
                    if buffers[key.fileobj]: raise InferenceUnresolved('Truncated SDK bridge framing')
                    continue
                total += len(raw)
                if total > MAX_BYTES: raise InferenceUnresolved('SDK bridge byte limit')
                buffers[key.fileobj] += raw
                while b'\n' in buffers[key.fileobj]:
                    line, buffers[key.fileobj] = buffers[key.fileobj].split(b'\n', 1)
                    if key.fileobj is process.stderr:
                        if line: raise InferenceUnresolved('Unexpected SDK stderr: ' + line[:300].decode(errors='replace'))
                    else:
                        try: event=strict_json(line.decode('utf-8'))
                        except (ValueError, UnicodeError) as exc: raise InferenceUnresolved('Malformed SDK bridge output') from exc
                        yield event
                        if public and event.get('type')=='submission':
                            # The adapter's observer must durably record this
                            # event before iteration resumes and ACK is sent.
                            check()
                            process.stdin.write((json.dumps(dict(type='commit',request=payload['request_sha256']))+'\n').encode())
                            process.stdin.flush(); process.stdin.close()
        if process.wait(timeout=2) != 0: raise InferenceUnresolved('SDK bridge failed; dispatch outcome not inferred')
    finally:
        selector.close()
        if process.poll() is None: process.kill(); process.wait(timeout=3)
        if not process.stdin.closed: process.stdin.close()
        process.stdout.close(); process.stderr.close()


def inspect(sdk_entry, origin='ws://127.0.0.1:1234', model_key='gemma4-12b'):
    events = list(bridge_events(dict(mode='inspect', sdk_entry=sdk_entry, origin=origin, model_key=model_key), timeout=25))
    if len(events) != 1 or events[0].get('type') != 'inventory': raise RecoveryRequired('SDK inventory blocked: '+str(events))
    result = events[0]
    if result['sdk']['version'] != '2.0.0' or result['snapshot']['info']['modelKey'] != model_key: raise RecoveryRequired('Wrong SDK/model inventory')
    return result


def fields(config):
    values = config.get('fields') if isinstance(config, dict) else None
    if not isinstance(values, list): raise InferenceUnresolved('SDK effective config missing')
    result = {}
    for field in values:
        if not isinstance(field, dict) or set(field) != {'key','value'} or field['key'] in result:
            raise InferenceUnresolved('Malformed/duplicate SDK config field')
        result[field['key']] = field['value']
    return result


def check_prediction(config, schema, reasoning_budget=1024):
    actual = fields(config)
    expected = {'llm.prediction.reasoning.enableThinking':True,
        'llm.prediction.reasoning.budgetTokens':{'checked':True,'value':reasoning_budget},
        'llm.prediction.maxPredictedTokens':{'checked':True,'value':4096},
        'llm.prediction.structured':{'type':'json','jsonSchema':schema},
        'llm.prediction.tools':{'type':'none'},'llm.prediction.toolChoice':{'type':'generic','mode':'none'}}
    for k, v in expected.items():
        if k not in actual or actual[k] != v: raise InferenceUnresolved('SDK requested/effective config mismatch: '+k)


class SDKReasoningExperiment(LocalModelAdapter):
    def __init__(self, pin):
        self.pin = copy.deepcopy(pin)
        # Missing field retains the original acceptance identity. New opt-in
        # budgets are explicit run configuration, never a runtime default change.
        self.reasoning_budget = pin.get('reasoning_budget', 1024)
        if type(self.reasoning_budget) is not int or self.reasoning_budget not in (128, 1024):
            raise ValueError('Only explicitly admitted SDK acceptance budgets allowed')
        profile = pin['profile']; self.sdk_pin = pin['sdk_inventory']
        info = self.sdk_pin['snapshot']['info']
        if info['identifier'] != profile['model'] or info['modelKey'] != profile['capability_snapshot']['model_key']:
            raise ValueError('SDK/catalog identity mismatch')
        if info['contextLength'] != profile['capability_snapshot']['loaded_context'] or info['quantization']['name'] != profile['capability_snapshot']['quantization']['name']:
            raise ValueError('SDK/catalog context or quantization mismatch')
        super().__init__('lmstudio', profile['base'], profile['model'], max_calls=1, output_tokens=1024, context=profile['context'])
        self.output_tokens = 4096; self.request_timeout = 240; self.observation = threading.local()
        self.last_payload = None; self.last_events = []; self.last_provenance = {}
        self.identity_pin = copy.deepcopy(self.identity)

    @property
    def identity(self):
        return dict(schema='rea.sdk-reasoning-experiment/1', receipt_schema=SCHEMA,
            usage_measurement_schema='rea.usage-measurement/1', provider='lmstudio', model=self.model,
            origin=self.base, transport='lmstudio.sdk2.respond', sdk=copy.deepcopy(self.sdk_pin),
            capability_sha256=self.pin['profile']['capability_sha256'], bridge_sha256=self.pin['bridge_sha256'],
            server=copy.deepcopy(self.pin['server']), decision_role='analyst',
            reasoning_requested=dict(enableThinking=True,reasoningBudget=self.reasoning_budget), output_token_limit=4096,
            input_context_budget=self.context, decision_mode='provider_json_schema_plus_authoritative_admission')

    @contextmanager
    def observing(self, callback):
        old = getattr(self.observation, 'callback', None); self.observation.callback = callback
        try: yield
        finally: self.observation.callback = old

    def emit(self, **event):
        self.last_provenance.update(event)
        callback = getattr(self.observation, 'callback', None)
        if callback: callback(copy.deepcopy(self.last_provenance))

    def serialize(self, messages, schema):
        if self.identity != self.identity_pin: raise RecoveryRequired('SDK adapter pin changed')
        if len(messages) != 2 or [m['role'] for m in messages] != ['system','user'] or not schema:
            raise ValueError('Whole decision envelope required')
        payload = dict(mode='predict', sdk_entry=self.pin['sdk_entry'], origin=self.pin['sdk_origin'],
            model_key=self.sdk_pin['snapshot']['info']['modelKey'], pin=copy.deepcopy(self.sdk_pin),
            messages=copy.deepcopy(messages), schema=copy.deepcopy(schema),
            options=dict(OPTIONS, reasoningBudget=self.reasoning_budget, structured=dict(type='json',jsonSchema=copy.deepcopy(schema))), timeout_ms=240000)
        if len(json.dumps(messages).encode()) + len(json.dumps(schema).encode()) > self.context-self.output_tokens-256:
            raise ValueError('SDK input byte budget exceeded')
        return payload

    def _complete(self, messages, schema=None, *, tools=None, check=lambda:None, timeout=240):
        if tools: raise ValueError('SDK tools forbidden')
        payload = self.serialize(messages,schema); self.last_payload = copy.deepcopy(payload)
        if artifact_hash(self.pin['sdk_entry']) != self.sdk_pin['sdk']['entry_sha256'] or artifact_hash(Path(__file__).with_name('rea_sdk_bridge.cjs')) != self.pin['bridge_sha256']:
            raise InferenceNotSent('SDK/bridge implementation changed before dispatch')
        with self.lock:
            if self.calls: raise RecoveryRequired('One SDK inference maximum')
            self.calls += 1
        started=time.monotonic(); fragments=[]; ready=False; issued=False; terminal=None
        self.last_provenance=dict(request_sha256=fingerprint(payload),authoritative_schema_sha256=fingerprint(schema),phase='prepared')
        for event in bridge_events(payload,check,timeout):
            self.last_events.append(copy.deepcopy(event)); kind=event.get('type')
            if terminal is not None: raise InferenceUnresolved('Event after SDK terminal')
            if kind=='ready':
                if ready or issued or event.get('sdk')!=self.sdk_pin['sdk'] or event.get('snapshot')!=self.sdk_pin['snapshot']:
                    raise InferenceUnresolved('Changed SDK/model snapshot')
                ready=True
            elif kind=='issued':
                body=event.get('body',{})
                if not ready or issued or event.get('channel')!='predict' or body.get('modelSpecifier')!={'type':'instanceReference','instanceReference':self.sdk_pin['snapshot']['info']['instanceReference']}:
                    raise InferenceUnresolved('SDK dispatch identity/count mismatch')
                layers=body.get('predictionConfigStack',{}).get('layers',[])
                if not layers: raise InferenceUnresolved('SDK prediction config absent')
                check_prediction(layers[-1]['config'],schema,self.reasoning_budget)
                issued=True; self.emit(phase='request_sent',channel='predict',provider_request_id=None)
            elif kind=='fragment':
                f=event.get('fragment',{})
                if not issued or not isinstance(f.get('content'),str) or type(f.get('tokensCount')) is not int or f['tokensCount']<0 or f.get('reasoningType') not in ('none','reasoning','reasoningStartTag','reasoningEndTag') or type(f.get('isStructural')) is not bool:
                    raise InferenceUnresolved('Invalid SDK fragment')
                fragments.append(f)
            elif kind=='terminal':
                if not issued or event.get('dispatches')!=1 or event.get('roundIndex')!=0: raise InferenceUnresolved('Invalid SDK terminal boundary')
                terminal=event
            elif kind=='error':
                cls=InferenceUnresolved if issued or event.get('sent') is not False else InferenceNotSent
                raise cls('SDK bridge: '+str(event.get('message')))
            else: raise InferenceUnresolved('Unsupported SDK bridge event')
        if terminal is None: raise InferenceUnresolved('SDK terminal not observed; never resend')
        info=terminal.get('modelInfo',{}); expected=self.sdk_pin['snapshot']['info']
        for k in ('identifier','modelKey','instanceReference','path','contextLength','quantization'):
            if info.get(k)!=expected.get(k): raise InferenceUnresolved('SDK terminal model/instance/config changed: '+k)
        check_prediction(terminal.get('predictionConfig'),schema,self.reasoning_budget)
        load=fields(terminal.get('loadConfig'))
        if load.get('llm.load.contextLength')!=expected['contextLength']: raise InferenceUnresolved('SDK terminal loaded context changed')
        for field, family in [('content',None),('reasoningContent','reasoning'),('nonReasoningContent','none')]:
            text=''.join(f['content'] for f in fragments if family is None or (not f['isStructural'] and f['reasoningType']==family))
            if terminal.get(field)!=text: raise InferenceUnresolved('SDK stream/terminal content mismatch')
        stats=terminal.get('stats',{}); stop_reason=stats.get('stopReason')
        if stop_reason not in ('eosFound','stopStringFound','maxPredictedTokensReached','contextLengthReached','userStopped','modelUnloaded','failed'):
            raise InferenceUnresolved('SDK terminal stop reason missing')
        usage, measurement=sdk_usage(stats,fragments)
        receipt=dict(schema=SCHEMA,model=self.model,usage=usage,usage_measurement=measurement,
            terminal_sha256=fingerprint(terminal),request_sha256=fingerprint(payload),provider_stats=copy.deepcopy(stats),
            provenance=dict(transport='lmstudio.sdk2.respond',actual_instance=info['instanceReference'],
                response_id=None,provider_request_id=None,stop_reason=stop_reason,
                effective_prediction_config=terminal['predictionConfig'],effective_load_config=terminal['loadConfig']))
        reasoning_measurement(receipt)
        self.emit(phase='terminal_verified',terminal_receipt=receipt)
        response=dict(model=self.model,transport=self.identity,usage=usage,provenance=copy.deepcopy(self.last_provenance),
            call=1,elapsed=round(time.monotonic()-started,3),transport_retries=0)
        try:
            if stop_reason not in ('eosFound','stopStringFound'): raise ValueError('Generation not normally completed: '+stop_reason)
            value=strict_json(terminal['nonReasoningContent']); validate(value,schema)
        except ValueError as exc: raise NegativeInference(str(exc),response) from exc
        return dict(response,value=value)

    def capabilities(self,*args,**kwargs): raise RecoveryRequired('SDK automatic inference probes forbidden')


def budget_observation(events, budget):
    """SDK 2.0.0 has no cap-exhaustion event: proximity is never causal proof.

    This report is separate from decision/terminal acceptance. Synthetic end
    markers and the whole-generation stopReason cannot identify why reasoning
    ended. Unknown fields purporting to provide that signal are not trusted.
    """
    fragments=[e['fragment'] for e in events if e.get('type')=='fragment']
    terminals=[e for e in events if e.get('type')=='terminal']
    terminal=terminals[0] if len(terminals)==1 else None
    effective=None
    if terminal is not None:
        config=fields(terminal.get('predictionConfig'))
        effective=config.get('llm.prediction.reasoning.budgetTokens')
    return dict(schema='ankare.sdk-budget-observation/1',requested_budget=budget,
        effective_budget=effective,parameter_accepted=effective==dict(checked=True,value=budget),
        approximate_reasoning_tokens=sum(f['tokensCount'] for f in fragments if f['reasoningType']=='reasoning') if fragments else None,
        exact_reasoning_tokens=None,reasoning_end_markers=sum(f['reasoningType']=='reasoningEndTag' for f in fragments),
        final_message_present=bool(terminal and terminal.get('nonReasoningContent')),
        generation_stop_reason=terminal.get('stats',{}).get('stopReason') if terminal else None,
        enforcement='not_verified',direct_cap_exhaustion_evidence=False,
        reason='SDK 2.0.0 exposes no cap-exhaustion cause; estimate/end marker/stopReason are not proof')
