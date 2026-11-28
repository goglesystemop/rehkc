"""Public SDK boundary, explicit experimental consent; production remains blocked.

The historical SDK adapter/receipts remain independent. This path never reads
deprecated result config or WIP fragment structure, and cannot attest server
application of requested settings. No normal role factory registers it.
"""
import copy
import time
from contextlib import closing
from pathlib import Path

from rea_sdk_reasoning_experiment import SDKReasoningExperiment, artifact_hash, bridge_events
from rea_native_reasoning_experiment import strict_json
from rea_model_adapter import validate
from rea_operations import fingerprint
from rea_inference import InferenceNotSent, InferenceUnresolved
from rea_inference_receipts import SCHEMA, NegativeInference
from rea_usage_measurement import sdk_usage, reasoning_measurement

BOUNDARY='rea.sdk-public-boundary/1'
DEFAULT_POLICY=dict(schema='rea.sdk-public-policy/1',mode='require_verified_server_config')


class PublicSDKExperiment(SDKReasoningExperiment):
    def __init__(self,pin):
        self.public_policy=copy.deepcopy(pin.get('public_policy',DEFAULT_POLICY))
        if (set(self.public_policy)!={'schema','mode'} or self.public_policy['schema']!='rea.sdk-public-policy/1'
                or self.public_policy['mode'] not in ('require_verified_server_config','experimental_decision_only')):
            raise ValueError('Explicit versioned public SDK policy required')
        super().__init__(pin)

    @property
    def identity(self):
        return dict(super().identity,schema='rea.sdk-public-experiment/1',transport='lmstudio.sdk2.public.respond',
            bridge_sha256=self.pin['public_bridge_sha256'],boundary=BOUNDARY,public_policy=copy.deepcopy(self.public_policy),
            configuration_verification='not_verified',production_admission='blocked',budget_enforcement='not_verified')

    def serialize(self,messages,schema):
        payload=super().serialize(messages,schema)
        payload.update(boundary=BOUNDARY,public_policy=copy.deepcopy(self.public_policy))
        payload['request_sha256']=fingerprint(payload)
        return payload

    def submission(self,payload):
        return dict(request_sha256=payload['request_sha256'],model=self.model,
            instance=self.sdk_pin['snapshot']['info']['instanceReference'],
            arguments=dict(messages=copy.deepcopy(payload['messages']),options=copy.deepcopy(payload['options'])))

    def _complete(self,messages,schema=None,*,tools=None,check=lambda:None,timeout=240):
        if tools:raise ValueError('Public SDK tools forbidden')
        payload=self.serialize(messages,schema);self.last_payload=copy.deepcopy(payload)
        if self.public_policy['mode']!='experimental_decision_only':
            raise InferenceNotSent('Public server configuration attestation unavailable; production blocked')
        if getattr(self.observation,'callback',None) is None:
            raise InferenceNotSent('Public SDK requires the existing metered durable observer before invocation')
        bridge=Path(__file__).with_name('rea_sdk_public_bridge.cjs')
        if artifact_hash(bridge)!=self.pin['public_bridge_sha256'] or artifact_hash(self.pin['sdk_entry'])!=self.sdk_pin['sdk']['entry_sha256']:
            raise InferenceNotSent('Public SDK/bridge implementation changed before invocation')
        with self.lock:
            if self.calls:raise InferenceNotSent('Public SDK one-call limit; no dispatch')
            self.calls+=1
        started=time.monotonic();ready=False;committed=False;invoked=False;terminal=None;fragments=[]
        intended=self.submission(payload)
        self.last_provenance=dict(phase='prepared',request_sha256=payload['request_sha256'],boundary=BOUNDARY,
            authoritative_schema_sha256=fingerprint(schema),requested_configuration=intended,
            supplied_configuration=None,server_configuration=dict(status='not_verified'),budget_enforcement=dict(status='not_verified'))
        try:
            with closing(bridge_events(payload,check,timeout,public=True)) as stream:
                for event in stream:
                    self.last_events.append(copy.deepcopy(event));kind=event.get('type')
                    if terminal is not None:raise InferenceUnresolved('Event after public SDK terminal')
                    if kind!='fragment' and event.get('boundary')!=BOUNDARY:raise InferenceUnresolved('Public SDK protocol mismatch')
                    if kind=='ready':
                        if ready or committed or event.get('sdk')!=self.sdk_pin['sdk'] or event.get('snapshot')!=self.sdk_pin['snapshot']:
                            raise InferenceUnresolved('Public SDK/model/instance/config changed')
                        ready=True
                    elif kind=='submission':
                        if not ready or committed or event.get('submission')!=intended:raise InferenceUnresolved('Public SDK supplied arguments changed')
                        # Observer writes through the existing v2 operation journal.
                        # Only after this returns may the bridge iterator ACK.
                        self.emit(phase='sdk_submission_committed',submission_intent=copy.deepcopy(intended),
                            supplied_status='prepared_not_invoked',
                            handoff_semantics='Persisted before allowing public invocation; not proof of network delivery')
                        committed=True
                    elif kind=='invocation_started':
                        if not committed or invoked or event.get('request_sha256')!=payload['request_sha256']:
                            raise InferenceUnresolved('Duplicate/unbound public invocation')
                        invoked=True;self.emit(phase='public_invocation_started',provider_request_id=None,network_delivery='unknown',
                            supplied_status='local_invocation_boundary_not_network_proof')
                    elif kind=='fragment':
                        f=event.get('fragment',{})
                        if (not invoked or not isinstance(f.get('content'),str) or type(f.get('tokensCount')) is not int or f['tokensCount']<0
                                or f.get('reasoningType') not in ('none','reasoning','reasoningStartTag','reasoningEndTag')):
                            raise InferenceUnresolved('Invalid public SDK fragment')
                        fragments.append(f)
                    elif kind=='terminal':
                        if not invoked or event.get('request_sha256')!=payload['request_sha256'] or event.get('roundIndex')!=0:
                            raise InferenceUnresolved('Unbound public SDK terminal')
                        terminal=event
                    elif kind=='error':
                        if not invoked and event.get('invocation_started') is False:raise InferenceNotSent('Public SDK pre-invocation failure: '+str(event.get('message')))
                        raise InferenceUnresolved('Public SDK invocation outcome unknown; no resend')
                    else:raise InferenceUnresolved('Unknown public SDK protocol event')
        except OSError as exc:
            if isinstance(exc,InferenceNotSent):raise
            raise InferenceUnresolved('Public SDK channel outcome unknown; no fallback') from exc
        if terminal is None:raise InferenceUnresolved('Public SDK terminal missing; no resend')
        expected=self.sdk_pin['snapshot']['info'];info=terminal.get('modelInfo',{})
        for key in ('identifier','modelKey','instanceReference','path','contextLength','quantization'):
            if info.get(key)!=expected.get(key):raise InferenceUnresolved('Public SDK result model/instance mismatch: '+key)
        if terminal.get('snapshot_after')!=self.sdk_pin['snapshot']:raise InferenceUnresolved('Public SDK observed model config changed')
        if (terminal.get('server_configuration',{}).get('status')!='not_verified'
                or terminal.get('budget_enforcement',{}).get('status')!='not_verified'):
            raise InferenceUnresolved('Unsupported public SDK server-verification claim')
        if (not all(isinstance(terminal.get(k),str) for k in ('content','reasoningContent','nonReasoningContent'))
                or terminal['content']!=''.join(f['content'] for f in fragments)):
            raise InferenceUnresolved('Public SDK transcript/terminal mismatch')
        stats=terminal.get('stats',{});stop=stats.get('stopReason')
        if stop not in ('eosFound','stopStringFound','maxPredictedTokensReached','contextLengthReached','userStopped','modelUnloaded','failed'):
            raise InferenceUnresolved('Unknown public SDK stop reason')
        usage,measurement=sdk_usage(stats,fragments)
        receipt=dict(schema=SCHEMA,model=self.model,usage=usage,usage_measurement=measurement,
            request_sha256=payload['request_sha256'],terminal_sha256=fingerprint(terminal),provider_stats=copy.deepcopy(stats),
            provenance=dict(boundary=BOUNDARY,requested_configuration=intended,supplied_configuration=copy.deepcopy(intended),
                supplied_status='public_result_returned',server_configuration=dict(status='not_verified',reason='Independent request-scoped attestation unavailable'),
                budget_enforcement=dict(status='not_verified'),actual_instance=info['instanceReference'],stop_reason=stop,
                response_id=None,provider_request_id=None,production_admission='blocked'))
        reasoning_measurement(receipt)
        self.emit(phase='terminal_verified',terminal_receipt=receipt,
            supplied_configuration=copy.deepcopy(intended),supplied_status='public_result_returned')
        response=dict(model=self.model,transport=self.identity,usage=usage,provenance=copy.deepcopy(self.last_provenance),
            call=1,elapsed=round(time.monotonic()-started,3),transport_retries=0)
        try:
            if stop not in ('eosFound','stopStringFound'):raise ValueError('Public SDK generation incomplete: '+stop)
            value=strict_json(terminal['nonReasoningContent']);validate(value,schema)
        except ValueError as exc:raise NegativeInference(str(exc),response) from exc
        return dict(response,value=value)
