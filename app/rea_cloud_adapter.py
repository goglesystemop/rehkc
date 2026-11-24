"""Explicit, target-scoped ChatGPT-plan routing through the existing OAuth transport."""
from dataclasses import dataclass
from contextlib import contextmanager
import copy
import hashlib
import json
import re
import socket
import threading
import time

from rea_model_adapter import validate
from rea_inference import InferenceUnresolved,InferenceNotSent,ProviderRejected
from rea_task_store import RecoveryRequired


@dataclass(frozen=True)
class CloudConsent:
    target_sha256: str
    allow_goal: bool = False
    allow_excerpts: bool = False
    allow_task_scope: bool = False

    def __post_init__(self):
        if (not isinstance(self.target_sha256,str) or not re.fullmatch('[0-9a-f]{64}',self.target_sha256)
                or any(type(v) is not bool for v in (self.allow_goal,self.allow_excerpts,self.allow_task_scope))):
            raise ValueError('Invalid explicit cloud consent')

    def project(self, messages, schema=None):
        # Only the orchestrator's structured envelope is eligible; no arbitrary message forwarding.
        if len(messages)!=2 or messages[0].get('role')!='system' or messages[1].get('role')!='user':
            raise ValueError('Cloud policy requires a structured analysis envelope')
        body=json.loads(messages[1]['content'])
        if not re.fullmatch(r'[0-9a-f]{64}',self.target_sha256) or body.get('target_sha256')!=self.target_sha256:
            raise ValueError('Cloud consent does not match the selected target')
        if not self.allow_goal:raise ValueError('Cloud transfer of the analysis goal is not authorized')
        scope_fields=('task_contract','critic_scope','operation_engines','observed_static_engines','lab_context')
        def constrained(value):
            if isinstance(value,dict):return 'enum' in value or 'const' in value or any(constrained(v) for v in value.values())
            return isinstance(value,list) and any(constrained(v) for v in value)
        if (any(k in body for k in scope_fields) or 'x64dbg_gui_state' in body or constrained(schema)) and not self.allow_task_scope:
            raise ValueError('Cloud transfer of task scope and constrained schema is not authorized')
        evidence=[]
        for e in body.get('evidence',[]):
            if type(e.get('id')) is not int or e['id']<1:raise ValueError('Invalid cloud evidence ID')
            item={k:e[k] for k in ('id','agent','kind')}
            item['data_excerpt']=e['data_excerpt'] if self.allow_excerpts else '[withheld by transfer policy]'
            item['truncated']=bool(e.get('truncated')) or not self.allow_excerpts
            evidence.append(item)
        if len({e['id'] for e in evidence})!=len(evidence):raise ValueError('Duplicate cloud evidence IDs')
        projected={'target_sha256':self.target_sha256,'goal':body['goal'],'role':body['role'],
                   'instruction':body['instruction'],'evidence':evidence,
                   'already_attempted':body.get('already_attempted',[]) if self.allow_excerpts or self.allow_task_scope else []}
        if self.allow_task_scope:
            for key in scope_fields:
                if key in body:projected[key]=copy.deepcopy(body[key])
            if 'x64dbg_gui_state' in body and isinstance(body['x64dbg_gui_state'],dict):
                if self.allow_excerpts:
                    projected['x64dbg_gui_state']=copy.deepcopy(body['x64dbg_gui_state'])
                else:
                    gs=body['x64dbg_gui_state']
                    redacted_gs={
                        k:copy.deepcopy(gs[k])
                        for k in ('gui_ready','session_open','cleanup_required','closed_sessions_count',
                                  'mutation_epoch','last_observation_ref','key_observation_refs')
                        if k in gs
                    }
                    if isinstance(gs.get('active_session'),dict):
                        act=gs['active_session']
                        redacted_gs['active_session']={
                            k:copy.deepcopy(act[k])
                            for k in ('session_token','debuggee_loaded','closed')
                            if k in act
                        }
                    if isinstance(gs.get('last_closed_session'),dict):
                        lcs=gs['last_closed_session']
                        redacted_gs['last_closed_session']={
                            k:copy.deepcopy(lcs[k])
                            for k in ('session_token','closed','closed_utc','cleanup_origin',
                                      'role','decision_evidence','active_breakpoints_remaining')
                            if k in lcs
                        }
                    projected['x64dbg_gui_state']=redacted_gs
            if 'task_contract' in body:
                from rea_task_contract import TaskContract
                contract=body['task_contract'];parsed=TaskContract.parse(contract['document'],self.target_sha256)
                if parsed.digest!=contract['sha256'] or contract['evidence_ref'] not in {e['id'] for e in evidence}:
                    raise ValueError('Cloud task contract digest/reference mismatch')
            if 'critic_scope' in body and not isinstance(body['critic_scope'],dict):raise ValueError('Invalid critic scope')
        constraints=body.get('decision_constraints')
        if constraints is not None:
            refs=constraints.get('required_evidence_refs',[])
            if (not isinstance(refs,list) or len(refs)>16 or any(type(i) is not int for i in refs)
                    or not set(refs)<={e['id'] for e in evidence}):
                raise ValueError('Cloud decision constraints cite unavailable evidence')
            # IDs already authorized in the envelope; no generic parameter/code
            # forwarding. The review-only no-actions restriction is safe to carry.
            projected['decision_constraints']={'required_evidence_refs':refs}
            if 'allowed_actions' in constraints:
                actions=constraints['allowed_actions']
                if actions and not self.allow_task_scope:raise ValueError('Cloud action scope transfer is not authorized')
                projected['decision_constraints']['allowed_actions']=copy.deepcopy(actions)
        # Excerpts may contain local paths; no automatic promise of perfect redaction is made.
        return [messages[0], {'role':'user','content':json.dumps(projected,ensure_ascii=False)}]


class _Signal:
    def __init__(self, callback=lambda *args:None):self.callback=callback
    def emit(self,*args):self.callback(*args)


class ChatGPTModelAdapter:
    def __init__(self, model, consent, store=None, max_calls=8, context=8192, *, account_id=None, reasoning=None, decision_binding=None):
        if not isinstance(consent,CloudConsent):raise ValueError('Explicit cloud consent required')
        if not 1<=max_calls<=12 or not 4096<=context<=128000:raise ValueError('Invalid cloud budget')
        from rea_chatgpt import ChatGPTStore
        self.store=store if store is not None else ChatGPTStore()
        if reasoning is not None:raise ValueError('Reasoning capability is not verified for this account/model')
        self.model,self.consent=model,consent
        if decision_binding is not None:
            from rea_model_capabilities import validate_binding
            validate_binding(decision_binding,'existing ResponsesTransport /v1/responses')
        self.decision_binding=copy.deepcopy(decision_binding)
        self.account_binding=self.store.binding(account_id)
        self.catalog=None;self.unresolved=None;self.observation=threading.local()
        self.max_calls,self.context,self.output_tokens=max_calls,context,1024
        self.request_timeout=180
        self.calls=0;self._dispatch_seq=0;self.lock=threading.Lock();self.gate=threading.BoundedSemaphore(1)

    @property
    def identity(self):
        identity={'provider':'chatgpt','model':self.model,'transport':'existing ResponsesTransport /v1/responses',
                'authentication':'existing_chatgpt_oauth','store':False,'account':copy.deepcopy(self.account_binding),
                'origin':'https://api.openai.com/v1','reasoning_requested':None,
                'transfer':{'target_sha256':self.consent.target_sha256,'goal':self.consent.allow_goal,
                            'evidence_excerpts':self.consent.allow_excerpts,'task_scope':self.consent.allow_task_scope},
                'output_limit':'16384 argument bytes; server token cap unavailable in this transport'}
        if self.decision_binding is not None:identity['decision_binding']=copy.deepcopy(self.decision_binding)
        return identity

    @contextmanager
    def observing(self, callback):
        prior=getattr(self.observation,'callback',None);self.observation.callback=callback
        try:yield
        finally:self.observation.callback=prior

    def prepare(self, *, check=None):
        if callable(check):
            check()
        self.store.assert_binding(self.account_binding)
        if self.catalog is None:
            try:
                self.catalog=self.store.models(self.account_binding)
            except RecoveryRequired:
                raise
            except (OSError,TimeoutError) as exc:
                raise InferenceNotSent('ChatGPT katalog bağlantısı kurulamadı: '+type(exc).__name__) from exc
            except ValueError as exc:
                msg=str(exc)
                low=msg.lower()
                if ('401' in msg or '403' in msg or 'invalid_grant' in low or 'invalid_token' in low
                        or 'yenilenemedi' in low or 'izin' in low or 'giriş yapın' in low or 'sona erdi' in low):
                    status=401 if ('401' in msg or 'yenilenemedi' in low or 'giriş yapın' in low or 'sona erdi' in low) else 403
                    raise ProviderRejected(msg,{'phase':'prepared','http_status':status,'error_code':'unauthorized','model':self.model}) from exc
                if '429' in msg or 'limit' in low or 'kota' in low or 'usage_limit' in low:
                    raise ProviderRejected(msg,{'phase':'prepared','http_status':429,'error_code':'subscription_sharing_usage_limit_exceeded','model':self.model}) from exc
                raise ProviderRejected(msg,{'phase':'prepared','error_code':'catalog_error','model':self.model}) from exc
        if not any(m['slug']==self.model for m in self.catalog):
            raise ProviderRejected('Selected model is absent from the chosen account catalogue',
                {'phase':'prepared','http_status':404,'error_code':'model_not_found','model':self.model})
        return dict(state='account_catalog_verified',model=self.model,account=self.account_binding,
                    reasoning_verified=False,inference_verified=False)

    def complete(self,messages,schema=None,*,tools=None,check=lambda:None,timeout=180):
        if tools or schema is None:raise ValueError('Cloud adapter accepts one schema-constrained decision only')
        projected=self.consent.project(messages,schema)
        from rea_wire_schema import project
        wire,compatibility=project(schema)
        if compatibility['deferred']:
            body=json.loads(projected[1]['content'])
            body['authoritative_schema_constraints']=[[d['path'],d['keyword'],d['value']] for d in compatibility['deferred']]
            body['constraint_encoding']='[JSON pointer, keyword, required value]; enforced locally before acceptance'
            projected[1]['content']=json.dumps(body,ensure_ascii=False,separators=(',',':'))
        projected[0]={'role':'system','content':projected[0]['content']+'\nReturn your decision by calling submit_decision exactly once.'}
        if len(json.dumps(projected).encode())+len(json.dumps(wire).encode())>self.context-self.output_tokens-256:
            raise ValueError('Cloud input budget exceeded')
        started=time.monotonic()
        while not self.gate.acquire(timeout=.05):
            check()
            if time.monotonic()-started>=timeout:raise TimeoutError('ChatGPT queue deadline expired')
        try:
            check()
            if self.unresolved is not None:raise InferenceUnresolved('Previous inference is unresolved',self.unresolved)
            self.prepare(check=check)
            check()
            with self.lock:
                if self.calls>=self.max_calls:raise ValueError('Cloud call budget exhausted')
                self.calls+=1
                ordinal=self.calls
            from rea_chatgpt import ResponsesTransport
            adapter=self
            class Request(ResponsesTransport):
                def __init__(self):
                    self.store=adapter.store;self.account_id=adapter.account_binding['account_id'];self.model=adapter.model
                    self.account_binding=copy.deepcopy(adapter.account_binding);self.decision_only=True
                    self.provenance=dict(account=self.account_binding,requested_model=self.model,phase='prepared',
                        schema_sha256=hashlib.sha256(json.dumps(schema,sort_keys=True).encode()).hexdigest(),
                        wire_schema_sha256=compatibility['wire_sha256'],wire_version=compatibility['version'])
                    self.native_groups={};self.timeout=timeout;self.started=time.monotonic()
                    self.pieces=[];self.actual_model='';self.first_text=None
                    self.connection=self.active_socket=None
                    self.usage={}
                    self.connection_received=self.model_received=self.chunk_received=_Signal()
                def check(self):
                    check()
                    if time.monotonic()-started>=timeout:raise TimeoutError('ChatGPT analysis decision deadline expired')
                def provider_event(self,event):
                    self.provenance.update(event)
                    callback=getattr(adapter.observation,'callback',None)
                    if callback:callback(copy.deepcopy(self.provenance))
                def capture_response_metadata(self,response):
                    self.usage=response.get('usage') or {}
            request=Request();finished=threading.Event();failures=[]
            def monitor():
                while not finished.wait(.05):
                    try:request.check()
                    except Exception as exc:
                        failures.append(exc)
                        if request.active_socket:
                            try:request.active_socket.shutdown(socket.SHUT_RDWR)
                            except OSError:pass
                        return
            watcher=threading.Thread(target=monitor,name='rea-cloud-cancel',daemon=True);watcher.start()
            definitions=[{'type':'function','function':{'name':'submit_decision',
                'description':'Submit one JSON analysis decision; this function does not execute tools.',
                'parameters':wire}}]
            dispatched=False
            try:
                request.check()
                with self.lock:self._dispatch_seq+=1
                dispatched=True
                _,calls=request.model_round(projected,definitions,require_tools=True)
                request.check()
                if (request.provenance.get('terminal_event')!='response.completed'
                        or not request.provenance.get('response_id') or request.actual_model!=self.model
                        or request.provenance.get('actual_model')!=self.model):
                    request.provenance['error_code']='model_identity_mismatch'
                    raise ProviderRejected('Terminal response/model identity not verified',request.provenance)
                self.store.assert_binding(self.account_binding)
                if len(calls)!=1 or calls[0]['function']['name']!='submit_decision':
                    request.provenance['error_code']='protocol_violation'
                    raise ProviderRejected('Expected exactly one decision submission',request.provenance)
                request.provenance['submission_call_id']=calls[0].get('id')
                try:
                    value=json.loads(calls[0]['function']['arguments']);validate(value,schema)
                except (ValueError,TypeError) as exc:
                    from rea_model_adapter import ModelOutputError
                    raise ModelOutputError(str(exc),dict(content=str(calls[0]['function']['arguments'])[:8000],
                        model=request.actual_model,transport=self.identity,usage=request.usage,provenance=request.provenance)) from exc
                return {'value':value,'model':request.actual_model,'transport':self.identity,
                    'provenance':copy.deepcopy(request.provenance),'usage':request.usage,'call':self.calls,'elapsed':round(time.monotonic()-started,3),
                    'wire_compatibility':compatibility,
                    'transfer_sha256':hashlib.sha256(json.dumps(dict(messages=projected,schema=wire),sort_keys=True).encode()).hexdigest()}
            except InferenceUnresolved as exc:
                self.unresolved=copy.deepcopy(exc.provenance)
                raise
            except Exception as exc:
                if not dispatched:
                    with self.lock:
                        if self.calls==ordinal:self.calls-=1
                if failures and request.provenance.get('phase')=='prepared':raise failures[0] from exc
                raise
            finally:
                finished.set();watcher.join(timeout=1)
        finally:self.gate.release()


class HybridModelAdapter:
    """Try local first. Only explicitly scoped consent enables cloud after local failure."""
    def __init__(self,local,cloud=None):
        self.local,self.cloud=local,cloud
        self.context=min(local.context,cloud.context) if cloud else local.context
        self.output_tokens=max(local.output_tokens,cloud.output_tokens) if cloud else local.output_tokens
        self.request_timeout=local.request_timeout

    @property
    def identity(self):return {'primary':self.local.identity,'fallback':self.cloud.identity if self.cloud else None}

    def complete(self,messages,schema=None,*,tools=None,check=lambda:None,timeout=None):
        try:
            result=self.local.complete(messages,schema,tools=tools,check=check,timeout=timeout)
            result['routing']={'selected':'local','reason':'local-first'}
            return result
        except (OSError,ValueError,TimeoutError) as exc:
            from rea_model_adapter import ModelOutputError
            if not isinstance(exc,(InferenceNotSent,ModelOutputError)):
                raise InferenceUnresolved('Local inference outcome not proven; cloud fallback refused') from exc
            check()  # Global cancellation or target mutation must not cause cloud transfer.
            if self.cloud is None:raise
            result=self.cloud.complete(messages,schema,tools=tools,check=check,
                timeout=min(timeout or self.cloud.request_timeout,self.cloud.request_timeout))
            # Do not forward local error bodies (they may contain sensitive model output).
            result['routing']={'selected':'chatgpt','reason':'local failure','local_error_type':type(exc).__name__}
            return result
