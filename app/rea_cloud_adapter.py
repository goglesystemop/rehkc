"""Explicit, target-scoped ChatGPT-plan routing through the existing OAuth transport."""
from dataclasses import dataclass
import hashlib
import json
import re
import socket
import threading
import time

from rea_model_adapter import validate


@dataclass(frozen=True)
class CloudConsent:
    target_sha256: str
    allow_goal: bool = False
    allow_excerpts: bool = False

    def project(self, messages):
        # Only the orchestrator's structured envelope is eligible; no arbitrary message forwarding.
        if len(messages)!=2 or messages[0].get('role')!='system' or messages[1].get('role')!='user':
            raise ValueError('Cloud policy requires a structured analysis envelope')
        body=json.loads(messages[1]['content'])
        if not re.fullmatch(r'[0-9a-f]{64}',self.target_sha256) or body.get('target_sha256')!=self.target_sha256:
            raise ValueError('Cloud consent does not match the selected target')
        if not self.allow_goal:raise ValueError('Cloud transfer of the analysis goal is not authorized')
        evidence=[]
        for e in body.get('evidence',[]):
            item={k:e[k] for k in ('id','agent','kind')}
            item['data_excerpt']=e['data_excerpt'] if self.allow_excerpts else '[withheld by transfer policy]'
            item['truncated']=bool(e.get('truncated')) or not self.allow_excerpts
            evidence.append(item)
        projected={'target_sha256':self.target_sha256,'goal':body['goal'],'role':body['role'],
                   'instruction':body['instruction'],'evidence':evidence,
                   'already_attempted':body.get('already_attempted',[]) if self.allow_excerpts else []}
        constraints=body.get('decision_constraints')
        if constraints is not None:
            refs=constraints.get('required_evidence_refs',[])
            if (not isinstance(refs,list) or len(refs)>16 or any(type(i) is not int for i in refs)
                    or not set(refs)<={e['id'] for e in evidence}):
                raise ValueError('Cloud decision constraints cite unavailable evidence')
            # IDs already authorized in the envelope; no generic parameter/code
            # forwarding. The review-only no-actions restriction is safe to carry.
            projected['decision_constraints']={'required_evidence_refs':refs}
            if constraints.get('allowed_actions')==[]:projected['decision_constraints']['allowed_actions']=[]
        # Excerpts may contain local paths; no automatic promise of perfect redaction is made.
        return [messages[0], {'role':'user','content':json.dumps(projected,ensure_ascii=False)}]


class _Signal:
    def __init__(self, callback=lambda *args:None):self.callback=callback
    def emit(self,*args):self.callback(*args)


class ChatGPTModelAdapter:
    def __init__(self, model, consent, store=None, max_calls=8, context=8192):
        if not isinstance(consent,CloudConsent):raise ValueError('Explicit cloud consent required')
        if not 1<=max_calls<=12 or not 4096<=context<=16384:raise ValueError('Invalid cloud budget')
        from rea_chatgpt import ChatGPTStore
        self.store=store if store is not None else ChatGPTStore()
        self.model,self.consent=model,consent
        self.max_calls,self.context,self.output_tokens=max_calls,context,1024
        self.request_timeout=180
        self.calls=0;self.lock=threading.Lock();self.gate=threading.BoundedSemaphore(1)

    @property
    def identity(self):
        return {'provider':'chatgpt','model':self.model,'transport':'existing ResponsesTransport /v1/responses',
                'authentication':'existing_chatgpt_oauth','store':False,
                'transfer':{'target_sha256':self.consent.target_sha256,'goal':self.consent.allow_goal,
                            'evidence_excerpts':self.consent.allow_excerpts},
                'output_limit':'16384 argument bytes; server token cap unavailable in this transport'}

    def complete(self,messages,schema=None,*,tools=None,check=lambda:None,timeout=180):
        if tools or schema is None:raise ValueError('Cloud adapter accepts one schema-constrained decision only')
        projected=self.consent.project(messages)
        projected[0]={'role':'system','content':projected[0]['content']+'\nReturn your decision by calling submit_decision exactly once.'}
        if len(json.dumps(projected).encode())+len(json.dumps(schema).encode())>self.context-self.output_tokens-256:
            raise ValueError('Cloud input budget exceeded')
        started=time.monotonic()
        while not self.gate.acquire(timeout=.05):
            check()
            if time.monotonic()-started>=timeout:raise TimeoutError('ChatGPT queue deadline expired')
        try:
            check()
            with self.lock:
                if self.calls>=self.max_calls:raise ValueError('Cloud call budget exhausted')
                self.calls+=1
            from rea_chatgpt import ResponsesTransport
            adapter=self
            class Request(ResponsesTransport):
                def __init__(self):
                    self.store=adapter.store;self.account_id=None;self.model=adapter.model
                    self.native_groups={};self.timeout=timeout;self.started=time.monotonic()
                    self.pieces=[];self.actual_model='';self.first_text=None
                    self.connection=self.active_socket=None
                    self.usage={}
                    self.connection_received=self.model_received=self.chunk_received=_Signal()
                def check(self):
                    check()
                    if time.monotonic()-started>=timeout:raise TimeoutError('ChatGPT analysis decision deadline expired')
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
                'parameters':schema}}]
            try:
                _,calls=request.model_round(projected,definitions,require_tools=True)
                request.check()
                if len(calls)!=1 or calls[0]['function']['name']!='submit_decision':
                    raise ValueError('Expected exactly one decision submission')
                try:
                    value=json.loads(calls[0]['function']['arguments']);validate(value,schema)
                except (ValueError,TypeError) as exc:
                    from rea_model_adapter import ModelOutputError
                    raise ModelOutputError(str(exc),dict(content=str(calls[0]['function']['arguments'])[:8000],
                        model=request.actual_model or self.model,transport=self.identity,usage=request.usage)) from exc
                return {'value':value,'model':request.actual_model or self.model,'transport':self.identity,
                    'usage':request.usage,'call':self.calls,'elapsed':round(time.monotonic()-started,3),
                    'transfer_sha256':hashlib.sha256(json.dumps(projected,sort_keys=True).encode()).hexdigest()}
            except Exception as exc:
                if failures:raise failures[0] from exc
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
            check()  # Global cancellation or target mutation must not cause cloud transfer.
            if self.cloud is None:raise
            result=self.cloud.complete(messages,schema,tools=tools,check=check,
                timeout=min(timeout or self.cloud.request_timeout,self.cloud.request_timeout))
            # Do not forward local error bodies (they may contain sensitive model output).
            result['routing']={'selected':'chatgpt','reason':'local failure','local_error_type':type(exc).__name__}
            return result
