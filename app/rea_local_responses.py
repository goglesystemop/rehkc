"""Opt-in LOCAL Responses decision transport; no OAuth, GUI, tools or fallback.

Legacy adapters/policies remain unchanged. Explicit reasoning is deliberately
blocked until a model/version-specific Responses mapping has reliable evidence.
"""
import copy
from contextlib import contextmanager
import hashlib
import http.client
import json
import re
import socket
import threading
import time

from rea_model_adapter import LocalModelAdapter,ModelOutputError,validate
from rea_model_capabilities import validate_profile
from rea_operations import fingerprint
from rea_inference import InferenceNotSent,InferenceUnresolved,ProviderRejected
from rea_task_store import RecoveryRequired
from rea_wire_schema import project

MAX_BYTES=2*1024*1024


def protocol_error(message,provenance):
    # A malformed/nonterminal stream does not prove inference has finished.
    error=ProviderRejected if provenance.get('terminal_event') in ('response.completed','response.failed','response.incomplete','error') else InferenceUnresolved
    raise error(message,copy.deepcopy(provenance))


def parse_events(lines,model,provenance,check=lambda:None):
    """Parse complete SSE frames; never recover JSON from prose or reasoning."""
    data=[];total=0;created=None;terminal=None;arguments={};items={}
    def consume():
        nonlocal created,terminal
        if not data:return
        raw='\n'.join(data);data.clear()
        if raw=='[DONE]':
            if terminal is None:raise InferenceUnresolved('SSE DONE without completed response',provenance)
            return
        try:event=json.loads(raw)
        except ValueError as exc:raise InferenceUnresolved('Malformed SSE JSON',provenance) from exc
        if not isinstance(event,dict):protocol_error('Invalid SSE event',provenance)
        kind=event.get('type')
        if terminal is not None:protocol_error('Unexpected event after completed response',provenance)
        if kind=='response.created':
            response=event.get('response',{});ident=response.get('id')
            if created is not None or not isinstance(ident,str) or not re.fullmatch(r'resp_[A-Za-z0-9_-]+',ident):protocol_error('Invalid response ID',provenance)
            if response.get('model',model)!=model:protocol_error('Created response model mismatch',provenance)
            created=ident;provenance.update(response_id=ident,phase='created')
        elif kind in ('response.failed','response.incomplete','error'):
            provenance.update(terminal_event=kind,provider_error=event.get('error') or event.get('response',{}).get('error'))
            protocol_error('Provider terminal failure: '+str(kind),provenance)
        elif kind=='response.function_call_arguments.delta':
            ident=event.get('item_id');delta=event.get('delta')
            if not isinstance(ident,str) or not isinstance(delta,str):protocol_error('Invalid function argument delta',provenance)
            arguments[ident]=arguments.get(ident,'')+delta
        elif kind=='response.output_item.added':
            item=event.get('item',{})
            if not isinstance(item,dict) or not isinstance(item.get('id'),str):protocol_error('Invalid output item',provenance)
            items[item['id']]=item
        elif kind=='response.completed':
            response=event.get('response')
            provenance.update(terminal_event=kind,phase='terminal_received')
            if (not isinstance(response,dict) or created is None or response.get('id')!=created
                    or response.get('model')!=model or response.get('status')!='completed'
                    or response.get('error') or response.get('incomplete_details')):
                protocol_error('Unverified terminal response identity/status',provenance)
            terminal=response
        elif kind not in ('response.in_progress','response.output_item.done','response.content_part.added',
                          'response.content_part.done','response.output_text.delta','response.output_text.done',
                          'response.function_call_arguments.done','response.reasoning_summary_part.added',
                          'response.reasoning_summary_part.done','response.reasoning_summary_text.delta',
                          'response.reasoning_summary_text.done','response.reasoning_text.delta','response.reasoning_text.done'):
            protocol_error('Unsupported SSE event: '+str(kind),provenance)
    for line in lines:
        check();total+=len(line)
        if total>MAX_BYTES:raise InferenceUnresolved('Responses stream exceeds byte budget',provenance)
        try:text=line.decode('utf-8').rstrip('\r\n')
        except UnicodeError as exc:raise InferenceUnresolved('Invalid SSE encoding',provenance) from exc
        if text=='':consume()
        elif text.startswith('data:'):data.append(text[5:].lstrip(' '))
        elif text.startswith(':') or text.startswith('event:'):continue
        else:raise InferenceUnresolved('Unsupported SSE framing',provenance)
    if data:raise InferenceUnresolved('Truncated SSE frame',provenance)
    if terminal is None:raise InferenceUnresolved('Stream ended without response.completed',provenance)
    output=terminal.get('output');calls=[];reasoning=[]
    if terminal.get('store') is True or terminal.get('previous_response_id'):
        protocol_error('Server response contradicts stateless request',provenance)
    provenance['store_echo_verified']=terminal.get('store') is False
    if not isinstance(output,list):protocol_error('Missing output items',provenance)
    ids=set()
    for item in output:
        if not isinstance(item,dict) or not isinstance(item.get('id'),str) or item['id'] in ids:protocol_error('Invalid/duplicate output ID',provenance)
        ids.add(item['id']);kind=item.get('type')
        if kind=='function_call':
            if (item.get('name')!='submit_decision' or not isinstance(item.get('call_id'),str) or not item['call_id']
                    or not isinstance(item.get('arguments'),str) or item.get('status') not in (None,'completed')):
                protocol_error('Unexpected or incomplete function call',provenance)
            if item['id'] in arguments and arguments[item['id']]!=item['arguments']:protocol_error('Delta/terminal argument mismatch',provenance)
            if item['id'] in items and items[item['id']].get('name')!=item['name']:protocol_error('Function identity changed',provenance)
            calls.append(item)
        elif kind=='reasoning':reasoning.append(item)
        elif kind!='message':protocol_error('Executable/unsupported output item',provenance)
    if len(calls)!=1:protocol_error('Expected exactly one submit_decision',provenance)
    if set(arguments)-ids:protocol_error('Orphan function delta',provenance)
    usage=terminal.get('usage')
    if not isinstance(usage,dict):protocol_error('Usage missing',provenance)
    for key in ('input_tokens','output_tokens','total_tokens'):
        if type(usage.get(key)) is not int or usage[key]<0:protocol_error('Invalid usage',provenance)
    if usage['input_tokens']+usage['output_tokens']!=usage['total_tokens']:protocol_error('Usage total mismatch',provenance)
    detail=usage.get('output_tokens_details') or {};reasoning_tokens=detail.get('reasoning_tokens')
    if reasoning_tokens is not None and (type(reasoning_tokens) is not int or not 0<=reasoning_tokens<=usage['output_tokens']):protocol_error('Reasoning usage mismatch',provenance)
    instance=terminal.get('model_instance_id')
    if instance is not None and instance!=model:protocol_error('Loaded instance mismatch',provenance)
    provenance.update(terminal_event='response.completed',actual_model=model,phase='completed',
        submission_call_id=calls[0]['call_id'],model_instance_id=instance,
        instance_binding='response model equals uniquely pinned loaded instance ID',
        reasoning_observation=dict(items=len(reasoning),sha256=fingerprint(reasoning),tokens=reasoning_tokens,
                                   applied_setting_verified=False))
    return calls[0]['arguments'],usage


class LocalResponsesAdapter(LocalModelAdapter):
    def __init__(self,profile,server_identity,*,reasoning='provider_default',max_calls=1,output_tokens=4096):
        validate_profile(profile)
        if profile['provider']!='lmstudio' or profile['capability_snapshot']['source']!='lmstudio.models':raise ValueError('Observed loaded local profile required')
        if reasoning!='provider_default':raise ValueError('Gemma Responses off/on mapping is unverified; explicit setting blocked')
        if type(output_tokens) is not int or not 64<=output_tokens<=4096:raise ValueError('Invalid Responses output budget')
        super().__init__('lmstudio',profile['base'],profile['model'],max_calls=max_calls,context=profile['context'],output_tokens=min(output_tokens,1024))
        self.profile=copy.deepcopy(profile);self.server_identity=copy.deepcopy(server_identity)
        self.output_tokens=output_tokens;self.request_timeout=180;self.observation=threading.local();self.last_provenance={}
        self.last_stream=b'';self.last_payload=None
        self.pin=copy.deepcopy(self.identity)

    @property
    def identity(self):
        return dict(provider='lmstudio',model=self.model,origin=self.base,transport='/v1/responses',
            authentication='local_no_credentials',schema='rea.local-responses-acceptance/1',
            reasoning_requested=None,reasoning_preference={'mode':'provider_default','value':None},
            capability_sha256=self.profile['capability_sha256'],server=copy.deepcopy(self.server_identity),
            output_token_limit=self.output_tokens,input_context_budget=self.context,store=False)

    @contextmanager
    def observing(self,callback):
        previous=getattr(self.observation,'callback',None);self.observation.callback=callback
        try:yield
        finally:self.observation.callback=previous

    def emit(self,**values):
        self.last_provenance.update(values);callback=getattr(self.observation,'callback',None)
        if callback:callback(copy.deepcopy(self.last_provenance))

    def serialize(self,messages,schema):
        if self.identity!=self.pin:raise RecoveryRequired('Responses identity changed')
        validate_profile(self.profile)
        if not schema or len(messages)!=2 or messages[0].get('role')!='system' or messages[1].get('role')!='user':raise ValueError('Structured decision envelope required')
        wire,compatibility=project(schema)
        instruction=messages[0]['content']+'\nSubmit exactly one decision via submit_decision. Do not call any other tool.'
        if compatibility['deferred']:instruction+='\nAuthoritative constraints enforced locally: '+json.dumps(compatibility['deferred'],separators=(',',':'))
        payload=dict(model=self.model,instructions=instruction,input=[copy.deepcopy(messages[1])],store=False,stream=True,
            max_output_tokens=self.output_tokens,parallel_tool_calls=False,tool_choice='required',
            tools=[dict(type='function',name='submit_decision',description='Deliver a decision only; this function executes nothing.',parameters=wire,strict=compatibility['strict'])])
        if len(json.dumps(payload).encode())>self.context-self.output_tokens-256:raise ValueError('Responses input byte budget exceeded')
        return payload,compatibility

    def _complete(self,messages,schema=None,*,tools=None,check=lambda:None,timeout=180):
        if tools:raise ValueError('No external tools admitted')
        payload,compat=self.serialize(messages,schema);started=time.monotonic();self.last_payload=copy.deepcopy(payload);self.last_stream=b''
        with self.lock:
            if self.calls>=self.max_calls:raise RecoveryRequired('Responses call budget exhausted')
            self.calls+=1;call=self.calls
        self.last_provenance=dict(phase='prepared',requested_model=self.model,capability_sha256=self.profile['capability_sha256'],
            reasoning_requested=None,request_sha256=fingerprint(payload),authoritative_schema_sha256=compat['authoritative_sha256'],
            wire_schema_sha256=compat['wire_sha256'],wire_projection=compat['version'])
        conn=http.client.HTTPConnection(self.host,self.port,timeout=min(8,timeout));finished=threading.Event();errors=[];sent=False
        def monitor():
            while not finished.wait(.05):
                try:
                    check()
                    if time.monotonic()-started>=timeout:raise TimeoutError('Local Responses deadline expired')
                except Exception as exc:
                    errors.append(exc)
                    if conn.sock:
                        try:conn.sock.shutdown(socket.SHUT_RDWR)
                        except OSError:pass
                    return
        watcher=threading.Thread(target=monitor,daemon=True);watcher.start()
        try:
            check()
            try:conn.connect()
            except OSError as exc:raise InferenceNotSent('Responses connect failed before dispatch') from exc
            conn.sock.settimeout(max(.1,timeout-(time.monotonic()-started)))
            sent=True;self.emit(phase='dispatch_started')
            conn.request('POST','/v1/responses',json.dumps(payload).encode(),{'Content-Type':'application/json','Accept':'text/event-stream'})
            self.emit(phase='request_sent');response=conn.getresponse()
            self.emit(http_status=response.status,http_request_id=response.getheader('x-request-id'))
            if response.status!=200:
                self.emit(provider_error=response.read(32768).decode('utf-8',errors='replace'))
                if response.status>=500:raise InferenceUnresolved('Responses server error; completion unknown',self.last_provenance)
                raise ProviderRejected('Local Responses HTTP '+str(response.status),self.last_provenance)
            if not (response.getheader('Content-Type') or '').lower().startswith('text/event-stream'):protocol_error('Expected SSE content type',self.last_provenance)
            def lines():
                while True:
                    check();line=response.readline(MAX_BYTES+1)
                    if errors:raise errors[0]
                    if not line:break
                    if len(self.last_stream)+len(line)>MAX_BYTES:raise InferenceUnresolved('Responses byte budget exhausted',self.last_provenance)
                    self.last_stream+=line
                    yield line
            arguments,usage=parse_events(lines(),self.model,self.last_provenance,check)
            check()
            try:value=json.loads(arguments);validate(value,schema)
            except ValueError as exc:
                raise ModelOutputError(str(exc),dict(model=self.model,content=arguments[:8000],transport=self.identity,usage=usage,provenance=copy.deepcopy(self.last_provenance))) from exc
            self.emit(phase='completed')
            return dict(value=value,model=self.model,transport=self.identity,usage=usage,provenance=copy.deepcopy(self.last_provenance),
                        call=call,elapsed=round(time.monotonic()-started,3),transport_retries=0)
        except (OSError,TimeoutError,http.client.HTTPException) as exc:
            if isinstance(exc,InferenceNotSent):raise
            if sent:raise InferenceUnresolved('Local Responses result unknown; no retry',self.last_provenance) from exc
            raise
        finally:
            finished.set();conn.close();watcher.join(timeout=1)

    def capabilities(self,*args,**kwargs):
        raise RecoveryRequired('No automatic probes on the opt-in Responses transport')
