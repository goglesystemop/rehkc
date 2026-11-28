"""Experimental, explicitly selected Native JSON-message acceptance only.

Not registered with the UI, role factory, production router or fallback paths.
Native chat has no custom function tools/response_format. No submit_decision is
simulated: a single WHOLE message must pass the caller's authoritative schema.
"""
import copy
from contextlib import contextmanager
import hashlib
import http.client
import json
import socket
import threading
import time

from rea_model_adapter import LocalModelAdapter,ModelOutputError,validate
from rea_model_capabilities import validate_profile
from rea_operations import fingerprint
from rea_inference import InferenceNotSent,InferenceUnresolved,ProviderRejected
from rea_task_store import RecoveryRequired

MAX_BYTES=2*1024*1024


def strict_json(text):
    def pairs(items):
        out={}
        for key,value in items:
            if key in out:raise ValueError('Duplicate JSON key')
            out[key]=value
        return out
    def constant(value):raise ValueError('Non-JSON constant: '+value)
    return json.loads(text,object_pairs_hook=pairs,parse_constant=constant)


def stop(message,provenance):
    cls=ProviderRejected if provenance.get('terminal_event')=='chat.end' and provenance.get('receipt_version',1)==1 else InferenceUnresolved
    raise cls(message,copy.deepcopy(provenance))


def parse_native(lines,model,provenance,check=lambda:None,*,receipt_version=1,terminal_callback=None):
    provenance.update(**(dict(receipt_version=2) if receipt_version==2 else {}))
    data=[];label=None;started=False;terminal=None;total=0;active=None
    chunks={'message':[],'reasoning':[]};counts={'message':0,'reasoning':0}
    def consume():
        nonlocal label,started,terminal,active
        if not data:
            label=None;return
        try:event=strict_json('\n'.join(data))
        except ValueError as exc:raise InferenceUnresolved('Malformed native SSE JSON',provenance) from exc
        data.clear()
        if not isinstance(event,dict):stop('Invalid native event',provenance)
        kind=event.get('type')
        if label is not None and label!=kind:stop('SSE event/type mismatch',provenance)
        label=None
        if terminal is not None:stop('Event after native terminal',provenance)
        if kind=='chat.start':
            if started or event.get('model_instance_id')!=model:stop('Wrong/duplicate native start identity',provenance)
            started=True;provenance.update(phase='started',actual_instance=model)
        elif not started:stop('Native stream missing chat.start',provenance)
        elif kind=='chat.end':
            provenance.update(terminal_event='chat.end',phase='terminal_received')
            if active is not None:stop('Unclosed native message/reasoning block',provenance)
            terminal=event.get('result')
            if not isinstance(terminal,dict):stop('Malformed native terminal',provenance)
        elif kind=='error':
            provenance['provider_error']=event.get('error');stop('Native stream error; no accepted terminal',provenance)
        elif kind.startswith(('tool_call.','model_load.')):
            stop('Unexpected tool execution or model load in native experiment',provenance)
        elif kind in ('prompt_processing.start','prompt_processing.progress','prompt_processing.end'):pass
        elif kind in ('message.start','reasoning.start'):
            family=kind.split('.')[0]
            if active is not None or counts[family]:stop('Duplicate/interleaved native block',provenance)
            counts[family]+=1;active=family
        elif kind in ('message.delta','reasoning.delta'):
            family=kind.split('.')[0];content=event.get('content')
            if active!=family or not isinstance(content,str):stop('Invalid native delta',provenance)
            chunks[family].append(content)
        elif kind in ('message.end','reasoning.end'):
            if active!=kind.split('.')[0]:stop('Native block boundary mismatch',provenance)
            active=None
        else:stop('Unsupported native event: '+str(kind),provenance)
    for line in lines:
        check();total+=len(line)
        if total>MAX_BYTES:raise InferenceUnresolved('Native SSE byte budget exceeded',provenance)
        try:text=line.decode('utf-8').rstrip('\r\n')
        except UnicodeError as exc:raise InferenceUnresolved('Invalid native SSE encoding',provenance) from exc
        if text=='':consume()
        elif text.startswith('data:'):data.append(text[5:].lstrip(' '))
        elif text.startswith('event:'):
            if label is not None:stop('Duplicate SSE label',provenance)
            label=text[6:].strip()
        elif text.startswith(':'):continue
        else:raise InferenceUnresolved('Unsupported native SSE framing',provenance)
    if data or label is not None or terminal is None:raise InferenceUnresolved('Native terminal missing/truncated',provenance)
    if terminal.get('model_instance_id')!=model:stop('Wrong native terminal instance',provenance)
    if terminal.get('error') or terminal.get('previous_response_id') or terminal.get('response_id') or terminal.get('store') is True:
        stop('Native terminal failure/stateless contract mismatch',provenance)
    output=terminal.get('output')
    if not isinstance(output,list):stop('Native output missing',provenance)
    messages=[];reasoning=[]
    for item in output:
        if not isinstance(item,dict) or item.get('type') not in ('message','reasoning') or not isinstance(item.get('content'),str):
            stop('Native executable/invalid output item',provenance)
        (messages if item['type']=='message' else reasoning).append(item['content'])
    if receipt_version==1 and (len(messages)!=1 or len(reasoning)>1):stop('Exactly one whole JSON message required',provenance)
    for family,values in [('message',messages),('reasoning',reasoning)]:
        if counts[family] and ''.join(chunks[family])!=''.join(values):stop('Native delta/terminal mismatch',provenance)
    stats=terminal.get('stats')
    if not isinstance(stats,dict):stop('Native usage missing',provenance)
    for key in ('input_tokens','total_output_tokens','reasoning_output_tokens'):
        if type(stats.get(key)) is not int or stats[key]<0:stop('Invalid native usage',provenance)
    if stats['reasoning_output_tokens']>stats['total_output_tokens']:stop('Native reasoning usage exceeds output',provenance)
    if stats.get('model_load_time_seconds') is not None:stop('Unexpected native model load reported',provenance)
    usage=dict(input_tokens=stats['input_tokens'],output_tokens=stats['total_output_tokens'],
        total_tokens=stats['input_tokens']+stats['total_output_tokens'],
        output_tokens_details=dict(reasoning_tokens=stats['reasoning_output_tokens']))
    provenance.update(phase='completed',actual_model=model,model_instance_id=model,response_id=None,
        stateless_response_id_absent=True,provider_stats=copy.deepcopy(stats),
        reasoning_observation=dict(items=len(reasoning),characters=sum(map(len,reasoning)),
            sha256=fingerprint(reasoning),tokens=stats['reasoning_output_tokens'],internal_mechanism_proven=False),
        message_sha256=hashlib.sha256(messages[0].encode()).hexdigest() if len(messages)==1 else None)
    if receipt_version==2:
        from rea_inference_receipts import SCHEMA,NegativeInference
        provenance['terminal_receipt']=dict(schema=SCHEMA,model=model,usage=copy.deepcopy(usage),
            request_sha256=provenance.get('request_sha256'),terminal_sha256=fingerprint(terminal),
            provider_stats=copy.deepcopy(stats),provenance={k:copy.deepcopy(v) for k,v in provenance.items() if k!='terminal_receipt'})
        if terminal_callback:terminal_callback(copy.deepcopy(provenance['terminal_receipt']))
        if len(messages)!=1 or len(reasoning)>1:
            raise NegativeInference('Exactly one whole JSON message required',dict(model=model,usage=usage,provenance=copy.deepcopy(provenance)))
    return messages[0],usage


class NativeReasoningExperiment(LocalModelAdapter):
    def __init__(self,profile,server_identity,*,reasoning,max_calls=1,output_tokens=4096,receipt_version=1):
        if receipt_version not in (1,2):raise ValueError('Unsupported receipt version')
        self.receipt_version=receipt_version
        validate_profile(profile)
        declared=profile['capability_snapshot']['declared_reasoning']
        if profile['provider']!='lmstudio' or profile['capability_snapshot']['source']!='lmstudio.models':raise ValueError('Observed loaded native profile required')
        if reasoning not in ('off','on') or declared['state']!='declared' or reasoning not in declared['allowed_options']:raise ValueError('Undeclared native reasoning choice')
        if type(output_tokens) is not int or not 64<=output_tokens<=4096:raise ValueError('Invalid native output budget')
        super().__init__('lmstudio',profile['base'],profile['model'],max_calls=max_calls,context=profile['context'],output_tokens=min(output_tokens,1024))
        self.profile=copy.deepcopy(profile);self.server_identity=copy.deepcopy(server_identity);self.reasoning=reasoning
        self.output_tokens=output_tokens;self.request_timeout=180;self.observation=threading.local()
        self.last_payload=None;self.last_stream=b'';self.last_provenance={};self.pin=copy.deepcopy(self.identity)

    @property
    def identity(self):
        return dict(**(dict(receipt_schema='rea.inference-outcome/2') if self.receipt_version==2 else {}),schema='rea.native-reasoning-experiment/'+str(self.receipt_version),provider='lmstudio',model=self.model,origin=self.base,
            transport='/api/v1/chat',authentication='local_no_credentials',reasoning_requested=self.reasoning,
            capability_sha256=self.profile['capability_sha256'],server=copy.deepcopy(self.server_identity),
            output_token_limit=self.output_tokens,input_context_budget=self.context,store=False,decision_mode='whole_json_message_experimental')

    @contextmanager
    def observing(self,callback):
        previous=getattr(self.observation,'callback',None);self.observation.callback=callback
        try:yield
        finally:self.observation.callback=previous

    def emit(self,**values):
        self.last_provenance.update(values);callback=getattr(self.observation,'callback',None)
        if callback:callback(copy.deepcopy(self.last_provenance))

    def serialize(self,messages,schema):
        if self.identity!=self.pin:raise RecoveryRequired('Native experiment identity changed')
        validate_profile(self.profile)
        if not schema or len(messages)!=2 or messages[0].get('role')!='system' or messages[1].get('role')!='user':raise ValueError('Native decision envelope required')
        prompt=messages[0]['content']+'\nReturn exactly one complete JSON object matching this authoritative JSON Schema. No markdown, prose, tool calls or code fences.\n'+json.dumps(schema,separators=(',',':'))
        payload=dict(model=self.model,input=messages[1]['content'],system_prompt=prompt,
            stream=True,store=False,reasoning=self.reasoning,max_output_tokens=self.output_tokens,integrations=[])
        if len(json.dumps(payload).encode())>self.context-self.output_tokens-256:raise ValueError('Native input byte budget exceeded')
        return payload

    def _complete(self,messages,schema=None,*,tools=None,check=lambda:None,timeout=180):
        if tools:raise ValueError('Native custom tools unavailable')
        payload=self.serialize(messages,schema);started=time.monotonic();self.last_payload=copy.deepcopy(payload);self.last_stream=b''
        with self.lock:
            if self.calls>=self.max_calls:raise RecoveryRequired('Native inference call budget exhausted')
            self.calls+=1;call=self.calls
        self.last_provenance=dict(phase='prepared',requested_model=self.model,reasoning_requested=self.reasoning,
            capability_sha256=self.profile['capability_sha256'],request_sha256=fingerprint(payload),authoritative_schema_sha256=fingerprint(schema))
        conn=http.client.HTTPConnection(self.host,self.port,timeout=min(8,timeout));finished=threading.Event();errors=[];sent=False;sockets=[]
        def monitor():
            while not finished.wait(.05):
                try:
                    check()
                    if time.monotonic()-started>=timeout:raise TimeoutError('Native deadline expired')
                except Exception as exc:
                    errors.append(exc);sock=sockets[0] if sockets else conn.sock
                    if sock:
                        try:sock.shutdown(socket.SHUT_RDWR)
                        except OSError:pass
                    return
        watcher=threading.Thread(target=monitor,daemon=True);watcher.start()
        try:
            check()
            try:conn.connect()
            except OSError as exc:raise InferenceNotSent('Native connect failed before dispatch') from exc
            sockets.append(conn.sock);conn.sock.settimeout(max(.1,timeout-(time.monotonic()-started)))
            sent=True;self.emit(phase='dispatch_started')
            conn.request('POST','/api/v1/chat',json.dumps(payload).encode(),{'Content-Type':'application/json','Accept':'text/event-stream'})
            self.emit(phase='request_sent');response=conn.getresponse();self.emit(http_status=response.status,http_request_id=response.getheader('x-request-id'))
            if response.status!=200:
                self.emit(provider_error=response.read(32768).decode('utf-8',errors='replace'))
                cls=InferenceUnresolved if response.status>=500 else ProviderRejected
                raise cls('Native HTTP '+str(response.status),self.last_provenance)
            if not (response.getheader('Content-Type') or '').lower().startswith('text/event-stream'):stop('Native SSE expected',self.last_provenance)
            def lines():
                while True:
                    check();line=response.readline(MAX_BYTES+1)
                    if errors:raise errors[0]
                    if not line:break
                    if len(self.last_stream)+len(line)>MAX_BYTES:raise InferenceUnresolved('Native response byte budget',self.last_provenance)
                    self.last_stream+=line;yield line
            text,usage=parse_native(lines(),self.model,self.last_provenance,check,receipt_version=self.receipt_version,
                terminal_callback=lambda terminal:self.emit(phase='terminal_verified',terminal_receipt=terminal))
            check()
            try:value=strict_json(text);validate(value,schema)
            except ValueError as exc:
                if self.receipt_version==2:
                    from rea_inference_receipts import NegativeInference
                    raise NegativeInference(str(exc),dict(model=self.model,content=text[:8000],usage=usage,transport=self.identity,provenance=copy.deepcopy(self.last_provenance))) from exc
                raise ModelOutputError(str(exc),dict(model=self.model,content=text[:8000],usage=usage,transport=self.identity,provenance=copy.deepcopy(self.last_provenance))) from exc
            self.emit(phase='completed')
            return dict(value=value,model=self.model,transport=self.identity,usage=usage,provenance=copy.deepcopy(self.last_provenance),
                call=call,elapsed=round(time.monotonic()-started,3),transport_retries=0)
        except (OSError,TimeoutError,http.client.HTTPException) as exc:
            if isinstance(exc,InferenceNotSent):raise
            if sent:raise InferenceUnresolved('Native inference outcome unknown; no retry/fallback',self.last_provenance) from exc
            raise
        finally:finished.set();conn.close();watcher.join(timeout=1)

    def capabilities(self,*args,**kwargs):raise RecoveryRequired('Automatic native probes are forbidden')
