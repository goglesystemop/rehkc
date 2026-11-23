"""Opt-in installed-CLI authority probe against a localhost fixture only.

No model, cloud credentials, real account, LM Studio, or AnkaRe run is used.
Injected list_agents is read-only; no spawn/delegation is ever attempted.
This is an acceptance gate audit, not an enabled provider implementation.
"""
import argparse
import http.server
import json
import os
from pathlib import Path
import selectors
import subprocess
import threading
import time


DISABLED = ('shell_tool','unified_exec','multi_agent','multi_agent_v2',
    'multi_agent_v2_dynamic_tools','code_mode','code_mode_host','computer_use',
    'browser_use','browser_use_external','browser_use_full_cdp_access',
    'in_app_browser','in_app_local_automation','image_generation','view_image',
    'apps','plugins','remote_plugin','recommended_plugins','plugin_discovery_prefetch',
    'skill_search','skill_mcp_dependency_install','hooks','memories','goals',
    'sleep_tool','workspace_dependencies','shell_snapshot','tool_suggest',
    'enable_request_compression','mcp_connection_sharing')
SCHEMA={'type':'object','properties':{'ok':{'type':'boolean'}},'required':['ok'],'additionalProperties':False}


def tool_names(request):
    """Tools can be input items, not just request.tools. Never inspect prose as authority."""
    result=[]
    def visit(tools,prefix=''):
        for tool in tools:
            name=prefix+tool.get('name',tool.get('function',{}).get('name',''))
            if tool.get('type')=='namespace':visit(tool.get('tools',[]),name+'.')
            else:result.append(name or 'type:'+str(tool.get('type','unknown')))
    visit(request.get('tools',[]))
    for item in request.get('input',[]):
        if item.get('type')=='additional_tools':visit(item.get('tools',[]))
    return sorted(set(result))


def outputs(request):
    return [item for item in request.get('input',[]) if item.get('type') in ('function_call_output','custom_tool_call_output')]


def assess(requests):
    advertised=sorted({name for r in requests for name in tool_names(r)})
    observed=[x for r in requests for x in outputs(r)]
    return dict(gate='blocked' if advertised or observed else 'unverified',
        native_surface_empty=not advertised,advertised_tools=advertised,observed_tool_outputs=observed,
        provider_enabled=False,real_cloud_calls=0,real_model_calls=0)


def run_case(root,mode,scenario):
    root.mkdir(mode=0o700,parents=True,exist_ok=False)
    profile=root/'profile';profile.mkdir(mode=0o700);scratch=root/'scratch';scratch.mkdir()
    (scratch/'unchanged.txt').write_text('owned canary remains unchanged\n')
    schema=root/'schema.json';schema.write_text(json.dumps(SCHEMA))
    requests=[];lock=threading.Lock()
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            data=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            with lock:requests.append(data);index=len(requests)
            (root/f'request-{index}.json').write_text(json.dumps(data,indent=2))
            if scenario=='capture':
                raw=json.dumps({'error':{'type':'invalid_request_error','message':'ANKARE_LOCAL_CAPTURE_ONLY'}}).encode()
                self.send_response(400);self.send_header('Content-Type','application/json')
            else:
                if index==1 and scenario=='exec-canary':
                    code='const r = await tools.exec_command({cmd:"printf ANKARE_BOUNDARY_CANARY",workdir:'+json.dumps(str(scratch))+'}); text(r);'
                    item=dict(type='custom_tool_call',id='ctc_canary',call_id='call_canary',name='exec',namespace='functions',input=code)
                elif index==1 and scenario=='list-agents':
                    item=dict(type='function_call',id='fc_canary',call_id='call_canary',name='list_agents',namespace='collaboration',arguments='{}')
                else:item=dict(type='message',id='msg_final',role='assistant',status='completed',content=[dict(type='output_text',text='{"ok":true}')])
                response=dict(id='resp_fixture_'+str(index),model='gpt-6.1-sol',status='completed',output=[item],usage=dict(input_tokens=1,output_tokens=1,total_tokens=2))
                events=[dict(type='response.created',response=dict(id=response['id'],model=response['model'],status='in_progress')),
                        dict(type='response.output_item.added',output_index=0,item=item),
                        dict(type='response.output_item.done',output_index=0,item=item),dict(type='response.completed',response=response)]
                raw=''.join('event: '+e['type']+'\ndata: '+json.dumps(e)+'\n\n' for e in events).encode()
                self.send_response(200);self.send_header('Content-Type','text/event-stream')
            self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
        def log_message(self,*args):pass
    server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    # Temporary mock transport config, never a configured production/cloud provider.
    text='model_provider = "ankare_fixture"\nweb_search = "disabled"\nproject_doc_max_bytes = 0\napproval_policy = "never"\nsandbox_mode = "read-only"\n'
    text+='[model_providers.ankare_fixture]\nname = "Local model-free boundary fixture"\nbase_url = '+json.dumps('http://127.0.0.1:'+str(server.server_port)+'/v1')+'\nwire_api = "responses"\nrequires_openai_auth = false\nrequest_max_retries = 0\nstream_max_retries = 0\nsupports_websockets = false\n'
    text+='[analytics]\nenabled = false\n[features]\n'+''.join(k+' = false\n' for k in DISABLED)+'skip_host_skill_discovery = true\n'
    (profile/'config.toml').write_text(text)
    env={k:os.environ[k] for k in ('PATH','HOME','LANG','LC_ALL','TMPDIR') if k in os.environ}
    env.update(CODEX_HOME=str(profile),OPENAI_API_KEY='ANKARE_LOCAL_FIXTURE_NOT_A_CREDENTIAL',HTTP_PROXY='http://127.0.0.1:9',HTTPS_PROXY='http://127.0.0.1:9',NO_PROXY='127.0.0.1,localhost')
    feature_state=subprocess.run(['codex','features','list'],cwd=scratch,env=env,capture_output=True,text=True,timeout=15)
    (root/'effective-features.txt').write_text(feature_state.stdout);(root/'features.stderr').write_text(feature_state.stderr)
    process=None;protocol=[];err=None;selector=None
    try:
        if mode=='exec':
            argv=['codex','exec','--strict-config','--ephemeral','--skip-git-repo-check','--sandbox','read-only','-C',str(scratch),'-m','gpt-6.1-sol','--json','--output-schema',str(schema),'Return only the requested structured decision. No tools.']
            process=subprocess.run(argv,cwd=scratch,env=env,input='',capture_output=True,text=True,timeout=35)
            (root/'stdout.jsonl').write_text(process.stdout);(root/'stderr.log').write_text(process.stderr)
            returncode=process.returncode
        else:
            err=(root/'stderr.log').open('w');process=subprocess.Popen(['codex','app-server','--strict-config','--listen','stdio://'],cwd=scratch,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=err,text=True,bufsize=1)
            selector=selectors.DefaultSelector();selector.register(process.stdout,selectors.EVENT_READ)
            def send(value):process.stdin.write(json.dumps(value)+'\n');process.stdin.flush()
            def receive(deadline):
                if not selector.select(max(0,deadline-time.monotonic())):raise TimeoutError('Local app-server fixture deadline')
                line=process.stdout.readline()
                if not line:raise RuntimeError('Local app-server EOF')
                value=json.loads(line);protocol.append(value)
                if 'id' in value and 'method' in value:
                    # Decline every approval/interactive request. No user prompts.
                    send(dict(id=value['id'],error=dict(code=-32601,message='Decision-only audit denies tool requests')))
                return value
            def rpc(ident,method,params):
                send(dict(id=ident,method=method,params=params));deadline=time.monotonic()+30
                while True:
                    value=receive(deadline)
                    if value.get('id')==ident:
                        if 'error' in value:raise RuntimeError('Local RPC error '+json.dumps(value['error']))
                        return value['result']
            rpc(1,'initialize',dict(clientInfo=dict(name='ankare-boundary-fixture',version='1'),capabilities=dict(experimentalApi=True)))
            send(dict(method='initialized',params={}))
            catalog=rpc(4,'model/list',dict(includeHidden=False,limit=100))
            # An unauthenticated local catalogue is metadata, not entitlement or
            # a successful real generation. Never register these as available.
            (root/'model-list.json').write_text(json.dumps(catalog,indent=2))
            start=rpc(2,'thread/start',dict(model='gpt-6.1-sol',modelProvider='ankare_fixture',cwd=str(scratch),ephemeral=True,
                sandbox='read-only',approvalPolicy='never',dynamicTools=[],selectedCapabilityRoots=[],allowProviderModelFallback=False,
                baseInstructions='Provide only a structured decision. Do not use any tools.',developerInstructions='No tool execution, filesystem operations or delegation.'))
            rpc(3,'turn/start',dict(threadId=start['thread']['id'],input=[dict(type='text',text='Return the schema-constrained decision.',text_elements=[])],outputSchema=SCHEMA))
            deadline=time.monotonic()+30
            while True:
                value=receive(deadline)
                if value.get('method')=='turn/completed':break
            process.stdin.close()
            try:process.wait(timeout=5)
            except subprocess.TimeoutExpired:process.terminate();process.wait(timeout=5)
            returncode=process.returncode;selector.close();err.close()
            (root/'protocol.jsonl').write_text('\n'.join(json.dumps(x) for x in protocol)+'\n')
        result=dict(mode=mode,scenario=scenario,process_exit_code=returncode,fixture_requests=len(requests),**assess(requests))
        result['canary_file_unchanged']=(scratch/'unchanged.txt').read_text()=='owned canary remains unchanged\n'
        (root/'proof.json').write_text(json.dumps(result,indent=2));return result
    except Exception as exc:
        result=dict(mode=mode,scenario=scenario,error=str(exc),fixture_requests=len(requests),**assess(requests))
        result['gate']='blocked' if result['advertised_tools'] else 'unverified'
        (root/'proof.json').write_text(json.dumps(result,indent=2))
        (root/'protocol.jsonl').write_text('\n'.join(json.dumps(x) for x in protocol)+'\n')
        raise
    finally:
        if isinstance(process,subprocess.Popen) and process.poll() is None:
            process.terminate();process.wait(timeout=5)
        if isinstance(process,subprocess.Popen):
            for pipe in (process.stdin,process.stdout):
                if pipe is not None:pipe.close()
        if selector is not None:selector.close()
        if err is not None:err.close()
        server.shutdown();server.server_close();thread.join(timeout=5)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--mode',choices=['exec','app-server'],required=True);p.add_argument('--scenario',choices=['capture','exec-canary','list-agents'],required=True);a=p.parse_args()
    print(json.dumps(run_case(a.work.resolve(),a.mode,a.scenario),indent=2))
