"""Real LM Studio + IDA + Ghidra SIGKILL/resume probe; never executes target.

A test-only supervisor owns AgentTools/native leases across worker restarts. The
proxy transports actual observations, not scripted agent decisions or tool output.
Only supervised REA worker PIDs receive SIGKILL. Native providers run unchanged.
"""
import argparse
import copy
import hashlib
import http.client
import json
import os
from pathlib import Path
import socketserver
import subprocess
import sys
import threading
import time
import uuid
from types import SimpleNamespace

ROOT=Path(__file__).resolve().parents[1]
sys.dont_write_bytecode=True


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--work',type=Path,required=True)
    p.add_argument('--target',type=Path,required=True);p.add_argument('--package',type=Path,required=True)
    p.add_argument('--model',default='rea-durable-live');p.add_argument('--scenario',choices=['reference','A','B'],required=True,
        help='Scenario A also repeats resume as scenario C while native sessions stay alive')
    a=p.parse_args();a.work=a.work.resolve();a.target=a.target.resolve();a.package=a.package.resolve()
    a.work.mkdir(parents=True,exist_ok=False,mode=0o700)
    os.environ['REHKC_DATA_DIR']=str(a.work/'isolated-data')
    sys.path.insert(0,str(a.package/'app'));import rehkc_boot;rehkc_boot.tool_environment()
    sys.path.insert(0,str(ROOT/'app'))
    from rea_agent_tools import AgentTools,validate_action
    from rea_ida import IdaProvider
    from rea_analysis import signature
    from rea_orchestrator import EvidenceStore
    from rea_task_store import TaskStore
    from rea_mcp import McpClient
    target_sha=hashlib.sha256(a.target.read_bytes()).hexdigest();before_signature=signature(a.target)
    ida_state=a.work/'ida-state'
    ida=IdaProvider('http://127.0.0.1:18737/mcp',{target_sha:r'C:\Windows\System32\notepad.exe'},ida_state,timeout=90)
    tools=AgentTools(str(a.package/'app/rea-engine'),ida_provider=ida);tools.pool.idle_seconds=7200
    socket_path=a.work/'native.sock'
    # UNIX socket path is bounded to 107 bytes; use a private short directory under /tmp.
    import tempfile
    short=Path(tempfile.mkdtemp(prefix='rea-live-'));socket_path=short/'native.sock'
    telemetry=[];lock=threading.RLock();workers=[];inflight_cut=threading.Event();mode={'cut':False}
    def log(event,**fields):
        row=dict(event=event,utc=time.time(),**fields)
        with lock:
            telemetry.append(row)
            with (a.work/'native-calls.jsonl').open('a') as f:f.write(json.dumps(row)+'\n');f.flush();os.fsync(f.fileno())
    native_ghidra_call=McpClient.call
    def ghidra_call(client,method,params=None,*args,**kwargs):
        log('ghidra_mcp_started',method=method,name=(params or {}).get('name'),pid=client.process.pid)
        result=native_ghidra_call(client,method,params,*args,**kwargs)
        log('ghidra_mcp_completed',method=method,name=(params or {}).get('name'),pid=client.process.pid)
        return result
    McpClient.call=ghidra_call
    native_tool=ida.client.tool
    def tool(name,args,check=lambda:None):
        log('mcp_started',name=name,instance_id=args.get('instance_id'),template_sha256=hashlib.sha256(args.get('code','').encode()).hexdigest() if 'code' in args else None)
        result=native_tool(name,args,check)
        log('mcp_completed',name=name,instance_id=args.get('instance_id'))
        return result
    ida.client.tool=tool
    # B gates AFTER actual HTTP request bytes are sent, BEFORE the response is read.
    # The remote IDA query is real, read-only and short. No artificial remote delay/code.
    original_http=http.client.HTTPConnection
    class ObservedHttp(original_http):
        def request(self,method,url,body=None,headers={},**kwargs):
            value=json.loads(body) if body and self.port==18737 else {}
            super().request(method,url,body,headers,**kwargs)
            if (mode['cut'] and self.port==18737 and value.get('method')=='tools/call'
                    and value.get('params',{}).get('name')=='execute_python'):
                mode['cut']=False;log('real_ida_request_sent_before_response')
                (a.work/'ready').write_text(json.dumps(dict(point='ida-http-sent-response-not-read')))
                # Supervisor keeps the remote request alive; only REA worker is killed.
                inflight_cut.wait(timeout=10)
    http.client.HTTPConnection=ObservedHttp
    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            from durable_engines_worker import read_message
            request=read_message(self.rfile);validate_action(request['action'])
            if request['action']['operation'].startswith('sandbox_'):raise ValueError('Sandbox not enabled in live probe')
            identity=request['identity'];call_id=uuid.uuid4().hex
            log('analysis_started',call_id=call_id,action=request['action'],identity=identity)
            events=[]
            stop=threading.Event();deadline=time.monotonic()+min(1800,request['remaining'])
            def check():
                if time.monotonic()>=deadline:raise TimeoutError('Supervisor native budget expired')
                if signature(a.target)!=before_signature:raise RuntimeError('Target changed')
            def publish(kind,payload,parents=()):
                ident=len(events)+1;events.append(dict(id=ident,kind=kind,payload=copy.deepcopy(payload),parents=list(parents)));return ident
            ctx=SimpleNamespace(path=a.target,check=check,publish=publish,agent=request['agent'],
                decision_evidence=request['decision_evidence'],operation_identity=identity,
                master=SimpleNamespace(digest=target_sha,before=before_signature,stop=stop,deadline=deadline))
            try:
                result=tools.execute(ctx,request['action']);reply=dict(ok=True,result=result,events=events)
                log('analysis_completed',call_id=call_id,action=request['action'],identity=identity,
                    engine=result.get('engine') if isinstance(result,dict) else None,
                    pid=result.get('pid') if isinstance(result,dict) else None,
                    database=result.get('database') if isinstance(result,dict) else None,
                    session_reused=result.get('session_reused') if isinstance(result,dict) else None)
            except Exception as exc:
                reply=dict(ok=False,error=type(exc).__name__+': '+str(exc));log('analysis_failed',call_id=call_id,error=reply['error'])
            try:self.wfile.write(json.dumps(reply).encode()+b'\n');self.wfile.flush()
            except (BrokenPipeError,ConnectionResetError):log('worker_response_discarded',call_id=call_id,reason='worker gone; no evidence write')
    class Server(socketserver.ThreadingUnixStreamServer):daemon_threads=False
    server=Server(str(socket_path),Handler);os.chmod(socket_path,0o600)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    config=dict(target=str(a.target),target_sha256=target_sha,package=str(a.package),engine=tools.engine,
        endpoint=ida.client.endpoint,database=r'C:\Windows\System32\notepad.exe',ida_state=str(ida_state),
        socket=str(socket_path),isolated_data=str(a.work/'isolated-data'),model=a.model,model_base='http://127.0.0.1:1234',
        goal='Inspect the previously observed Notepad function at 0x14000ad5c. First obtain official IDA pseudocode '
             'and independent Ghidra pseudocode for that SAME address: use ida_pseudocode and ghidra_decompile, not radare. '
             'Have Critic assess the missing entry cross-reference evidence and naming discrepancy. Replan from actual '
             'Critic recommendations, acquire IDA entry xrefs if useful, and have Critic re-evaluate them. '
             'Use shared evidence and acknowledge unresolved limitations. Never execute the target or claim full functional equivalence.')
    config_path=a.work/'config.json';config_path.write_text(json.dumps(config,indent=2))
    def start(resume=None,cut=None,suffix='first'):
        stdout=(a.work/(suffix+'.stdout')).open('w');stderr=(a.work/(suffix+'.stderr')).open('w')
        command=[sys.executable,str(Path(__file__).with_name('durable_engines_worker.py')),'--config',str(config_path),'--work',str(a.work)]
        if resume:command+=['--resume',resume]
        if cut:command+=['--cut',cut]
        child=subprocess.Popen(command,stdout=stdout,stderr=stderr,env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1'));stdout.close();stderr.close();workers.append(child)
        return child
    def snapshot(run):
        store=EvidenceStore(a.work/'evidence.sqlite')
        try:
            journal=TaskStore(store)
            store.db.execute('BEGIN')
            return dict(evidence=store.read(run,target_sha),tasks=journal.tasks(run),run=journal.run(run))
        finally:store.close()
    result=dict(scenario=a.scenario,target_sha256=target_sha,target_executed=False,real_model=True,real_native_adapters=True)
    try:
        cut='after-tools' if a.scenario=='A' else 'inflight-ida' if a.scenario=='B' else None
        mode['cut']=a.scenario=='B'
        child=start(cut=cut)
        if cut:
            deadline=time.monotonic()+1700
            while not (a.work/'ready').exists() and child.poll() is None:
                if time.monotonic()>deadline:raise TimeoutError('Live cut point not reached')
                time.sleep(.05)
            if not (a.work/'ready').exists():raise RuntimeError('Real model did not reach required cut point; see worker report')
            run=(a.work/'run-id').read_text();before=snapshot(run);log_before=len(telemetry)
            (a.work/'before-cut.json').write_text(json.dumps(before,indent=2))
            child.kill();child.wait(timeout=10);result['killed_worker_exit']=child.returncode
            inflight_cut.set()
            # Let an already sent read complete naturally. Never close/kill native services.
            if a.scenario=='B':
                until=time.monotonic()+95
                while any(t.name.startswith('Thread-') and 'process_request_thread' in t.name for t in threading.enumerate()):
                    if time.monotonic()>until:break
                    time.sleep(.05)
            resumed=start(resume=run,suffix='resume');resumed.wait(timeout=1800)
            if resumed.returncode:raise RuntimeError('Resume worker failed; see resume.stderr')
            after=snapshot(run);byid={e['id']:e for e in after['evidence']}
            result.update(run_id=run,evidence_preserved=all(byid.get(e['id'])==e for e in before['evidence']),
                completed_before=[k for k,v in before['tasks'].items() if v['state']=='completed'],
                tasks_before=before['tasks'],tasks_after=after['tasks'],final_state=after['run']['state'],
                telemetry_events_before_cut=log_before,
                analysis_calls_before_cut=sum(e['event']=='analysis_started' for e in telemetry[:log_before]),
                resume_report=json.loads((a.work/'resume-report.json').read_text()))
            if a.scenario=='A':
                native_count=len([e for e in telemetry if e['event']=='analysis_started']);evidence=after['evidence']
                lease=tools.pool.acquire(tools.engine,a.target,target_sha,threading.Event(),time.monotonic()+30,
                    time.monotonic(),expected_signature=before_signature)
                try:
                    inventory=lease.client.call('tools/list',{})
                    result['ghidra_session_after_resume']=dict(pid=lease.client.process.pid,reused=lease.reused,
                        tool_inventory_count=len(inventory.get('tools',[])),health_only=True)
                finally:lease.release(healthy=True)
                # C is repeated resume of the SAME completed A run/config/provider ownership.
                again=start(resume=run,suffix='repeat');again.wait(timeout=120)
                if again.returncode:raise RuntimeError('Repeated resume failed')
                repeated=snapshot(run)
                result['repeated_resume']=dict(native_calls_added=len([e for e in telemetry if e['event']=='analysis_started'])-native_count,
                    evidence_unchanged=evidence==repeated['evidence'],tasks_unchanged=after['tasks']==repeated['tasks'],
                    final_state=repeated['run']['state'])
        else:
            child.wait(timeout=1800)
            if child.returncode:raise RuntimeError('Reference worker failed; see first.stderr')
            run=(a.work/'run-id').read_text();state=snapshot(run)
            result.update(run_id=run,final_state=state['run']['state'],tasks_after=state['tasks'],
                          resume_report=json.loads((a.work/'report.json').read_text()))
        result['analysis_calls']=[e for e in telemetry if e['event'].startswith('analysis_')]
        result['mcp_calls']=[e for e in telemetry if e['event'].startswith('mcp_')]
        result['ghidra_mcp_calls']=[e for e in telemetry if e['event'].startswith('ghidra_mcp_')]
        result['target_unchanged']=hashlib.sha256(a.target.read_bytes()).hexdigest()==target_sha
        result['ida_dirty_marker']=ida.dirty.exists()
    except Exception as exc:
        result['error']=type(exc).__name__+': '+str(exc)
    finally:
        inflight_cut.set()
        for child in workers:
            if child.poll() is None:child.kill();child.wait(timeout=10)
        server.shutdown();server.server_close();thread.join(timeout=2)
        result['analysis_calls']=[e for e in telemetry if e['event'].startswith('analysis_')]
        result['mcp_calls']=[e for e in telemetry if e['event'].startswith('mcp_')]
        result['ghidra_mcp_calls']=[e for e in telemetry if e['event'].startswith('ghidra_mcp_')]
        result['discarded_responses']=[e for e in telemetry if e['event']=='worker_response_discarded']
        http.client.HTTPConnection=original_http
        McpClient.call=native_ghidra_call
        # Normal teardown affects only newly created test Ghidra children; borrowed IDA stays open.
        result['test_native_cleanup_confirmed']=tools.close()
        socket_path.unlink(missing_ok=True)
        short.rmdir()
        if 'error' not in result:
            from durable_engine_proof import recovery_proof
            proof=recovery_proof(result);result['proof']=proof
            if a.scenario=='A':passed=proof['A_passed'] and proof['C_passed']
            elif a.scenario=='B':passed=proof['B_passed']
            else:
                roles={e['agent'] for e in result['resume_report']['evidence'] if e['kind']=='agent_decision'}
                passed=bool(proof['engine_tool_result_refs']['ida'] and proof['engine_tool_result_refs']['ghidra']
                            and {'planner','analyst','critic'} <= roles and result['final_state']=='completed')
            if not passed or result['test_native_cleanup_confirmed'] is not True:
                result['error']='Live workflow/recovery proof or owned-session cleanup did not pass'
        (a.work/'delivery.json').write_text(json.dumps(result,indent=2))
        print(json.dumps({k:v for k,v in result.items() if k not in ('resume_report','tasks_before','tasks_after','analysis_calls','mcp_calls')},indent=2),flush=True)
    return 2 if 'error' in result else 0


if __name__=='__main__':raise SystemExit(main())
