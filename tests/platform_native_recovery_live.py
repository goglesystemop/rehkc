"""W2a native-only regression: real IDA/Ghidra survive own gateway SIGKILL.

No LLM, target execution, service/VM/config modification. Uses a NEW approved
local profile, reuses production adapters/leases, validates receipts and dispatch
counts. This is NOT presented as a fresh Planning/Analysis/Critic proof.
"""
from collections import Counter
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import uuid
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(Path(__file__).parent)]
from rea_lab_execution import PosixExecutionHost,process_identity
from rea_lab_platform import get_platform
from rea_lab_protocol import LabTransport
from rea_lab_client import LabTools
from rea_lab_worker import operation_id
from rea_run_coordinator import code_identity
from lab_native_live_probe import rows

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--work',type=Path,required=True)
    p.add_argument('--server-config',type=Path,required=True);p.add_argument('--client-profile',type=Path,required=True)
    p.add_argument('--target',type=Path,required=True);p.add_argument('--procedure',required=True);a=p.parse_args()
    a.work.mkdir(mode=0o700,parents=True,exist_ok=False);host=PosixExecutionHost(a.server_config)
    transport=LabTransport(**json.loads(a.client_profile.read_text()));db=host.root/'worker.sqlite'
    if rows(db,'lab_operations'):raise ValueError('Only NEW profile; prior native history must be retained')
    controls=[];report=dict(schema='rea.w2a-native-live/1',runtime_code_identity=code_identity(),target_executed=False,llm_called=False)
    sha=hashlib.sha256(a.target.read_bytes()).hexdigest();run=uuid.uuid4().hex;holder=hashlib.sha256(uuid.uuid4().bytes).hexdigest()
    def start():
        with (a.work/('control-'+str(len(controls))+'.log')).open('w') as log:
            child=subprocess.Popen([sys.executable,str(ROOT/'app/rea_lab_worker.py'),'serve','--config',str(a.server_config.resolve())],stdout=log,stderr=log,
                env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1'))
        controls.append((child,process_identity(child.pid)));until=time.monotonic()+30
        while True:
            if child.poll() is not None:raise RuntimeError('Own gateway startup failure')
            try:return transport.call('capabilities',{})
            except (ConnectionRefusedError,FileNotFoundError):
                if time.monotonic()>until:raise
                time.sleep(.05)
    try:
        identity=start();report['before']=identity;report.update(run_id=run,target_sha256=sha)
        fence=transport.call('claim',dict(run=run,target=sha,holder=holder))['fence'];args=dict(run=run,holder=holder,fence=fence)
        docs=[]
        for name in ('ida_pseudocode','ghidra_decompile'):
            op='analysis.'+name;task='native/'+name;params={'procedure':a.procedure}
            doc=dict(operation_id=operation_id(identity['worker_id'],run,task,op,sha,params),run_id=run,task_id=task,
                target_sha256=sha,operation=op,parameters=params,machine_id=identity['machine_id'],manifest_sha256=identity['manifest_sha256'])
            transport.call('submit',dict(args,document=doc));docs.append(doc)
        until=time.monotonic()+300;renewed=time.monotonic()
        while True:
            children=get_platform().processes.children(identity['runtime']['pid']);native=[]
            for pid in children:
                try:cmd=Path('/proc',str(pid),'cmdline').read_bytes()
                except FileNotFoundError:continue
                if b'ghidra.app.util.headless.AnalyzeHeadless' in cmd:native.append(dict(pid=pid,start_ticks=children[pid],command_sha256=hashlib.sha256(cmd).hexdigest()))
            operations=rows(db,'lab_operations')
            if native and any(r['state']=='running' for r in operations):break
            if any(r['state'] in ('failed','unknown') for r in operations):raise RuntimeError('Native pre-cut outcome not confirmed')
            if time.monotonic()>until:raise TimeoutError('Real in-flight Ghidra child not observed')
            if time.monotonic()-renewed>2:transport.call('renew',args);renewed=time.monotonic()
            time.sleep(.05)
        report.update(native_at_cut=native,operations_at_cut=operations)
        child,birth=controls[-1]
        if process_identity(child.pid)!=birth:raise ValueError('Own gateway birth changed')
        child.kill();child.wait(timeout=10);report['cut']=dict(process=birth,exit=child.returncode)
        after=start();report['after']=after;assert after['execution']==identity['execution']
        args['fence']=transport.call('claim',dict(run=run,target=sha,holder=holder))['fence']
        until=time.monotonic()+1800;renewed=0
        while True:
            operations=rows(db,'lab_operations')
            if all(r['state']=='completed' for r in operations):break
            if any(r['state'] in ('failed','unknown','reconciliation_required') for r in operations):raise RuntimeError('Native completion not confirmed')
            if time.monotonic()>until:raise TimeoutError('Native completion deadline')
            if time.monotonic()-renewed>2:transport.call('renew',args);renewed=time.monotonic()
            time.sleep(.1)
        tools=LabTools(json.loads(a.client_profile.read_text()));packets=[]
        try:
            for doc in docs:
                packet=transport.call('fetch',dict(args,operation_id=doc['operation_id']));tools.validate_packet(doc,packet);packets.append(packet)
                transport.call('submit',dict(args,document=doc))
                assert transport.call('fetch',dict(args,operation_id=doc['operation_id']))==packet
        finally:tools.close()
        events=rows(db,'lab_events');dispatch=Counter(e['operation'] for e in events if e['event']=='native_dispatch')
        assert set(dispatch)=={d['operation_id'] for d in docs} and all(v==1 for v in dispatch.values())
        report.update(status='passed',documents=docs,packets=packets,operations=operations,events=events,native_dispatches=dict(dispatch))
    except Exception as exc:report.update(status='blocked',reason=type(exc).__name__+': '+str(exc))
    finally:
        for child,_ in controls:
            if child.poll() is None:child.terminate();child.wait(timeout=15)
        try:host.stop_owned(timeout=120);report['own_executor_drained']=True
        except Exception as exc:report.update(status='blocked',cleanup_error=str(exc))
        (a.work/'report.json').write_text(json.dumps(report,indent=2))
        print(json.dumps({k:report[k] for k in ('status','reason','run_id','native_dispatches','cleanup_error') if k in report},indent=2))
    return 0 if report['status']=='passed' else 2

if __name__=='__main__':raise SystemExit(main())
