"""Real IDA pending-request/control crash probe, separate from LLM workflow proof.

Only its new control gateway is SIGKILLed. Existing IDA MCP/SSH/VM and executor
are never force-killed; an unconfirmed outcome remains unknown, never resubmitted.
"""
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
from rea_ida import IdaProvider,IDA_OPERATIONS
from rea_lab_execution import PosixExecutionHost,process_identity
from rea_lab_protocol import LabTransport
from rea_lab_worker import operation_id
from lab_native_live_probe import rows


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--work',type=Path,required=True)
    p.add_argument('--server-config',type=Path,required=True);p.add_argument('--client-profile',type=Path,required=True)
    p.add_argument('--target',type=Path,required=True);p.add_argument('--procedure',default='0x14000ad5c');a=p.parse_args()
    a.work.mkdir(mode=0o700,parents=True,exist_ok=False)
    host=PosixExecutionHost(a.server_config);transport=LabTransport(**json.loads(a.client_profile.read_text()))
    if not host.config['endpoint'].startswith('unix:'):raise ValueError('Private local test profile required')
    db=host.root/'worker.sqlite'
    if rows(db,'lab_operations'):raise ValueError('Only fresh operation history; previous evidence never reset')
    provider=IdaProvider.from_config(host.config['ida_config'])
    if provider.dirty.exists():raise ValueError('Existing IDA quarantine retained; probe refused')
    controls=[];report=dict(schema='rea.ida-worker-crash/1',target_executed=False)
    sha=hashlib.sha256(a.target.read_bytes()).hexdigest();run=uuid.uuid4().hex;holder='e'*64
    def start():
        with (a.work/('control-'+str(len(controls))+'.log')).open('w') as log:
            c=subprocess.Popen([sys.executable,str(ROOT/'app/rea_lab_worker.py'),'serve','--config',str(a.server_config.resolve())],
                stdout=log,stderr=log,env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1'))
        controls.append((c,process_identity(c.pid)));until=time.monotonic()+30
        while True:
            if c.poll() is not None:raise RuntimeError('Own gateway startup failed')
            try:return transport.call('capabilities',{})
            except (ConnectionRefusedError,FileNotFoundError):
                if time.monotonic()>until:raise
                time.sleep(.02)
    try:
        identity=start();params={'procedure':a.procedure};op='analysis.ida_pseudocode'
        document=dict(operation_id=operation_id(identity['worker_id'],run,'ida/pending',op,sha,params),run_id=run,task_id='ida/pending',
            target_sha256=sha,operation=op,parameters=params,machine_id=identity['machine_id'],manifest_sha256=identity['manifest_sha256'])
        fence=transport.call('claim',dict(run=run,target=sha,holder=holder))['fence'];args=dict(run=run,holder=holder,fence=fence)
        transport.call('submit',dict(args,document=document));until=time.monotonic()+45;observed=False
        while time.monotonic()<until:
            if provider.dirty.exists():observed=True;break
            current=rows(db,'lab_operations')
            if current and current[0]['state'] in ('completed','failed','unknown'):break
            time.sleep(.0005)
        report.update(run_id=run,document=document,pending_marker_observed=observed,executor_before=identity)
        if not observed:raise RuntimeError('IDA final reply arrived before pending cut; no in-flight recovery claim')
        c,birth=controls[-1]
        if process_identity(c.pid)!=birth:raise ValueError('Own gateway birth changed')
        cut_utc=time.time();c.kill();c.wait(timeout=10)
        report['control_sigkill']=dict(process=birth,exit=c.returncode,requested_utc=cut_utc,confirmed_utc=time.time())
        report['pending_after_control_exit']=provider.dirty.exists()
        report['operations_after_control_exit']=rows(db,'lab_operations')
        after=start();report['executor_after']=after;assert identity['execution']==after['execution']
        fence=transport.call('claim',dict(run=run,target=sha,holder=holder))['fence'];args['fence']=fence
        until=time.monotonic()+60
        while True:
            status=transport.call('status',dict(args,operation_id=document['operation_id']))
            if status['state']=='completed':break
            if status['state'] not in ('accepted','running'):raise RuntimeError('IDA final completion unconfirmed: '+status['state'])
            if time.monotonic()>until:raise TimeoutError('IDA completion deadline')
            time.sleep(.02)
        packet=transport.call('fetch',dict(args,operation_id=document['operation_id']))
        from rea_lab_client import LabTools
        tools=LabTools(json.loads(a.client_profile.read_text()))
        try:tools.validate_packet(document,packet)
        finally:tools.close()
        events=rows(db,'lab_events');dispatch=[r for r in events if r['event']=='native_dispatch'];report.update(packet=packet,events=events)
        report['passed']=bool(len(dispatch)==1 and packet['body']['result']['engine']=='ida' and not provider.dirty.exists()
            and report['pending_after_control_exit'] and packet['receipt']['completed_utc']>report['control_sigkill']['confirmed_utc'])
    except Exception as exc:report.update(passed=False,error=type(exc).__name__+': '+str(exc))
    finally:
        for c,_ in controls:
            if c.poll() is None:c.terminate();c.wait(timeout=15)
        try:host.stop_owned(timeout=120);report['own_executor_drained']=True
        except Exception as exc:report['cleanup_error']=str(exc);report['passed']=False
        (a.work/'report.json').write_text(json.dumps(report,indent=2))
        print(json.dumps({k:report[k] for k in ('passed','run_id','pending_marker_observed','error') if k in report},indent=2))
    return 0 if report['passed'] else 2


if __name__=='__main__':raise SystemExit(main())
