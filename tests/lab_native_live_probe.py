"""Real production Lab Worker receipt recovery, worker restart and autonomous replanning.

Controller uses only a known operator target, kills its own REA client, and restarts
only the newly created local Lab Worker after native receipts are durable. External
LM Studio, IDA MCP, SSH, VM configuration and installed desktop are never stopped.
"""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import time
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'app'))
from rea_lab_protocol import LabTransport
from rea_mcp import owned_children


def rows(path, table):
    c=sqlite3.connect('file:'+str(Path(path).resolve())+'?mode=ro',uri=True)
    try:
        c.execute('BEGIN');cursor=c.execute('SELECT * FROM '+table+' ORDER BY rowid');keys=[d[0] for d in cursor.description]
        return [dict(zip(keys,row)) for row in cursor.fetchall()]
    finally:c.close()


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--work',type=Path,required=True)
    p.add_argument('--server-config',type=Path,required=True);p.add_argument('--client-profile',type=Path,required=True)
    p.add_argument('--target',type=Path,required=True);p.add_argument('--model',default='rea-lab-native')
    a=p.parse_args();a.work=a.work.resolve();a.work.mkdir(mode=0o700,parents=True,exist_ok=False)
    profile=json.loads(a.client_profile.read_text());server_config=json.loads(a.server_config.read_text())
    if not profile['endpoint'].startswith('unix:'):raise ValueError('This controlled restart probe requires its own local Worker')
    transport=LabTransport(**profile);identity=transport.call('capabilities',{});pid=identity['runtime']['pid']
    if 'execution' in identity:
        raise ValueError('This historical single-process restart probe cannot control a detached executor; use worker_crash_live_probe.py')
    proc=Path('/proc',str(pid));cmd=proc.joinpath('cmdline').read_bytes().split(b'\0')
    if proc.stat().st_uid!=os.getuid() or not any(b'rea_lab_worker.py' in v for v in cmd) or b'--config' not in cmd:
        raise ValueError('Refusing to control an unrelated process')
    supplied=Path(os.fsdecode(cmd[cmd.index(b'--config')+1]))
    if not supplied.is_absolute():supplied=Path(os.readlink(proc/'cwd'))/supplied
    if supplied.resolve()!=a.server_config.resolve():raise ValueError('Worker configuration/PID ownership mismatch')
    started=proc.joinpath('stat').read_text().rsplit(')',1)[1].split()[19]
    worker_db=Path(server_config['root'])/'worker.sqlite'
    config=dict(target=str(a.target.resolve()),client_profile=str(a.client_profile.resolve()),model=a.model,
        goal='Inspect the known Notepad function at 0x14000ad5c. First obtain official IDA pseudocode and independent '
             'Ghidra pseudocode for that SAME address, using ida_pseudocode and ghidra_decompile. '
             'For both operations set procedure exactly to "0x14000ad5c"; this hexadecimal address is already observed. '
             'Do not invent or concatenate operation names into a function symbol. '
             'Critic should assess entry-cross-reference gaps and naming discrepancies. Replan from Critic recommendations '
             'and acquire IDA entry xrefs if useful, then re-evaluate with citations. Do not repeat previous native analyses. '
             'Never execute the target or claim full functional equivalence.')
    config_path=a.work/'run.json';config_path.write_text(json.dumps(config,indent=2))
    processes=[];new_worker=None;report=dict(schema='rea.lab-native-live/1',worker_before=identity,target_executed=False,
        target_sha256_before=hashlib.sha256(a.target.read_bytes()).hexdigest())
    def client(label,resume=None,pause=False):
        command=[sys.executable,str(Path(__file__).with_name('lab_native_live_worker.py')),'--config',str(config_path),'--work',str(a.work)]
        if resume:command+=['--resume',resume]
        if pause:command+=['--pause-after-submit']
        with (a.work/(label+'.json')).open('w') as stdout,(a.work/(label+'.stderr')).open('w') as stderr:
            child=subprocess.Popen(command,stdout=stdout,stderr=stderr,env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1'))
        processes.append(child);return child
    try:
        child=client('initial',pause=True);until=time.monotonic()+600;native=[]
        while True:
            submitted=list(a.work.glob('submitted-*.json'))
            if len(submitted)>=2:
                operations=rows(worker_db,'lab_operations')
                current=[r for r in operations if r['id'] in {json.loads(p.read_text())['operation_id'] for p in submitted}]
                # Prove actual Ghidra/JVM descendant exists while its native operation is running.
                native=[]
                for native_pid,ticks in owned_children(pid).items():
                    try:
                        args=Path('/proc',str(native_pid),'cmdline').read_bytes().replace(b'\0',b' ').decode(errors='replace')
                        if 'ghidra.app.util.headless.AnalyzeHeadless' in args:native.append(dict(pid=native_pid,start_ticks=ticks,command=args))
                    except OSError:pass
                if len(current)==2 and any(r['state']=='running' for r in current) and native:break
            if child.poll() is not None:raise RuntimeError('REA exited before controlled cut; see initial.stderr')
            if time.monotonic()>until:raise TimeoutError('Two real native submissions/in-flight JVM not observed')
            time.sleep(.05)
        run=json.loads(submitted[0].read_text())['run_id'];client_db=a.work/'client.sqlite'
        before=rows(client_db,'evidence');before_tasks=rows(client_db,'durable_tasks')
        report.update(run_id=run,operation_ids=[r['id'] for r in current],native_inflight_at_cut=native,
            worker_operations_at_cut=current,client_tasks_at_cut=before_tasks)
        (a.work/'before-evidence.json').write_text(json.dumps(before,indent=2))
        child.kill();child.wait(timeout=10);report['rea_exit']=child.returncode
        until=time.monotonic()+1800
        while True:
            current=[r for r in rows(worker_db,'lab_operations') if r['id'] in report['operation_ids']]
            if len(current)==2 and all(r['state']=='completed' for r in current):break
            if any(r['state'] in ('unknown','failed','reconciliation_required') for r in current):raise RuntimeError('Native completion not confirmed')
            if time.monotonic()>until:raise TimeoutError('Worker native receipt deadline')
            time.sleep(.1)
        report['durable_before_worker_restart']=current
        (a.work/'worker-before-restart.json').write_text(json.dumps(current,indent=2))
        # Orderly restart only our local daemon, AFTER all real native results were persisted.
        if proc.joinpath('stat').read_text().rsplit(')',1)[1].split()[19]!=started:raise ValueError('Worker PID reused')
        os.kill(pid,signal.SIGTERM);until=time.monotonic()+30
        while proc.exists():
            if time.monotonic()>until:raise TimeoutError('Own Worker did not finish orderly shutdown')
            time.sleep(.05)
        with (a.work/'worker-restart.stdout').open('w') as stdout,(a.work/'worker-restart.stderr').open('w') as stderr:
            new_worker=subprocess.Popen([sys.executable,str(ROOT/'app/rea_lab_worker.py'),'serve','--config',str(a.server_config.resolve())],
                stdout=stdout,stderr=stderr,env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1'))
        until=time.monotonic()+15
        while True:
            try:after_identity=transport.call('capabilities',{});break
            except Exception:
                if new_worker.poll() is not None or time.monotonic()>until:raise RuntimeError('Own Worker restart failed')
                time.sleep(.1)
        assert after_identity['worker_id']==identity['worker_id'] and after_identity['manifest_sha256']==identity['manifest_sha256']
        report['worker_after_restart']=after_identity
        current_after=[r for r in rows(worker_db,'lab_operations') if r['id'] in report['operation_ids']]
        assert [(r['id'],r['receipt'],r['receipt_sha']) for r in current]==[(r['id'],r['receipt'],r['receipt_sha']) for r in current_after]
        attempts=[]
        for attempt in range(3):
            label='resumed' if attempt==0 else 'continued-'+str(attempt)
            resumed=client(label,resume=run);resumed.wait(timeout=1800)
            if resumed.returncode:raise RuntimeError('REA resume failed; see '+label+'.stderr')
            result=json.loads((a.work/(label+'.json')).read_text())
            attempts.append(dict(label=label,status=result['status'],durable_state=result.get('durable_state'),reason=result.get('reason')))
            if result.get('durable_state')=='completed':break
            # Bounded explicit controller continuation only for real retryable MODEL errors;
            # unknown native work is never repaired by a resubmit or state override.
            incomplete=[r for r in rows(client_db,'durable_tasks') if r['state'] in ('unknown','approval_required','failed')]
            if not incomplete or any(not r['id'].startswith(('decision/','stage-004/','stage-002/')) for r in incomplete):
                raise RuntimeError('Native or non-model reconciliation still unresolved')
        report['continuations']=attempts
        if result.get('durable_state')!='completed':raise RuntimeError('Bounded model continuation budget exhausted')
        report['analysis']=result
        after=rows(client_db,'evidence');byid={r['id']:r for r in after};assert all(byid[r['id']]==r for r in before)
        report['prior_evidence_unchanged']=True;report['client_tasks_after']=rows(client_db,'durable_tasks')
        op_before=rows(worker_db,'lab_operations');again=client('repeat',resume=run);again.wait(timeout=120)
        if again.returncode:raise RuntimeError('Repeated resume failed')
        report['repeat_resume']=dict(evidence_unchanged=after==rows(client_db,'evidence'),
            tasks_unchanged=report['client_tasks_after']==rows(client_db,'durable_tasks'),
            operations_unchanged=op_before==rows(worker_db,'lab_operations'))
        report['worker_operations_final']=rows(worker_db,'lab_operations')
        report['worker_events']=rows(worker_db,'lab_events')
        report['native_dispatches']=[e for e in report['worker_events'] if e['event']=='native_dispatch']
        report['imports']=rows(client_db,'durable_imports')
        report['target_sha256']=hashlib.sha256(a.target.read_bytes()).hexdigest()
        counts=Counter(e['operation'] for e in report['native_dispatches'])
        report['passed']=bool(result['status']=='partial' and result.get('critic_assessment')
            and set(counts)=={r['id'] for r in report['worker_operations_final']} and all(n==1 for n in counts.values())
            and report['target_sha256']==report['target_sha256_before']
            and all(v for v in report['repeat_resume'].values()) and len(report['imports'])>=2)
        if not report['passed']:raise RuntimeError('Live recovery proof incomplete; inspect records')
    except Exception as exc:report['error']=type(exc).__name__+': '+str(exc);report['passed']=False
    finally:
        for child in processes:
            if child.poll() is None:child.kill();child.wait(timeout=10)
        if new_worker is not None and new_worker.poll() is None:
            new_worker.terminate();new_worker.wait(timeout=120)
        (a.work/'report.json').write_text(json.dumps(report,indent=2))
        print(json.dumps({k:v for k,v in report.items() if k in ('passed','error','run_id','rea_exit','prior_evidence_unchanged','repeat_resume')},indent=2))
    return 0 if report['passed'] else 2


if __name__=='__main__':raise SystemExit(main())
