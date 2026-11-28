"""Opt-in REAL model/IDA/Ghidra Worker-control SIGKILL proof. No target execution.

Owns newly launched gateway(s) only. The independent product executor survives.
Does not kill the executor, shared MCP/SSH/model server or native Ghidra processes.
"""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(Path(__file__).parent)]
from rea_lab_execution import PosixExecutionHost,process_identity
from rea_lab_protocol import LabTransport
from rea_mcp import owned_children
from lab_native_live_probe import rows
from ida_live_probe import xref_replanning_proof


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--work',type=Path,required=True)
    p.add_argument('--server-config',type=Path,required=True);p.add_argument('--client-profile',type=Path,required=True)
    p.add_argument('--target',type=Path,required=True);p.add_argument('--model',default='rea-worker-crash')
    a=p.parse_args();a.work=a.work.resolve();a.work.mkdir(mode=0o700,parents=True,exist_ok=False)
    host=PosixExecutionHost(a.server_config)
    if not host.config['endpoint'].startswith('unix:'):raise ValueError('Only a private new local profile is controlled')
    worker_db=host.root/'worker.sqlite'
    if rows(worker_db,'lab_operations'):raise ValueError('Live probe requires new empty operation history; never reset a previous run')
    transport=LabTransport(**json.loads(a.client_profile.read_text()));controls=[];clients=[];cuts=[]
    config=dict(target=str(a.target.resolve()),client_profile=str(a.client_profile.resolve()),model=a.model,
        goal='Inspect the known Notepad function at 0x14000ad5c. First obtain official IDA pseudocode and independent '
             'Ghidra pseudocode for that SAME address, using ida_pseudocode and ghidra_decompile. '
             'For both operations set procedure exactly to "0x14000ad5c"; this hexadecimal address is already observed. '
             'Do not invent or concatenate operation names into a function symbol. '
             'Critic should assess entry-cross-reference gaps and naming discrepancies. Replan from Critic recommendations '
             'and acquire IDA entry xrefs if useful, then re-evaluate with citations. Do not repeat previous native analyses. '
             'Never execute the target or claim full functional equivalence.')
    config_path=a.work/'run.json';config_path.write_text(json.dumps(config,indent=2))
    report=dict(schema='rea.worker-crash-live/1',target_executed=False,target_sha256=hashlib.sha256(a.target.read_bytes()).hexdigest())
    def wait(fn,timeout):
        until=time.monotonic()+timeout
        while True:
            value=fn()
            if value:return value
            if time.monotonic()>until:raise TimeoutError('Live condition deadline')
            time.sleep(.05)
    def control():
        with (a.work/('control-'+str(len(controls))+'.log')).open('w') as output:
            c=subprocess.Popen([sys.executable,str(ROOT/'app/rea_lab_worker.py'),'serve','--config',str(a.server_config.resolve())],
                stdout=output,stderr=output,env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1'))
        controls.append((c,process_identity(c.pid)))
        def ready():
            if c.poll() is not None:raise RuntimeError('Own control exited; inspect control log')
            try:return transport.call('capabilities',{},timeout=2)
            except (ConnectionRefusedError,FileNotFoundError):return None
        return wait(ready,30)
    def cut(label):
        c,identity=controls[-1]
        if c.poll() is not None or process_identity(c.pid)!=identity:raise ValueError('Control ownership changed; refuse SIGKILL')
        c.kill();c.wait(timeout=10);cuts.append(dict(label=label,process=identity,exit=c.returncode))
    def client(label,resume=None):
        command=[sys.executable,str(Path(__file__).with_name('lab_native_live_worker.py')),'--config',str(config_path),'--work',str(a.work)]
        if resume:command+=['--resume',resume]
        with (a.work/(label+'.json')).open('w') as out,(a.work/(label+'.stderr')).open('w') as err:
            c=subprocess.Popen(command,stdout=out,stderr=err,env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1'))
        clients.append(c);return c
    try:
        first=control();report['executor_before']=first
        c=client('initial');client_db=a.work/'client.sqlite'
        def inflight():
            if c.poll() is not None:raise RuntimeError('REA ended before native in-flight cut')
            operations=rows(worker_db,'lab_operations')
            if len(operations)<2 or not any(r['state']=='running' for r in operations):return None
            native=[]
            for pid,ticks in owned_children(first['runtime']['pid']).items():
                try:cmd=Path('/proc',str(pid),'cmdline').read_bytes()
                except FileNotFoundError:continue
                if b'ghidra.app.util.headless.AnalyzeHeadless' in cmd:
                    native.append(dict(pid=pid,start_ticks=ticks,command_sha256=hashlib.sha256(cmd).hexdigest()))
            return dict(operations=operations,native=native) if native else None
        active=wait(inflight,600);report['at_inflight_cut']=active
        run=active['operations'][0]['run'];report['run_id']=run
        before=rows(client_db,'evidence');report['evidence_before']=before
        cut('native-inflight');c.wait(timeout=180)
        if c.returncode:raise RuntimeError('REA failed to pause after transport loss; inspect initial.stderr')
        initial=json.loads((a.work/'initial.json').read_text());report['initial']=initial
        if initial['status']!='paused':raise RuntimeError('REA did not report safe pause after control loss')
        resumed_control=control();report['executor_after_inflight_control_restart']=resumed_control
        assert first['execution']==resumed_control['execution']
        report['operations_after_control_restart']=rows(worker_db,'lab_operations')
        def completed():
            operations=rows(worker_db,'lab_operations')
            if any(r['state'] in ('failed','unknown','reconciliation_required') for r in operations):
                raise RuntimeError('Native outcome not confirmed; no replay attempted')
            return operations if len(operations)==2 and all(r['state']=='completed' for r in operations) else None
        receipts=wait(completed,1800);report['completed_before_resume']=receipts
        cut('durable-before-client-import');again=control();report['executor_after_second_control_restart']=again
        assert again['execution']==first['execution']
        assert [(r['id'],r['receipt_sha']) for r in receipts]==[(r['id'],r['receipt_sha']) for r in rows(worker_db,'lab_operations')]
        continuations=[]
        for n in range(3):
            label='resumed' if n==0 else 'continued-'+str(n)
            c=client(label,run);c.wait(timeout=1800)
            if c.returncode:raise RuntimeError('REA resume failed; inspect '+label+'.stderr')
            result=json.loads((a.work/(label+'.json')).read_text())
            continuations.append(dict(label=label,status=result['status'],durable_state=result.get('durable_state'),reason=result.get('reason')))
            if result.get('durable_state')=='completed':break
            incomplete=[r for r in rows(client_db,'durable_tasks') if r['state'] in ('unknown','approval_required','failed')]
            if not incomplete or any(not r['id'].startswith(('decision/','stage-004/','stage-002/')) for r in incomplete):
                raise RuntimeError('Non-model reconciliation unresolved; refusing repeated resume')
        report.update(analysis=result,continuations=continuations)
        if result.get('durable_state')!='completed':raise RuntimeError('Bounded model continuation exhausted')
        after=rows(client_db,'evidence');byid={r['id']:r for r in after}
        report['prior_evidence_unchanged']=all(byid[r['id']]==r for r in before)
        tasks=rows(client_db,'durable_tasks');operations=rows(worker_db,'lab_operations')
        c=client('repeat',run);c.wait(timeout=120)
        if c.returncode:raise RuntimeError('Completed-run repeat failed')
        report['repeat']=dict(evidence_unchanged=after==rows(client_db,'evidence'),tasks_unchanged=tasks==rows(client_db,'durable_tasks'),
            operations_unchanged=operations==rows(worker_db,'lab_operations'))
        report.update(worker_operations=operations,worker_events=rows(worker_db,'lab_events'),imports=rows(client_db,'durable_imports'),
            tasks=tasks,xref_proof=xref_replanning_proof(result))
        dispatch=Counter(e['operation'] for e in report['worker_events'] if e['event']=='native_dispatch')
        report['native_dispatches']=dict(dispatch)
        native_results={e['id'] for e in result['evidence'] if e['kind']=='tool_result' and
            e['payload']['action']['operation'] in ('ida_pseudocode','ghidra_decompile')}
        roles={e['agent'] for e in result['evidence'] if e['kind']=='agent_decision' and e['agent'] in ('planner','critic','analyst-review')
               and native_results.intersection(e['payload']['decision']['evidence_refs'])}
        report['roles_citing_native_results']=sorted(roles)
        report['passed']=bool(report['prior_evidence_unchanged'] and all(report['repeat'].values()) and len(dispatch)>=2
            and all(v==1 for v in dispatch.values()) and set(dispatch)=={r['id'] for r in operations}
            and {'critic','analyst-review'}<=roles and result.get('critic_assessment')
            and hashlib.sha256(a.target.read_bytes()).hexdigest()==report['target_sha256'])
    except Exception as exc:report.update(passed=False,error=type(exc).__name__+': '+str(exc))
    finally:
        report['cuts']=cuts
        for c in clients:
            if c.poll() is None:c.kill();c.wait(timeout=10)
        for c,_ in controls:
            if c.poll() is None:c.terminate();c.wait(timeout=15)
        # Normal drain only of this newly created executor; no native/shared service SIGKILL.
        try:host.stop_owned(timeout=120);report['own_executor_drained']=True
        except (FileNotFoundError,ConnectionRefusedError):report['own_executor_drained']=False
        except Exception as exc:report['cleanup_error']=str(exc);report['passed']=False
        (a.work/'report.json').write_text(json.dumps(report,indent=2))
        print(json.dumps({k:report[k] for k in ('run_id','passed','error','repeat','roles_citing_native_results') if k in report},indent=2))
    return 0 if report['passed'] else 2


if __name__=='__main__':raise SystemExit(main())
