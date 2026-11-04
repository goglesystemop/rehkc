"""Four independent v5 native runs via the EXISTING foreground Lab Worker.

This fixed operator-only acceptance registry is not exposed to agents. It is
not an SCM deployment test; production v4 SCM recovery is tested separately.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import time
import uuid
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app')]
from rea_lab_platform import get_platform
from rea_lab_store import LabStore
from rea_lab_worker import LabService,operation_id
from rea_lab_windows_debugger import DebugLog,path_hash,read_output
from rea_lab_windows_debug_registers import snapshot,cell_value
from rea_operations import Operation,OperationRegistry,fingerprint
from rea_model_adapter import object_schema
from rea_run_coordinator import code_identity
from rea_x64dbg_trace import PEImage,parse_trace,hardware_slot,verify_watchpoint_context

SHA='93ed860e54171631da1285ff730dea22cb5064c4b0c1eb78423a4ae497cdf14c'
MODES=('write','read','trace','collision')


def perform(ctx,params,backend,config,root):
    mode=params['mode'];owner=backend.processes;store=backend.lifecycle.store
    operation=ctx.operation_identity['operation_id'];work=backend.storage.private_directory(root/operation)
    path=ctx.path;image=PEImage(path.read_bytes());runtime=Path(config['runtime'])
    for name,sha in config['files'].items():
        if hashlib.sha256((runtime/name).read_bytes()).hexdigest()!=sha:raise ValueError('Official runtime pin differs')
    system=Path(os.environ['SystemRoot']);env={k:str(work) for k in ('APPDATA','LOCALAPPDATA','USERPROFILE','TEMP','TMP')}
    env.update(SystemRoot=str(system),WINDIR=str(system),PATH=str(system/'System32'))
    import subprocess
    children=[];log=None;events=[];value={}
    def audit(name,payload):store.event(operation,name,payload);events.append(dict(event=name,payload=payload))
    def start(argv,label,stderr=subprocess.DEVNULL):
        child=owner.spawn(argv,cwd=work,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=stderr,max_processes=1,cpu_seconds=15,memory_bytes=512*1024**2,job_name='Local\\REA-debug-'+uuid.uuid4().hex)
        children.append(child);owner.require_owned(child);audit(label,dict(identity=child.identity,job_id=child.job_id,job_name=child.job_name));return child
    def bp(rva):
        log.send('bpx '+format(base+rva,'x'));log.wait(r'Breakpoint at 0*'+format(base+rva,'x')+' set!')
    def pause(rva):log.wait(r'INT3 breakpoint at (?:.*\(0*'+format(base+rva,'x')+r'\)|input\.0*'+format(base+rva,'x')+r')!')
    def step(count=1):
        log.send('sti .'+str(count));log.wait(r'\[STATE\] paused');return log.values('REA_STEP',('rip','tid()'))
    try:
        target=start([str(path)],'target_started');debugger=start([str(runtime/'headless.exe'),'-userdir',str(work)],'debugger_started',subprocess.STDOUT)
        log=DebugLog(debugger,ctx.check,time.monotonic()+60);log.wait(r'\[headless\] entering command loop\.\.\.')
        log.send('attach '+format(target.pid,'x'));log.wait('Attached to process!')
        base,=log.values('REA_BASE',('mod.main()',));entry=0x1000 if mode in ('write','trace') else 0x100b if mode=='read' else 0x100c
        bp(entry);target.stdin.write(b'P');pause(entry);log.send('switchthread '+format(target.initial_thread_id,'x'))
        ip,tid,ret=log.values('REA_PAUSED',('rip','tid()','[rsp]'))
        if ip!=base+entry or tid!=target.initial_thread_id:raise ValueError('Pause outside owned creation thread')
        log.send('bpc '+format(base+entry,'x'));log.values('REA_BP_CLEARED',('rip',))
        if mode=='read':
            ip,tid=step()
            if ip!=base+0x100c or tid!=target.initial_thread_id:raise ValueError('NOP settle did not reach memory load')
        value=dict(mode=mode,target_sha256=SHA,debugger_sha256=config['files']['headless.exe'],
            target=dict(identity=target.identity,job_id=target.job_id),debugger=dict(identity=debugger.identity,job_id=debugger.job_id),module=dict(base=base,cell_rva=0x2000),events=events)
        if mode=='trace':
            tracefile=work/'execution.trace64';log.send('StartRunTrace "'+str(tracefile)+'"');log.wait(r'Started trace recording to file: .*')
            ip,tid=step(5)
            if ip!=ret:raise ValueError('Trace did not return to verified caller')
            log.send('StopRunTrace');log.wait('Trace recording stopped.')
            raw=tracefile.read_bytes();trace=parse_trace(raw,base,image,maximum=8)
            if [r['rva'] for r in trace['instructions']]!=[0x1000,0x1001,0x100b,0x100c,0x1012]:raise ValueError('Independent trace order differs')
            with store.artifact_lock:trace['artifact']=store.artifacts.put(io.BytesIO(raw))
            value.update(status='trace_observed',trace=trace,hardware_hit_claimed=False)
            log.send('run');log.wait(r'\[STATE\] running');answer=read_output(target,log)
        else:
            kind='w' if mode=='write' else 'r';before=cell_value(owner,target,base,base+0x2000)
            if before['value']!=(0 if mode=='write' else 0x12345678):raise ValueError('Cell was not initialized at expected boundary')
            log.send('bphws '+format(base+0x2000,'x')+', '+kind+', 4');log.wait(r'Hardware breakpoint at 0*'+format(base+0x2000,'x')+' set!')
            armed=snapshot(log,owner,target,base+entry if mode!='read' else base+0x100c);slot=hardware_slot(armed['windows'],base+0x2000,4,kind)
            if mode=='read' and armed['windows']['eflags']&0x100:raise ValueError('Pending software restore at read arm')
            value.update(memory_before=before,context_before=armed,slot=slot,kind='write' if kind=='w' else 'readwrite')
            log.send('run')
            try:
                message=log.wait(r'Hardware breakpoint \(dword, '+('write' if kind=='w' else 'read/write')+r'\) at .*\(0*'+format(base+0x2000,'x')+r'\)!').group(0)
            except TimeoutError:
                if mode!='collision':raise
                answer=read_output(target,log)
                value.update(status='not_observed',hits=0,completed_call_result=answer,hardware_hit_claimed=False)
                log.send('bphwc '+format(base+0x2000,'x'));log.wait('Hardware breakpoint deleted!')
            else:
                expected_pause=base+(0x100b if mode=='write' else 0x1012)
                hit=snapshot(log,owner,target,expected_pause);after=cell_value(owner,target,base,base+0x2000)
                code,address,chance=log.values('REA_EXCEPTION',('ex.code()','ex.addr()','ex.firstchance()'))
                if code!=0x80000004 or address!=expected_pause or chance!=1 or after['value']!=0x12345678:raise ValueError('No matching genuine memory hardware event')
                if mode!='write' and hit['windows']['rax']!=0x12345678:raise ValueError('Memory load did not reach EAX')
                value.update(status='hardware_hit',hits=1,message=message,context_after=hit,memory_after=after,
                    instruction_rva=0x1001 if mode=='write' else 0x100c,paused_rva=expected_pause-base,
                    exception=dict(code=code,address=address,first_chance=chance),hardware_hit_claimed=True)
                log.send('bphwc '+format(base+0x2000,'x'));log.wait('Hardware breakpoint deleted!')
                value.update(address=base+0x2000,bytes=4,thread_id=target.initial_thread_id,
                    before=before['value'],after=after['value'],instruction_bytes=image.read(0x1001 if mode=='write' else 0x100c,10 if mode=='write' else 6,True).hex())
                value['context_cleared']=snapshot(log,owner,target,expected_pause)
                if value['context_cleared']['windows']['dr7']&0xff:raise ValueError('Uncleared hardware slot')
                verify_watchpoint_context(value,base,target.identity)
                log.send('run');log.wait(r'\[STATE\] running');answer=read_output(target,log)
        if answer!=0x12345678:raise ValueError('Independent constant oracle disagrees')
        value['oracle_result']=answer
        target.stdin.write(b'Q');log.wait(r'Process stopped with exit code 0x0 \(0\)');target_exit=target.wait(timeout=3)
        log.wait('Debugging stopped!');log.send('exit');debugger_exit=debugger.wait(timeout=5);log.thread.join(2)
        value['cleanup']=dict(target_exit=target_exit,debugger_exit=debugger_exit,target_exited=owner.exited(target.identity),debugger_exited=owner.exited(debugger.identity))
        if target_exit or debugger_exit or not all(value['cleanup'][k] for k in ('target_exited','debugger_exited')):raise ValueError('Unconfirmed cleanup')
        ctx.publish('x64dbg_comparison_observation',value)
        return value
    except Exception:
        if log:audit('failure_log',dict(lines=log.observed[-130:]))
        raise
    finally:
        for child in reversed(children):
            try:
                if child.poll() is None:child.terminate()
                child.wait(timeout=5)
            finally:child.close()


def run(args):
    backend=get_platform();storage=backend.storage;config=json.loads(args.config.read_text())
    if hashlib.sha256((ROOT/'input.exe').read_bytes()).hexdigest()!=SHA:raise ValueError('Reviewed v5 fixture required')
    store=LabStore(args.work/'state',platform=backend);backend.lifecycle.store=store
    key=args.work/'operator.key'
    with os.fdopen(storage.open_file(key,os.O_CREAT|os.O_EXCL|os.O_WRONLY),'w') as f:f.write(uuid.uuid4().hex*2)
    registry=OperationRegistry();op='analysis.x64dbg_watchpoint_comparison'
    registry.register(Operation(op,'1',object_schema({'mode':{'type':'string','enum':list(MODES)}}),lambda ctx,p:perform(ctx,p,backend,config,args.work/'native'),
        privilege='instrument_owned_process',effect='instrumentation',resource='owned-x64dbg',discover=lambda m,i:dict(ready=m.digest==SHA)))
    service=LabService(store,registry,{SHA:ROOT/'input.exe'},{'operator':dict(token_file=str(key),realm='test',targets=[SHA],operations=[op],privileges=['user','instrument_owned_process'],diagnostics=True)},workers=1,execution_identity=dict(mode='isolated-foreground-test',process=backend.processes.identity(),code_identity=code_identity()))
    run_id=uuid.uuid4().hex;holder=uuid.uuid4().hex*2;fence=service.command('operator','claim',dict(run=run_id,holder=holder,target=SHA))['fence']
    scope=dict(run=run_id,holder=holder,fence=fence);params=dict(mode=config['mode'])
    doc=dict(operation_id=operation_id(store.worker_id,run_id,'comparison',op,SHA,params),run_id=run_id,task_id='comparison',operation=op,parameters=params,target_sha256=SHA,machine_id=store.machine_id,manifest_sha256=service.manifest)
    report=dict(production_service_test=False,foreground_native_worker=True,mode=config['mode'],document=doc)
    try:
        service.command('operator','submit',dict(scope,document=doc));deadline=time.monotonic()+85
        while time.monotonic()<deadline:
            service.command('operator','renew',scope)
            status=service.command('operator','status',dict(scope,operation_id=doc['operation_id']))
            if status['state'] not in ('accepted','running'):break
            time.sleep(.05)
        else:raise TimeoutError('Comparison worker deadline')
        report['native_status']=status
        if status['state']=='completed':
            packet=service.command('operator','fetch',dict(scope,operation_id=doc['operation_id']))
            if fingerprint(packet['receipt'])!=packet['receipt_sha256'] or fingerprint(packet['body'])!=packet['receipt']['artifact']['sha256']:raise ValueError('Native receipt integrity differs')
            report.update(status='passed',packet=packet)
        else:report.update(status='failed',error=status['error'])
        report['diagnostics']=service.command('operator','diagnostics',scope)
    finally:
        service.close();store.close();(args.work/'report.json').write_text(json.dumps(report,indent=2))
    return 0


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--config',type=Path,required=True);p.add_argument('--work',type=Path,required=True)
    a=p.parse_args()
    if a.work.exists():raise ValueError('Fresh private comparison directory required')
    get_platform().storage.private_directory(a.work)
    raise SystemExit(run(a))
