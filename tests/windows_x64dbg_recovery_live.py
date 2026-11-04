"""Opt-in native debugger/Control/Executor cuts on one isolated W5-A profile."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sys
import time

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
from rea_debug_analysis import DebugTools
from rea_durable_analysis import configuration_for,local_authority,registry_for
from rea_lab_client import LabTools
from rea_lab_registry import load_json
from rea_operations import Invocation, fingerprint
from rea_orchestrator import Context,EvidenceStore
from rea_run_coordinator import RunCoordinator
from rea_semantic import STATIC
from rea_task_store import RecoveryRequired
from rea_x64dbg import OPERATION
from windows_worker_live import ssh


def connect(profile):
    """Retry only pinned, read-only capabilities while SCM restores readiness."""
    deadline=time.monotonic()+45
    while True:
        try:
            return LabTools(profile)
        except (OSError,RecoveryRequired):
            if time.monotonic()>=deadline:
                raise
            time.sleep(.2)

WATCHER=r'''
import hashlib,json,sys,time
from pathlib import Path
p=json.loads(input());root=Path(p['profile']['root'])
assert hashlib.sha256((root/'manifest.json').read_bytes()).hexdigest()==p['profile']['manifest_sha256']
sys.path.insert(0,str(root/'runtime/app'))
from rea_lab_windows_service_install import OwnedServices
from rea_lab_registry import load_json
from rea_lab_protocol import LabTransport
from rea_lab_scm import SCM
from rea_lab_windows_process import birth
from rea_lab_windows_security import privilege
from rea_win32 import *
owned=OwnedServices(root)
assert owned.manifest['test_profile'] and owned.manifest['analysis_profile']=='x64dbg-owned-v1'
c=LabTransport(**load_json(root/'client/client.json',private=True))
deadline=time.monotonic()+40
scope=p['scope'];scenario=p['scenario'];ident=p['operation']
while time.monotonic()<deadline:
 d=c.call('diagnostics',scope)
 row=next((r for r in d['operations'] if r['status']['id']==ident),None)
 if row and any(e['event']==p.get('cut_event','x64dbg_breakpoint') for e in row['events']):
  assert row['status']['state']=='running'
  active_rejections={}
  for name,call_args in [('active_release',dict(scope,operation_id=ident,proof_sha256='0'*64)),('stale_fence',dict(scope,operation_id=ident,fence=scope['fence']-1))]:
   try:c.call('resource_release' if name=='active_release' else 'resource_inspect',call_args)
   except Exception as exc:active_rejections[name]=str(exc)
   else:raise AssertionError('Unsafe active/stale resource release admitted')
  processes={e['event']:e['payload']['identity'] for e in row['events'] if e['event'] in ('x64dbg_debugger_started','x64dbg_target_started')}
  if scenario in ('control','executor'):
   killed=owned.crash_for_test(scenario)
   if scenario=='control':
    old=killed['pid']
    with SCM() as scm:
     while time.monotonic()<deadline:
      state=scm.status(owned.names['control'])
      if state['state']==4 and state['pid']!=old:break
      time.sleep(.1)
     else:raise TimeoutError('Control did not recover')
  else:
   assert scenario=='debugger'
   identity=processes['x64dbg_debugger_started']
   with privilege('SeDebugPrivilege'):
    h=handle(OpenProcess(0x101001,False,identity['pid']))
    try:
     assert birth(h,identity['pid'])==identity
     assert identity['sid']==owned.manifest['roles']['executor']['sid']
     checked(api(K,'TerminateProcess',w.BOOL,[HANDLE,w.UINT])(h,91))
    finally:Close(h)
   killed=identity
  from rea_lab_platform import get_platform
  observed={}
  with privilege('SeDebugPrivilege'):
   for name,identity in processes.items():
    end=time.monotonic()+12
    while time.monotonic()<end:
     if get_platform().processes.exited(identity):break
     time.sleep(.1)
    observed[name]=dict(identity=identity,exited=get_platform().processes.exited(identity))
  print(json.dumps(dict(at_cut=row,killed=killed,processes_after=observed,active_rejections=active_rejections)));raise SystemExit()
 if row and row['status']['state'] not in ('accepted','running'):
  raise RuntimeError('Native debugger finished before the cut')
 time.sleep(.05)
raise TimeoutError('No debugger breakpoint in test window')
'''


def run(args):
    work=args.work
    work.mkdir(mode=0o700,parents=True,exist_ok=False)
    profile=load_json(args.profile,True)
    lab=LabTools(profile)
    tools=DebugTools(args.engine,lab)
    store=EvidenceStore(work/'proof.sqlite')
    registry=registry_for(tools)
    configuration=configuration_for(tools)
    coordinator=RunCoordinator(args.target,store,registry,local_authority(registry),
                               configuration=configuration,window_seconds=240)
    run=coordinator.run_id
    report=dict(scenario=args.scenario,run_id=run,status='failed')
    def execute(action,task):
        inv=Invocation('analysis.'+action,{})
        parent=coordinator.master.record('operator','validation',dict(scope='approved W5-A fixture',operation=action))
        inv=Invocation('analysis.'+action,{},evidence_refs=(parent,))
        def handler(ctx,_):
            if action==STATIC:
                value=tools.execute(ctx,{'operation':action})
                return tools.record_result(ctx,{'operation':action},value,parent,())
            return lab.record_result(ctx,{'operation':action},lab.execute(ctx,{'operation':action}),parent,())
        return coordinator.execute(task,inv,handler=handler)
    try:
        # Invoke the real engines. The source checks are never substituted by
        # stored observations from another run.
        if args.scenario=='control':
            report['static']=execute(STATIC,'static')
            report['frida']=execute('frida_attach_trace','frida')
        parent=coordinator.master.record('operator','validation',dict(scope='owned debugger launch'))
        inv=Invocation('analysis.'+OPERATION,{},evidence_refs=(parent,))
        lab.bind(coordinator.master)
        document=lab.document(coordinator.master,'debug',inv)
        report['operation_id']=document['operation_id']
        with ThreadPoolExecutor(max_workers=1) as pool:
            future=pool.submit(ssh,lab.transport.registry,args.python,WATCHER,
                dict(profile=profile,scope=lab.bound,operation=document['operation_id'],scenario=args.scenario,cut_event='x64dbg_read_hit_ready' if args.read_hit else 'x64dbg_trace_active' if OPERATION=='x64dbg_behavior_trace' else 'x64dbg_breakpoint'),75)
            try:
                coordinator.execute('debug',inv,handler=lambda ctx,_:lab.record_result(ctx,dict(operation=OPERATION),
                    lab.execute(ctx,dict(operation=OPERATION)),parent,()))
            except RecoveryRequired as exc:
                report['interrupted']=str(exc)
            rc,out,err=future.result()
            if rc:raise RuntimeError(err.decode(errors='replace'))
            report['cut']=json.loads(out)
        coordinator.close()
        lab.close()
        tools=DebugTools(args.engine,connect(profile))
        lab=tools.lab
        registry=registry_for(tools)
        coordinator=RunCoordinator(args.target,store,registry,local_authority(registry),configuration=configuration,
                                   run_id=run,window_seconds=180)
        try:
            result=coordinator.execute('debug',inv)
        except RecoveryRequired as exc:
            report['resume_error']=str(exc)
        if args.scenario=='control':
            assert 'resume_error' not in report
            report['result']=result
            if OPERATION=='x64dbg_behavior_trace':
                from rea_debug_behavior import collect
            else:
                from rea_debug_analysis import collect
            from types import SimpleNamespace
            report['correlation_ref']=collect(SimpleNamespace(master=coordinator.master,coordinator=coordinator))
            assert report['correlation_ref'] is not None
        else:
            assert 'resume_error' in report
            assert all(p['exited'] for p in report['cut']['processes_after'].values())
        lab.bind(coordinator.master)
        rows=lab._call('diagnostics')['operations']
        debug=[r for r in rows if r['status']['id']==document['operation_id']]
        row,=debug
        assert sum(e['event']=='native_dispatch' for e in row['events'])==1
        assert sum(e['event']=='x64dbg_debugger_started' for e in row['events'])==1
        assert sum(e['event']=='x64dbg_target_started' for e in row['events'])==1
        report['native']=row
        state=coordinator.journal.tasks(run)['debug']
        if args.scenario=='control':
            assert row['status']['state']=='completed' and state['state']=='completed'
            assert row['status']['session']==report['cut']['at_cut']['status']['session']
            assert state['attempts']==1
            before=store.db.execute('SELECT COUNT(*) FROM durable_imports WHERE run=? AND task=?',(run,'debug')).fetchone()[0]
            assert before==1
            assert coordinator.execute('debug',inv)==result
            assert lab._call('fetch',operation_id=document['operation_id'])['receipt_sha256']==row['status']['receipt_sha']
            report['dispatches']=1
        else:
            assert row['status']['state']=='unknown' and row['status']['receipt_sha'] is None
            assert state['state'] in ('unknown','approval_required')
        report['durable_task']={k:state[k] for k in ('id','state','attempts','receipt')}

        if args.reconcile:
            assert args.scenario in ('debugger','executor') and row['status']['state']=='unknown'
            replacement=lab.document(coordinator.master,'debug/replacement',Invocation('analysis.'+OPERATION,{}))
            try:lab._call('submit',document=replacement)
            except RecoveryRequired as exc:report['initial_new_admission_rejected']=str(exc)
            else:raise AssertionError('Unknown reservation allowed new native admission')
            inspected=lab._call('resource_inspect',operation_id=document['operation_id'])
            proof=inspected['proof_sha256']
            try:lab._call('resource_reconcile',operation_id=document['operation_id'],proof_sha256='0'*64)
            except RecoveryRequired as exc:report['wrong_release_rejected']=str(exc)
            else:raise AssertionError('Wrong resource proof accepted')
            reconciled=lab._call('resource_reconcile',operation_id=document['operation_id'],proof_sha256=proof)
            released=lab._call('resource_release',operation_id=document['operation_id'],proof_sha256=proof)
            assert released['phase']=='released'
            assert lab._call('resource_release',operation_id=document['operation_id'],proof_sha256=proof)==released
            assert lab._call('submit',document=document)['state']=='unknown'
            mirrored=lab.reconcile_resources(coordinator.master,'debug')
            assert mirrored['release']==released
            replacement_result=coordinator.execute('debug/replacement',Invocation('analysis.'+OPERATION,{}),
                handler=lambda ctx,_:lab.record_result(ctx,dict(operation=OPERATION),lab.execute(ctx,dict(operation=OPERATION)),parent,()))
            packet=lab._call('fetch',operation_id=replacement['operation_id'])
            lab.validate_packet(replacement,packet)
            assert coordinator.journal.tasks(run)['debug']['state'] in ('unknown','approval_required')
            assert coordinator.journal.tasks(run)['debug/replacement']['state']=='completed'
            after=lab._call('diagnostics')
            old,new=([r for r in after['operations'] if r['status']['id']==d['operation_id']][0] for d in (document,replacement))
            assert old['status']['state']=='unknown' and old['status']['receipt_sha'] is None
            assert sum(e['event']=='native_dispatch' for e in old['events'])==1
            assert new['status']['state']=='completed' and sum(e['event']=='native_dispatch' for e in new['events'])==1
            assert new['observations'][0]['payload']['result']['target']['identity']!=report['cut']['processes_after']['x64dbg_target_started']['identity']
            report['resource_recovery']=dict(local_mirror=mirrored,replacement_result=replacement_result,inspected=inspected,reconciled=reconciled,released=released,replacement_document=replacement,replacement_packet=packet,after=after)

        coordinator.close(completed=args.scenario=='control')
        report['evidence']=store.read(run,coordinator.master.digest)
        report['status']='passed'
    finally:
        coordinator.close()
        tools.close()
        store.close()
        (work/'report.json').write_text(json.dumps(report,indent=2)+'\n')
    repeat_completed(args, report)
    print(json.dumps({k:report[k] for k in ('status','scenario','run_id')}))


def repeat_completed(args, report):
    if args.repeat_resumes:
        if args.scenario!='control' or report['status']!='passed':
            raise ValueError('Repeated resume requires a completed Control proof')
        work,run=args.work,report['run_id']
        profile=load_json(args.profile,True)
        from hybrid_resume_proof import snapshot
        before=snapshot(work/'proof.sqlite',run)
        checks=[]
        for _ in range(args.repeat_resumes):
            tools=DebugTools(args.engine,connect(profile))
            store=EvidenceStore(work/'proof.sqlite')
            registry=registry_for(tools)
            coordinator=RunCoordinator(args.target,store,registry,local_authority(registry),
                configuration=configuration_for(tools),run_id=run,window_seconds=90)
            try:
                assert coordinator.was_completed
                row=coordinator.journal.tasks(run)['debug']['spec']['invocation']
                invocation=Invocation(row['operation'],row['parameters'],row['machine'],
                                      row['idempotency_key'],tuple(row['evidence_refs']))
                coordinator.execute('debug',invocation)
                tools.lab.bind(coordinator.master)
                native,=[r for r in tools.lab._call('diagnostics')['operations']
                         if r['status']['id']==report['operation_id']]
                assert native==report['native']
                checks.append(fingerprint(native))
            finally:
                coordinator.close(completed=True);tools.close();store.close()
            assert snapshot(work/'proof.sqlite',run)==before
        (work/'repeats.json').write_text(json.dumps(dict(status='passed',run_id=run,
            repeated_resumes=args.repeat_resumes,sqlite_before=before,
            sqlite_after=snapshot(work/'proof.sqlite',run),native_checks=checks),indent=2)+'\n')


def resume_cut(args):
    report=json.loads((args.work/'report.json').read_text())
    if report['scenario'] not in ('executor','debugger') or 'cut' not in report:
        raise ValueError('A real, interrupted cut observation is required')
    profile=load_json(args.profile,True)
    lab=connect(profile)
    tools=DebugTools(args.engine,lab)
    store=EvidenceStore(args.work/'proof.sqlite')
    registry=registry_for(tools)
    coordinator=RunCoordinator(args.target,store,registry,local_authority(registry),
        configuration=configuration_for(tools),run_id=report['run_id'],window_seconds=90)
    try:
        before=coordinator.journal.tasks(coordinator.run_id)['debug']
        value=before['spec']['invocation']
        invocation=Invocation(value['operation'],value['parameters'],value['machine'],
                              value['idempotency_key'],tuple(value['evidence_refs']))
        try:coordinator.execute('debug',invocation)
        except RecoveryRequired as exc:report['resume_error']=str(exc)
        else:raise AssertionError('Uncertain native mutation resumed without a receipt')
        lab.bind(coordinator.master)
        row,=[r for r in lab._call('diagnostics')['operations'] if r['status']['id']==report['operation_id']]
        assert row['status']['state']=='unknown' and row['status']['receipt_sha'] is None
        for name in ('native_dispatch','x64dbg_debugger_started','x64dbg_target_started'):
            assert sum(e['event']==name for e in row['events'])==1
        assert all(p['exited'] for p in report['cut']['processes_after'].values())
        assert before['attempts']==1 and before['state'] in ('unknown','approval_required')
        assert store.db.execute('SELECT COUNT(*) FROM durable_imports WHERE run=?',
                                (coordinator.run_id,)).fetchone()[0]==0
        report.update(status='passed',native=row,durable_task={k:before[k] for k in ('id','state','attempts','receipt')},
                      reconciliation='Same run queried after pinned read-only readiness; no native resubmission')
        (args.work/'reconciled.json').write_text(json.dumps(report,indent=2)+'\n')
    finally:
        coordinator.close();tools.close();store.close()
    print(json.dumps(dict(status='passed',run_id=report['run_id'],scenario=report['scenario'])))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--profile',type=Path,required=True)
    p.add_argument('--target',type=Path,required=True)
    p.add_argument('--engine',required=True)
    p.add_argument('--python',required=True)
    p.add_argument('--work',type=Path,required=True)
    p.add_argument('--read-hit',action='store_true',help='Cut only after a genuine read/write hardware hit')
    p.add_argument('--reconcile',action='store_true',help='Prove same-Worker admission after separately attested resource release')
    p.add_argument('--resume-observation',action='store_true')
    p.add_argument('--repeat-resumes',type=int,choices=(0,2),default=0)
    p.add_argument('--repeat-only',action='store_true')
    p.add_argument('scenario',choices=('control','executor','debugger'))
    args=p.parse_args()
    import hashlib
    from rea_x64dbg_advanced import SHA256 as ADVANCED_SHA256
    if hashlib.sha256(args.target.read_bytes()).hexdigest()==ADVANCED_SHA256:
        from rea_x64dbg_advanced import OPERATION
        from rea_debug_behavior import BehaviorTools as DebugTools
    if args.repeat_only:
        repeat_completed(args,json.loads((args.work/'report.json').read_text()))
    elif args.resume_observation:
        resume_cut(args)
    else:
        run(args)
