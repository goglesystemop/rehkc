"""Fixed operator diagnostic, not an agent endpoint or production success test.

Reuse the real owned adapter; additionally read the paused creation thread's
Windows CONTEXT. No SetThreadContext, external PID, shell or arbitrary code.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
import time
import traceback
import uuid
from types import SimpleNamespace
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'app')]
from rea_lab_platform import get_platform
from rea_lab_store import LabStore
from rea_operations import fingerprint
from rea_win32 import *
from rea_x64dbg_advanced import SHA256
from rea_lab_windows_debugger import DebugLog
import rea_lab_windows_debug_trace as native

OpenThread=api(K,'OpenThread',HANDLE,[DWORD,w.BOOL,DWORD])
ThreadProcess=api(K,'GetProcessIdOfThread',DWORD,[HANDLE])
GetContext=api(K,'GetThreadContext',w.BOOL,[HANDLE,P])
ThreadTimes=api(K,'GetThreadTimes',w.BOOL,[HANDLE,P,P,P,P])


def context(owner,target):
    owner.require_owned(target)
    thread=handle(OpenThread(0x48,False,target.initial_thread_id))
    try:
        if ThreadProcess(thread)!=target.pid:raise ValueError('Creation TID no longer belongs to owned target')
        created=FILETIME();exit=FILETIME();kernel=FILETIME();user=FILETIME()
        checked(ThreadTimes(thread,c.byref(created),c.byref(exit),c.byref(kernel),c.byref(user)))
        raw=c.create_string_buffer(1232+15);address=(c.addressof(raw)+15)&~15
        c.c_uint32.from_address(address+48).value=0x100013
        checked(GetContext(thread,address))
        fields={name:c.c_uint64.from_address(address+offset).value for name,offset in
            [('dr0',72),('dr1',80),('dr2',88),('dr3',96),('dr6',104),('dr7',112),('rax',120),('rip',248)]}
        return dict(fields,eflags=c.c_uint32.from_address(address+68).value,tid=target.initial_thread_id,pid=target.pid,
            thread_created_filetime=(created.high<<32)|created.low,target=target.identity,source='GetThreadContext paused owned creation thread')
    finally:Close(thread)


def run(args):
    config=json.loads(args.config.read_text())
    backend=get_platform();storage=backend.storage;owner=backend.processes
    if hashlib.sha256((ROOT/'input.exe').read_bytes()).hexdigest()!=SHA256:raise ValueError('Pinned v4 required')
    runtime=Path(config['runtime'])
    for name,sha in config['files'].items():
        if hashlib.sha256((runtime/name).read_bytes()).hexdigest()!=sha:raise ValueError('Runtime pin differs')
    store=LabStore(args.work/'state',platform=backend);backend.lifecycle.store=store
    snapshots=[];operation=uuid.uuid4().hex*2
    class InstrumentedLog(DebugLog):
        def wait(self,pattern):
            result=super().wait(pattern)
            if pattern.startswith('Hardware breakpoint') and (' set!' in pattern or 'write' in pattern):
                target,= [child for child in owner.owned.values() if child.identity['image_path_sha256']==hashlib.sha256(str(ROOT/'input.exe').casefold().encode()).hexdigest()]
                fields=('rip','tid()','dr0','dr1','dr2','dr3','dr6','dr7','eflags')
                values=self.values('REA_NATIVE_CONTEXT',fields)
                snapshots.append(dict(trigger=pattern,debugger=dict(zip(('rip','tid','dr0','dr1','dr2','dr3','dr6','dr7','eflags'),values)),windows=context(owner,target)))
            return result
    native.DebugLog=InstrumentedLog
    tool=native.WindowsDebugTrace(dict(runtime=str(runtime),files=config['files']),{SHA256:str(ROOT/'input.exe')},args.work,backend)
    work=storage.private_directory(args.work/'native')
    system=Path(__import__('os').environ['SystemRoot'])
    env={key:str(work) for key in ('APPDATA','LOCALAPPDATA','USERPROFILE','TEMP','TMP')}
    env.update(SystemRoot=str(system),WINDIR=str(system),PATH=str(system/'System32'))
    deadline=time.monotonic()+100
    def check():
        if time.monotonic()>deadline:raise TimeoutError('Diagnostic deadline')
    ctx=SimpleNamespace(master=SimpleNamespace(digest=SHA256),check=check,operation_identity=dict(run=uuid.uuid4().hex,task='readonly-debug-register-diagnostic',operation_id=operation,worker_session=store.session))
    report=dict(schema='rea.watchpoint-diagnostic/1',production_service_test=False,target_sha256=SHA256,runtime=tool.identity,snapshots=snapshots)
    try:
        value=tool.observe(ctx,owner,lambda n,v:store.event(operation,'x64dbg_'+n,v),work,env,ROOT/'input.exe')
        tool.verify(value,operation,config['files'])
        report.update(status='observed',result=value)
    except Exception as exc:report.update(status='failed',error=type(exc).__name__+': '+str(exc),traceback=traceback.format_exc())
    finally:
        report['events']=[dict(event=r[0],payload=json.loads(r[1])) for r in store.db.execute('SELECT event,payload FROM lab_events WHERE operation=? ORDER BY seq',(operation,))]
        report['remaining_owned_processes']=len(owner.owned)
        store.close()
        (args.work/'report.json').write_text(json.dumps(report,indent=2))
    return 0


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--config',type=Path,required=True);p.add_argument('--work',type=Path,required=True)
    a=p.parse_args();a.work.mkdir(mode=0o700,parents=True,exist_ok=False);raise SystemExit(run(a))
