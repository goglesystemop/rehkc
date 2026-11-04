"""Windows process ownership, suspended-before-Job assignment and bounded I/O.

Only processes created here enter our Job. Borrowed services/GUI PIDs are NEVER
assigned or adopted. Foreground stop events are not a Windows SCM implementation.
"""
from contextlib import contextmanager
import hashlib
import json
import msvcrt
import os
from pathlib import Path
import queue
import re
import signal
import socket
import subprocess
import threading
import time
import uuid
from rea_win32 import *

GetTimes=api(K,'GetProcessTimes',w.BOOL,[HANDLE,P,P,P,P])
GetImage=api(K,'QueryFullProcessImageNameW',w.BOOL,[HANDLE,DWORD,w.LPWSTR,c.POINTER(DWORD)])
GetExit=api(K,'GetExitCodeProcess',w.BOOL,[HANDLE,c.POINTER(DWORD)])
GetSession=api(K,'ProcessIdToSessionId',w.BOOL,[DWORD,c.POINTER(DWORD)])
Terminate=api(K,'TerminateProcess',w.BOOL,[HANDLE,w.UINT])
CreateJob=api(K,'CreateJobObjectW',HANDLE,[P,w.LPCWSTR])
SetJob=api(K,'SetInformationJobObject',w.BOOL,[HANDLE,c.c_int,P,DWORD])
OpenJob=api(K,'OpenJobObjectW',HANDLE,[DWORD,w.BOOL,w.LPCWSTR])
QueryJob=api(K,'QueryInformationJobObject',w.BOOL,[HANDLE,c.c_int,P,DWORD,P])
AssignJob=api(K,'AssignProcessToJobObject',w.BOOL,[HANDLE,HANDLE])
InJob=api(K,'IsProcessInJob',w.BOOL,[HANDLE,HANDLE,c.POINTER(w.BOOL)])
TerminateJob=api(K,'TerminateJobObject',w.BOOL,[HANDLE,w.UINT])
Resume=api(K,'ResumeThread',DWORD,[HANDLE])
Duplicate=api(K,'DuplicateHandle',w.BOOL,[HANDLE,HANDLE,HANDLE,c.POINTER(HANDLE),DWORD,w.BOOL,DWORD])
CreatePipe=api(K,'CreatePipe',w.BOOL,[c.POINTER(HANDLE),c.POINTER(HANDLE),P,DWORD])
SetHandle=api(K,'SetHandleInformation',w.BOOL,[HANDLE,DWORD,DWORD])
InitAttributes=api(K,'InitializeProcThreadAttributeList',w.BOOL,[P,DWORD,DWORD,c.POINTER(SIZE)])
UpdateAttributes=api(K,'UpdateProcThreadAttribute',w.BOOL,[P,DWORD,SIZE,P,SIZE,P,P])
DeleteAttributes=api(K,'DeleteProcThreadAttributeList',None,[P])

class STARTUP(c.Structure):
    _fields_=[('cb',DWORD),('reserved',w.LPWSTR),('desktop',w.LPWSTR),('title',w.LPWSTR),('x',DWORD),('y',DWORD),
        ('xsize',DWORD),('ysize',DWORD),('xchars',DWORD),('ychars',DWORD),('fill',DWORD),('flags',DWORD),
        ('show',w.WORD),('reserved_size',w.WORD),('reserved_ptr',P),('stdin',HANDLE),('stdout',HANDLE),('stderr',HANDLE)]
class STARTUPEX(c.Structure):_fields_=[('startup',STARTUP),('attributes',P)]
class PROCESSINFO(c.Structure):_fields_=[('process',HANDLE),('thread',HANDLE),('pid',DWORD),('tid',DWORD)]
class BASICLIMIT(c.Structure):
    _fields_=[('process_time',c.c_longlong),('job_time',c.c_longlong),('flags',DWORD),('min_working',SIZE),('max_working',SIZE),
        ('active_processes',DWORD),('affinity',ULONG_PTR),('priority',DWORD),('scheduling',DWORD)]
class IOCOUNTERS(c.Structure):_fields_=[(x,c.c_ulonglong) for x in ('reads','writes','other','read_bytes','write_bytes','other_bytes')]
class LIMIT(c.Structure):
    _fields_=[('basic',BASICLIMIT),('io',IOCOUNTERS),('process_memory',SIZE),('job_memory',SIZE),('peak_process',SIZE),('peak_job',SIZE)]
CreateProcess=api(K,'CreateProcessW',w.BOOL,[w.LPCWSTR,w.LPWSTR,P,P,w.BOOL,DWORD,P,w.LPCWSTR,P,c.POINTER(PROCESSINFO)])

_boot_guid=None
def boot_identity():
    """Kernel boot GUID, not a wall-clock/uptime estimate.

    SystemBootEnvironmentInformation (90), verified on Windows 10 x64. This
    native ABI is not a blanket promise for future Windows versions: fail closed
    if unavailable; never silently replace it with a timestamp/PID heuristic.
    """
    global _boot_guid
    if _boot_guid is None:
        native=c.WinDLL('ntdll',use_last_error=True)
        query=api(native,'NtQuerySystemInformation',c.c_long,[c.c_int,P,DWORD,c.POINTER(DWORD)])
        buffer=c.create_string_buffer(64);size=DWORD();status=query(90,buffer,len(buffer),c.byref(size))
        if status!=0 or size.value<16 or not any(buffer.raw[:16]):
            from rea_lab_platform import PlatformUnavailable
            raise PlatformUnavailable('Windows kernel boot identity unavailable; native status '+hex(status&0xffffffff))
        _boot_guid=buffer.raw[:16].hex()
    return _boot_guid

def birth(h,pid,*,include_sid=True):
    created=FILETIME();exit=FILETIME();kernel=FILETIME();user=FILETIME()
    checked(GetTimes(h,c.byref(created),c.byref(exit),c.byref(kernel),c.byref(user)))
    image=c.create_unicode_buffer(32768);length=DWORD(len(image));checked(GetImage(h,0,image,c.byref(length)))
    session=DWORD();checked(GetSession(pid,c.byref(session)))
    return dict(schema='rea.windows-process/1',pid=pid,boot_guid=boot_identity(),created_filetime=(created.high<<32)|created.low,
        sid=process_sid(h) if include_sid else None,session_id=session.value,image_path_sha256=hashlib.sha256(image.value.casefold().encode('utf-8')).hexdigest())

def stop_event_name(identity):return 'Local\\REA-stop-'+hashlib.sha256(json.dumps(identity,sort_keys=True).encode()).hexdigest()

class WindowsChild:
    def __init__(self,owner,pi,job,streams,detached,breakaway):
        self.owner,self.handle,self.pid,self.job=owner,pi.process,pi.pid,job
        self.initial_thread_id=pi.tid
        self.stdin,self.stdout,self.stderr=streams;self.returncode=None;self.identity=birth(self.handle,self.pid)
        self.detached,self.breakaway=detached,breakaway
        self.job_id=uuid.uuid4().hex
        self.job_name=None
    def poll(self):
        if self.returncode is not None:return self.returncode
        if Wait(self.handle,0)==0:
            code=DWORD();checked(GetExit(self.handle,c.byref(code)));self.returncode=code.value
        return self.returncode
    def wait(self,timeout=None):
        if self.poll() is None and Wait(self.handle,0xffffffff if timeout is None else max(0,int(timeout*1000)))!=0:
            raise subprocess.TimeoutExpired('owned Windows child',timeout)
        return self.poll()
    def terminate(self):
        if self.poll() is None:checked(Terminate(self.handle,1) if self.detached else TerminateJob(self.job,1))
    kill=terminate
    def close(self):
        if self.job:Close(self.job);self.job=None
        if self.handle:Close(self.handle);self.handle=None
        for stream in (self.stdin,self.stdout,self.stderr):
            if stream is not None:stream.close()
        self.owner.owned.pop(self.pid,None)

class WindowsProcesses:
    def __init__(self):self.sid=process_sid();self.owned={};self.lock=threading.RLock()
    def identity(self,pid=None):
        pid=pid or os.getpid();h=OpenProcess(0x101000,False,pid)
        if not h:
            error=c.get_last_error()
            if error==87:raise FileNotFoundError('Windows process no longer exists')
            raise c.WinError(error)
        try:
            if Wait(h,0)==0:raise FileNotFoundError('Windows process has exited')
            try:return birth(h,pid)
            except OSError:
                # Exit may race the image/token query. Only the same opened
                # kernel handle becoming signalled proves that generation died.
                if Wait(h,1000)==0:raise FileNotFoundError('Windows process has exited')
                raise
        finally:Close(h)
    def coordinator_identity(self):return dict(self.identity(),host=socket.gethostname(),nonce=uuid.uuid4().hex)
    def owner_alive(self,owner):
        if owner.get('host')!=socket.gethostname() or owner.get('schema')!='rea.windows-process/1':return None
        if owner.get('boot_guid')!=boot_identity():return False
        expected={k:v for k,v in owner.items() if k not in ('host','nonce')}
        try:return not self.exited(expected) and self.identity(owner['pid'])==expected
        except FileNotFoundError:return False
        except (OSError,KeyError):return None
    def is_current_user(self,identity):return identity.get('sid')==self.sid
    def exited(self,identity):
        h=OpenProcess(0x101000,False,identity['pid'])
        if not h:
            if c.get_last_error()==87:return True
            raise c.WinError(c.get_last_error())
        try:
            if Wait(h,0)==0:return True
            try:return birth(h,identity['pid'])!=identity
            except OSError:
                # Teardown can revoke image/token access before the process
                # object signals. Bound that wait; a still-live/denied handle
                # remains an error, never a fabricated death/completion.
                if Wait(h,1000)==0:return True
                raise  # Access denied on a live handle is not proof of exit.
        finally:Close(h)
    def job_absent(self,name):
        if not re.fullmatch(r'Local\\REA-debug-[a-f0-9]{32}',name):raise ValueError('Invalid owned Job name')
        h=OpenJob(4,False,name)
        if not h:
            if c.get_last_error()==2:return True
            raise c.WinError(c.get_last_error())
        Close(h)
        return False  # Existing handles, even an empty Job, are not an absence proof.

    def signal_identity(self,identity,force=False):
        h=handle(OpenProcess(0x101001,False,identity['pid']))
        try:
            if birth(h,identity['pid'])!=identity or not self.is_current_user(identity):raise ValueError('Windows process birth/SID changed; stop refused')
            if force:checked(Terminate(h,1))
            else:
                event=handle(OpenEvent(2,False,stop_event_name(identity)))
                try:checked(SetEvent(event))
                finally:Close(event)
        finally:Close(h)
    def available_memory(self):
        class MEMORY(c.Structure):_fields_=[('length',DWORD),('load',DWORD)]+[(x,c.c_ulonglong) for x in ('total','available','page','available_page','virtual','available_virtual','extended')]
        fn=api(K,'GlobalMemoryStatusEx',w.BOOL,[P]);m=MEMORY();m.length=c.sizeof(m);checked(fn(c.byref(m)));return m.available
    def _spawn(self,command,*,stdin=None,stdout=None,stderr=None,env=None,cwd=None,close_fds=True,bufsize=0,
               detached=False,job_name=None,memory_bytes=512*1024**2,cpu_seconds=30,max_processes=8,guarded_detached=False,**kwargs):
        if kwargs or not close_fds or isinstance(command,(str,bytes)) or not command:raise ValueError('Reviewed argv and explicit Windows spawn policy required')
        if not 16*1024**2<=memory_bytes<=4*1024**3 or not 1<=cpu_seconds<=300 or not 1<=max_processes<=16:raise ValueError('Windows Job resource budget invalid')
        if guarded_detached and not detached:raise ValueError('Detached guard applies only to an independent executor/watchdog')
        if job_name is not None and (detached or not re.fullmatch(r'Local\\REA-debug-[a-f0-9]{32}',job_name)):
            raise ValueError('Private non-detached Job name required')
        inherited=[];streams=[None,None,None];opened=[];job=None;pi=PROCESSINFO();attributes=None
        try:
            for index,value in enumerate((stdin,stdout,stderr)):
                if index==2 and value==subprocess.STDOUT:inherited.append(inherited[1]);continue
                if value==subprocess.PIPE:
                    read=HANDLE();write=HANDLE()
                    with security(self.sid,inherit=True) as sa:checked(CreatePipe(c.byref(read),c.byref(write),sa,65536))
                    parent,child=(write.value,read.value) if index==0 else (read.value,write.value)
                    checked(SetHandle(parent,1,0));opened.append(child)
                    streams[index]=os.fdopen(msvcrt.open_osfhandle(parent,(os.O_WRONLY if index==0 else os.O_RDONLY)|os.O_BINARY),'wb' if index==0 else 'rb',buffering=0)
                else:
                    if value is None or value==subprocess.DEVNULL:
                        f=open(os.devnull,'rb' if index==0 else 'wb');opened.append(f)
                        source=msvcrt.get_osfhandle(f.fileno())
                    else:source=msvcrt.get_osfhandle(value if isinstance(value,int) else value.fileno())
                    duplicate=HANDLE();checked(Duplicate(CurrentProcess(),source,CurrentProcess(),c.byref(duplicate),0,True,2));child=duplicate.value;opened.append(child)
                inherited.append(child)
            size=SIZE();InitAttributes(None,1,0,c.byref(size));attributes=c.create_string_buffer(size.value);checked(InitAttributes(attributes,1,0,c.byref(size)))
            handles=(HANDLE*len(set(inherited)))(*set(inherited));checked(UpdateAttributes(attributes,0,0x20002,handles,c.sizeof(handles),None,None))
            si=STARTUPEX();si.startup.cb=c.sizeof(si);si.startup.flags=0x100
            si.startup.stdin,si.startup.stdout,si.startup.stderr=inherited;si.attributes=c.cast(attributes,P)
            with security(self.sid) as sa:
                c.set_last_error(0);job=handle(CreateJob(sa,job_name))
                if job_name and c.get_last_error()==183:raise PermissionError('Owned Job name already exists')
            limits=LIMIT();limits.basic.flags=0x8|(0 if detached else 0x2000)
            limits.basic.active_processes=max_processes
            if not detached or guarded_detached:
                limits.basic.flags|=0x100|0x200|2;limits.basic.process_time=cpu_seconds*10**7
                limits.process_memory=memory_bytes;limits.job_memory=memory_bytes*max_processes
            checked(SetJob(job,9,c.byref(limits),c.sizeof(limits)))
            environment=None
            if env is not None:
                if any('\x00' in str(k)+str(v) or '=' in str(k) for k,v in env.items()):raise ValueError('Invalid child environment')
                environment=c.create_unicode_buffer('\x00'.join(str(k)+'='+str(v) for k,v in sorted(env.items(),key=lambda x:x[0].upper()))+'\x00\x00')
            flags=4|0x80000|0x400|0x200|(8 if detached else 0x08000000);breakaway=detached
            argv=subprocess.list2cmdline([str(x) for x in command])
            ok=CreateProcess(None,c.create_unicode_buffer(argv),None,None,True,flags|(0x01000000 if detached else 0),environment,str(cwd) if cwd else None,c.byref(si),c.byref(pi))
            if not ok and detached and c.get_last_error()==5:
                # Test-owned foreground session can work inside SSH's job. This is
                # explicitly NOT a guarantee of surviving SSH logoff (SCM is W2b-B).
                breakaway=False;ok=CreateProcess(None,c.create_unicode_buffer(argv),None,None,True,flags,environment,str(cwd) if cwd else None,c.byref(si),c.byref(pi))
            checked(ok)
            try:
                checked(AssignJob(job,pi.process));child=WindowsChild(self,pi,job,streams,detached,breakaway)
                child.job_name=job_name
                if Resume(pi.thread)==0xffffffff:raise c.WinError(c.get_last_error())
            except BaseException:Terminate(pi.process,1);raise
            finally:Close(pi.thread)
            with self.lock:self.owned[child.pid]=child
            job=None;pi.process=None;streams=[None,None,None];return child
        finally:
            if attributes:DeleteAttributes(attributes)
            for item in opened:
                if isinstance(item,int):Close(item)
                else:item.close()
            if job:Close(job)
            if pi.process:Close(pi.process)
            for stream in streams:
                if stream is not None:stream.close()
    def spawn(self,command,**kwargs):return self._spawn(command,**kwargs)
    def spawn_executor(self,command,**kwargs):return self._spawn(command,detached=True,**kwargs)
    def children(self,pid):
        with self.lock:child=self.owned.get(pid)
        if child is None:return {}
        data=c.create_string_buffer(16+16*8);checked(QueryJob(child.job,3,data,len(data),None))
        count=DWORD.from_buffer(data,4).value;offset=8
        return {int(p):self.identity(int(p)) for p in (ULONG_PTR*count).from_buffer(data,offset) if p!=pid}
    def signal_children(self,children,sig):
        # Only our currently owned jobs may be terminated; no external PID adoption.
        for child in list(self.owned.values()):
            if any(pid in self.children(child.pid) and self.identity(pid)==identity for pid,identity in children.items()):child.terminate()
    def signal_group(self,pid,force=False):
        with self.lock:child=self.owned.get(pid)
        if child is None:raise ValueError('Windows Job not owned by this executor')
        if self.identity(pid)!=child.identity:raise ValueError('Owned Windows PID generation changed')
        child.terminate()
    def require_owned(self, child):
        with self.lock:
            if self.owned.get(child.pid) is not child or not child.handle or not child.job or child.detached:
                raise PermissionError('Process has no active owned Job/handle')
            member=w.BOOL()
            checked(InJob(child.handle,child.job,c.byref(member)))
            if (not member.value or child.poll() is not None or birth(child.handle,child.pid)!=child.identity
                    or not self.is_current_user(child.identity)):
                raise PermissionError('Process Job, birth or service identity changed')
            return child.identity

    def run_bounded(self,command,*,timeout=10,stdout_bytes=65536,stderr_bytes=65536,memory_bytes=128*1024**2,cpu_seconds=10,check=lambda:None,on_started=None,env=None,cwd=None,max_processes=8,on_stdout=None):
        if not 0<timeout<=300 or not 0<stdout_bytes<=8*1024**2 or not 0<stderr_bytes<=8*1024**2:raise ValueError('Native I/O budget invalid')
        child=self._spawn(command,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          memory_bytes=memory_bytes,cpu_seconds=cpu_seconds,env=env,cwd=cwd,max_processes=max_processes)
        outputs=[bytearray(),bytearray()];failure=threading.Event();errors=[]
        def read(index,stream,limit):
            try:
                while True:
                    block=stream.read(4096)
                    if not block:break
                    if len(outputs[index])+len(block)>limit:failure.set();return
                    outputs[index].extend(block)
                    if index==0 and on_stdout is not None:on_stdout(block)
            except Exception as exc:errors.append(exc);failure.set()
        threads=[threading.Thread(target=read,args=(i,s,n),daemon=True) for i,(s,n) in enumerate(((child.stdout,stdout_bytes),(child.stderr,stderr_bytes)))]
        for thread in threads:thread.start()
        deadline=time.monotonic()+timeout
        try:
            if on_started is not None:on_started(child.identity)
            while child.poll() is None:
                check()
                if failure.is_set():raise ValueError('Windows native output budget exceeded')
                if time.monotonic()>=deadline:raise TimeoutError('Windows native wall deadline expired')
                time.sleep(.01)
            # A descendant holding inherited streams must not outlive the operation.
            checked(TerminateJob(child.job,1))
            for thread in threads:thread.join(timeout=3)
            if failure.is_set() or errors or any(t.is_alive() for t in threads):raise ValueError('Windows native output incomplete or over budget')
            return dict(pid=child.pid,process_identity=child.identity,exit_code=child.returncode,
                stdout=bytes(outputs[0]),stderr=bytes(outputs[1]),job_limits=dict(memory_bytes=memory_bytes,cpu_seconds=cpu_seconds,wall_seconds=timeout))
        finally:
            if child.poll() is None:child.terminate();child.wait(timeout=5)
            child.close()

class WindowsForegroundLifecycle:
    """Private stop event + foreground signal hooks, deliberately no SCM promise."""
    def __init__(self,processes):self.processes=processes
    @contextmanager
    def stop_handlers(self,event):
        identity=self.processes.identity();name=stop_event_name(identity);stop=threading.Event()
        with security(self.processes.sid) as sa:h=handle(CreateEvent(sa,True,False,name))
        previous={s:signal.getsignal(s) for s in (signal.SIGINT,signal.SIGTERM)}
        def watch():
            while not stop.is_set():
                if Wait(h,50)==0:event.set();return
        thread=threading.Thread(target=watch,daemon=True);thread.start()
        try:
            for s in previous:signal.signal(s,lambda *args:event.set())
            yield
        finally:
            stop.set();thread.join(timeout=1);Close(h)
            for s,handler in previous.items():signal.signal(s,handler)
    def notify(self,state):
        if state not in ('ready','draining','stopped'):raise ValueError('Invalid foreground lifecycle state')
