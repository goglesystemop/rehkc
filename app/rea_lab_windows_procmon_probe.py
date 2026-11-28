"""Fixed W5-C compatibility probe in a separate demand-start privileged broker.

This is NOT the analysis operation and never executes an input executable.
Raw system-wide PML/XML remain in SYSTEM-private storage. Only lifecycle and
hash metadata are returned. A detached native watchdog owns its collector Job,
so SSH, Control or parent Executor loss cannot disable the capture deadline.
"""
import argparse
from contextlib import contextmanager
import hashlib,json,os,re,shutil,subprocess,sys,time,traceback
from pathlib import Path
from rea_procmon import *
from rea_lab_platform import get_platform
from rea_operations import Operation,canonical,fingerprint
from rea_model_adapter import object_schema
from rea_win32 import *

U=c.WinDLL('user32',use_last_error=True)
ENUM=c.WINFUNCTYPE(w.BOOL,HANDLE,P)
EnumWindows=api(U,'EnumWindows',w.BOOL,[ENUM,P])
WindowPID=api(U,'GetWindowThreadProcessId',DWORD,[HANDLE,c.POINTER(DWORD)])
Post=api(U,'PostMessageW',w.BOOL,[HANDLE,w.UINT,c.c_size_t,c.c_ssize_t])
CreateMutex=api(K,'CreateMutexW',HANDLE,[P,w.BOOL,w.LPCWSTR])
ReleaseMutex=api(K,'ReleaseMutex',w.BOOL,[HANDLE])
Snapshot=api(K,'CreateToolhelp32Snapshot',HANDLE,[DWORD,DWORD])
class ENTRY(c.Structure):
    _fields_=[('size',DWORD),('usage',DWORD),('pid',DWORD),('heap',c.c_size_t),('module',DWORD),('threads',DWORD),('parent',DWORD),('priority',w.LONG),('flags',DWORD),('name',w.WCHAR*260)]
First=api(K,'Process32FirstW',w.BOOL,[HANDLE,P]);Next=api(K,'Process32NextW',w.BOOL,[HANDLE,P])
PSAPI=c.WinDLL('psapi',use_last_error=True)
EnumDrivers=api(PSAPI,'EnumDeviceDrivers',w.BOOL,[P,DWORD,c.POINTER(DWORD)])
DriverName=api(PSAPI,'GetDeviceDriverBaseNameW',DWORD,[P,w.LPWSTR,DWORD])
DriverPath=api(PSAPI,'GetDeviceDriverFileNameW',DWORD,[P,w.LPWSTR,DWORD])


def loaded_drivers():
    """Real kernel modules, not registry/SCM presence. Never export base addresses."""
    from rea_lab_windows_security import privilege
    modules=(P*1024)();needed=DWORD();out={}
    with privilege('SeDebugPrivilege'):
        checked(EnumDrivers(modules,c.sizeof(modules),c.byref(needed)))
        if needed.value>c.sizeof(modules) or not needed.value or not modules[0]:
            raise PermissionError('Incomplete kernel module visibility')
        for module in modules[:needed.value//c.sizeof(P)]:
            name=c.create_unicode_buffer(32768)
            size=DriverName(module,name,len(name))
            if not size or size>=len(name)-1:raise c.WinError(c.get_last_error())
            if not re.fullmatch(r'procmon\d*\.sys',name.value,re.I):continue
            path=c.create_unicode_buffer(32768);size=DriverPath(module,path,len(path))
            if not size or size>=len(path)-1:raise c.WinError(c.get_last_error())
            out[name.value[:-4].upper()]=driver_image_path(path.value,os.environ['SystemRoot'])
    return out


def procmon_processes():
    snap=handle(Snapshot(2,0));out=[]
    try:
        row=ENTRY();row.size=c.sizeof(row);ok=First(snap,c.byref(row))
        while ok:
            if re.fullmatch(r'procmon(?:64a?|\d+)?\.exe',row.name,re.I):
                out.append(get_platform().processes.identity(row.pid))
            ok=Next(snap,c.byref(row))
        if c.get_last_error()!=18:raise c.WinError(c.get_last_error())
        return out
    finally:Close(snap)


def driver_state():
    import winreg
    from rea_lab_scm import SCM
    out=[];loaded=loaded_drivers()
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r'SYSTEM\CurrentControlSet\Services') as root:
        index=0
        while True:
            try:name=winreg.EnumKey(root,index);index+=1
            except OSError as exc:
                if exc.winerror==259:break
                raise
            if not re.fullmatch(r'procmon\d*',name,re.I):continue
            with winreg.OpenKey(root,name) as key:
                try:image=winreg.QueryValueEx(key,'ImagePath')[0]
                except FileNotFoundError:image=None
            with SCM() as scm:
                try:status=scm.status(name)
                except FileNotFoundError:status=None
            # Procmon retains minifilter settings after DeleteService. A registry
            # key without an SCM object is NOT a running driver. During create it
            # may also precede ImagePath; that transition is not readiness.
            path=driver_image_path(image,os.environ['SystemRoot']) if image else str(Path(os.environ['SystemRoot'])/'System32/drivers'/(name+'.sys'))
            try:
                with open(path,'rb') as f:data=f.read(1024*1024+1)
                if len(data)>1024*1024:raise ValueError('Driver metadata size budget')
                sha=hashlib.sha256(data).hexdigest()
            except FileNotFoundError:sha=None
            kernel_path=loaded.pop(name.upper(),None)
            if kernel_path and Path(kernel_path)!=Path(path):raise PermissionError('Loaded kernel module path differs from driver registration')
            state=driver_observation_state(kernel_loaded=bool(kernel_path),scm_status=status,image_path=image,sha256=sha)
            out.append(dict(name=name,path=path,sha256=sha,status=status,state=state,kernel_loaded=bool(kernel_path),kernel_source='PSAPI, no kernel address exported'))
    for name,path in loaded.items():
        with open(path,'rb') as f:data=f.read(1024*1024+1)
        if len(data)>1024*1024:raise ValueError('Kernel driver metadata size budget')
        out.append(dict(name=name,path=path,sha256=hashlib.sha256(data).hexdigest(),status=None,state='loaded',kernel_loaded=True,kernel_source='PSAPI, no kernel address exported'))
    return out


@contextmanager
def global_lease():
    with security('S-1-5-18') as sa:h=handle(CreateMutex(sa,False,MUTEX))
    acquired=False
    try:
        wait=Wait(h,0)
        # Abandoned mutex is NOT a clean previous collector. Recovery must inspect
        # the surviving global journal before any production admission.
        if wait!=0:raise PermissionError('Global Procmon collector lease occupied or abandoned')
        acquired=True;yield
    finally:
        if acquired:checked(ReleaseMutex(h))
        Close(h)


def close_owned(owner,child):
    owner.require_owned(child)
    foreign=[p for p in procmon_processes() if p!=child.identity]
    require_owned_close(child.identity,owner.identity(child.pid),foreign_processes=foreign)
    handles=[]
    @ENUM
    def window(hwnd,_):
        pid=DWORD();WindowPID(hwnd,c.byref(pid))
        if pid.value==child.pid:handles.append(hwnd)
        return True
    checked(EnumWindows(window,None))
    if not handles:raise RuntimeError('Owned Procmon has no Session-local closeable window')
    for hwnd in handles:
        owner.require_owned(child);pid=DWORD();WindowPID(hwnd,c.byref(pid))
        if pid.value!=child.pid:raise PermissionError('Window ownership changed')
        checked(Post(hwnd,0x10,0,0))
    code=child.wait(timeout=6)
    if code:raise RuntimeError('Procmon did not finalize with normal exit')
    return dict(method='WM_CLOSE held owned PID/Job',windows=len(handles),exit_code=code,identity=child.identity)


def write(path,value):
    storage=get_platform().storage
    temp,stream=storage.temporary_file(path.parent,prefix='procmon-')
    try:
        with stream:stream.write(canonical(value).encode());storage.flush_file(stream)
        storage.atomic_replace(temp,path)
    finally:temp.unlink(missing_ok=True)


def file_hash(path):
    with open(path,'rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()


def watchdog(intent):
    config=json.loads(intent.read_text(encoding='utf-8'));root=intent.parent;platform=get_platform();owner=platform.processes
    if set(config)!= {'runtime','operation_id','expires_utc','target_sha256'} or not re.fullmatch('[a-f0-9]{64}',config['operation_id']):
        raise PermissionError('Sealed compatibility intent required')
    runtime=Path(config['runtime']);verify_runtime_files((runtime/'Procmon64.exe').read_bytes(),(runtime/'Procmon401.sys').read_bytes())
    pml=root/'probe.pml';xml=root/'probe.xml';children=[];start=time.monotonic()
    report=dict(schema='rea.procmon-compatibility/1',operation_id=config['operation_id'],target_executed=False,
        watchdog=owner.identity(),runtime_version=VERSION,executable_sha256=EXECUTABLE_SHA256,driver_sha256=DRIVER_SHA256,
        global_collector=MUTEX,status='incomplete',events=[],raw_policy='SYSTEM-private; no system event payload returned to LLM')
    def event(name,**data):
        report['events'].append(dict(event=name,utc=time.time(),**data));write(root/'progress.json',report)
    previous_sample=None
    def check():
        nonlocal previous_sample
        elapsed=time.monotonic()-start;free=shutil.disk_usage(root).free
        export=xml.stat().st_size if xml.exists() else 0
        if pml.exists():
            from rea_lab_windows_procmon_inspect import file_metrics
            from rea_procmon_budget import check_sample
            previous_sample=check_sample(file_metrics(pml),elapsed=elapsed,free_bytes=free,
                previous=previous_sample,export_bytes=export)
            # Bounded metadata only; no global system event content.
            report['last_allocation_sample']=previous_sample
        else:
            if previous_sample:raise RuntimeError('Backing file disappeared during capture')
            check_limits(elapsed=elapsed,pml_bytes=0,export_bytes=export,free_bytes=free)
    try:
        if time.time()>=config['expires_utc']:raise PermissionError('Expired compatibility grant')
        with global_lease():
            initial=driver_state();processes=procmon_processes()
            collector_admission(foreign_processes=processes,existing_driver=any(d['state']!='registry_cache' for d in initial),lease_acquired=True,
                grant_valid=True,free_bytes=shutil.disk_usage(root).free)
            event('admitted',driver_before=initial,processes_before=processes)
            env=dict(os.environ,TEMP=str(root),TMP=str(root))
            child=owner.spawn([str(runtime/'Procmon64.exe'),'/AcceptEula','/Quiet','/Minimized','/NoFilter','/BackingFile',str(pml)],
                cwd=root,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                cpu_seconds=20,memory_bytes=LIMITS['memory_bytes'],max_processes=1,
                job_name='Local\\REA-debug-'+__import__('uuid').uuid4().hex)
            children.append(child);event('collector_started',identity=child.identity,job_id=child.job_id)
            # Independent process deadline remains effective if its parent dies.
            deadline=time.monotonic()+7
            while time.monotonic()<deadline:
                check();owner.require_owned(child)
                drivers=driver_state()
                if len(drivers)==1 and drivers[0]['state']=='loaded' and drivers[0]['name'].upper()==DRIVER and drivers[0]['sha256']==DRIVER_SHA256:break
                time.sleep(.05)
            else:raise TimeoutError('Pinned driver did not become ready')
            event('driver_ready',driver=drivers[0])
            idle=owner.run_bounded([str(runtime/'Procmon64.exe'),'/WaitForIdle'],timeout=5,cpu_seconds=5,check=check,max_processes=1)
            if idle['exit_code']:raise RuntimeError('WaitForIdle did not confirm capture readiness')
            event('capture_ready',collector=child.identity)
            until=time.monotonic()+1
            while time.monotonic()<until:check();time.sleep(.05)
            report['close']=close_owned(owner,child);event('capture_stopped')
            if not pml.exists() or pml.stat().st_size<=0:raise ValueError('No native PML')
            check();event('pml_present',bytes=pml.stat().st_size,sha256=file_hash(pml))
            exported=owner.run_bounded([str(runtime/'Procmon64.exe'),'/AcceptEula','/Quiet','/NoConnect','/OpenLog',str(pml),'/SaveAs',str(xml)],
                timeout=12,cpu_seconds=12,memory_bytes=LIMITS['memory_bytes'],check=check,max_processes=1,cwd=root,env=env)
            if exported['exit_code'] or not xml.exists():raise ValueError('Native PML reopen/export failed')
            check();event('pml_reopened_exported',bytes=xml.stat().st_size,sha256=file_hash(xml))
            report.update(status='compatibility_observed',capture_session_id=child.identity['session_id'],
                          pml=dict(bytes=pml.stat().st_size,sha256=file_hash(pml)),
                          export=dict(bytes=xml.stat().st_size,sha256=file_hash(xml)))
            # Driver rollback is intentionally inspected rather than guessed. A
            # remaining driver/service is quarantined, never globally terminated.
            report['drivers_after']=driver_state();report['processes_after']=procmon_processes()
            report['cleanup_complete']=not any(d['state']!='registry_cache' for d in report['drivers_after']) and not report['processes_after']
            report['retained_driver_cache']=[d for d in report['drivers_after'] if d['state']=='registry_cache']
            if not report['cleanup_complete']:report['status']='reconciliation_required'
    except Exception as exc:
        report.update(status='incomplete',error=type(exc).__name__+': '+str(exc),traceback=traceback.format_exc())
    finally:
        for child in reversed(children):
            if child.poll() is None:child.terminate();child.wait(timeout=5)
            child.close()
        try:report['driver_postflight']=driver_state();report['process_postflight']=procmon_processes()
        except Exception as exc:report['postflight_error']=type(exc).__name__+': '+str(exc);report['status']='reconciliation_required'
        write(root/'outcome.json',report)


class ProcmonProbe:
    ida=sandbox=None
    def __init__(self,config,platform):
        self.config=config['procmon_probe'];self.platform=platform;self.root=Path(config['root'])/'procmon'
        self.metadata=platform.lifecycle.execution_metadata()
        if (platform.name!='windows-native-service' or self.metadata['sid']!='S-1-5-18'
                or not self.metadata['name'].endswith('-Broker') or self.metadata['session_id']!=0):
            raise PermissionError('Dedicated Session0 compatibility broker required')
        self.native_identity=dict(provider='procmon-compatibility-only',runtime_version=VERSION,analysis_available=False)
    def close(self):pass
    def register(self,registry):
        registry.register(Operation(PROBE,'1',object_schema({}),self.run,privilege='probe_procmon_driver',effect='instrumentation',
            resource='machine-global-procmon',max_attempts=1,verification='Owned collector, driver readiness, normal close and native reopen',
            rollback='Owned close only; remaining driver requires explicit reconciliation',
            discover=lambda master,inv:dict(ready=time.time()<self.config['expires_utc'],analysis_available=False)))
    def run(self,ctx,params):
        if params or time.time()>=self.config['expires_utc']:raise PermissionError('Expired or invalid fixed compatibility probe')
        storage=self.platform.storage;op=ctx.operation_identity['operation_id'];work=storage.private_directory(self.root/op)
        intent=work/'intent.json';write(intent,dict(self.config,operation_id=op,target_sha256=ctx.master.digest))
        with os.fdopen(storage.open_file(work/'watchdog.log',os.O_CREAT|os.O_EXCL|os.O_WRONLY),'wb') as log:
            child=self.platform.processes.spawn_executor([sys.executable,'-I','-S','-B',str(Path(__file__)),'--watchdog',str(intent)],
                cwd=work,stdin=subprocess.DEVNULL,stdout=log,stderr=log,guarded_detached=True,max_processes=3,
                memory_bytes=LIMITS['memory_bytes'],cpu_seconds=LIMITS['cpu_seconds'])
        self.platform.lifecycle.store.event(op,'procmon_watchdog_started',dict(identity=child.identity,breakaway=child.breakaway))
        deadline=time.monotonic()+45
        try:
            while child.poll() is None:
                ctx.check()
                if time.monotonic()>deadline:raise TimeoutError('Independent compatibility watchdog outcome unknown')
                time.sleep(.05)
            if child.returncode or not (work/'outcome.json').exists():
                self.platform.lifecycle.store.event(op,'procmon_watchdog_unknown',dict(exit_code=child.returncode))
                raise RuntimeError('Compatibility watchdog has no final outcome; exit '+str(child.returncode))
            value=json.loads((work/'outcome.json').read_text(encoding='utf-8'))
            # Metadata/lifecycle only. Never serialize unfiltered system events.
            value['provenance']=dict(target_sha256=ctx.master.digest,operation_identity=ctx.operation_identity,service=self.metadata)
            return dict(value,evidence_ref=ctx.publish(KIND,value))
        finally:child.close()  # detached Job is NOT kill-on-parent-close


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--watchdog',type=Path,required=True);a=p.parse_args();watchdog(a.watchdog)
