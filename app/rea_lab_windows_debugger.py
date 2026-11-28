"""Bounded x64dbg headless session for an independently owned debuggee."""
import hashlib
import os
from pathlib import Path
import queue
import re
import struct
import subprocess
import threading
import time
from contextlib import ExitStack

from rea_lab_tshark import pinned_read
from rea_model_adapter import object_schema
from rea_operations import Operation, fingerprint
from rea_win32 import K, HANDLE, DWORD, SIZE, P, w, c, api, checked
from rea_x64dbg import (ARCHIVE_SHA256, CASES, ENTRY, FIXTURE_SHA256, JCC, KIND,
                        LIMITS, NATIVE_FILES, OPERATION, PRIVILEGE, RELEASE, verify_result)

Query = api(K,'VirtualQueryEx',SIZE,[HANDLE,P,P,SIZE])
Read = api(K,'ReadProcessMemory',w.BOOL,[HANDLE,P,P,SIZE,c.POINTER(SIZE)])


class Region(c.Structure):
    _fields_ = [('base',P),('allocation',P),('allocation_protect',DWORD),
                ('partition',w.WORD),('size',SIZE),('state',DWORD),('protect',DWORD),('kind',DWORD)]


def read_stack(child, address):
    region = Region()
    if Query(child.handle,address,c.byref(region),c.sizeof(region)) != c.sizeof(region):
        raise OSError('Stack region query failed')
    page = address & ~4095
    if (region.state!=0x1000 or region.kind!=0x20000 or region.protect & 0x101
            or not region.base<=address<address+8<=min(region.base+region.size,page+4096)):
        raise ValueError('Stack memory read outside committed private page')
    out = c.c_uint64()
    size = SIZE()
    checked(Read(child.handle,address,c.byref(out),8,c.byref(size)))
    if size.value != 8:
        raise ValueError('Incomplete stack memory read')
    return dict(address=address,bytes=8,value=out.value,page=page,region_base=region.base,
                region_end=region.base+region.size,protect=region.protect,failed_reads=0)


class DebugLog:
    def __init__(self, child, check, deadline):
        self.child, self.check, self.deadline = child, check, deadline
        self.lines = queue.Queue(maxsize=160)
        self.error = threading.Event()
        self.digest = hashlib.sha256()
        self.observed = []
        self.thread = threading.Thread(target=self.read,daemon=True)
        self.thread.start()

    def read(self):
        try:
            total = 0
            for line in iter(lambda:self.child.stdout.readline(4096),b''):
                total += len(line)
                if total>LIMITS['output_bytes'] or not line.endswith(b'\n'):
                    raise ValueError('Debugger output truncated or exceeds budget')
                self.digest.update(line)
                self.lines.put_nowait(line.decode('utf-8','replace').strip())
            self.lines.put_nowait(None)
        except (OSError,ValueError,queue.Full):
            self.error.set()

    def send(self, command):
        self.check()
        self.child.stdin.write(command.encode('ascii')+b'\n')

    def wait(self, pattern):
        pattern = re.compile(pattern,re.I)
        end = min(self.deadline,time.monotonic()+8)
        while time.monotonic()<end:
            self.check()
            if self.error.is_set():
                raise ValueError('Debugger output incomplete')
            try:line=self.lines.get(timeout=.05)
            except queue.Empty:continue
            if line is None or '[FAIL]' in line:
                raise RuntimeError('Debugger command failed or process exited: '+str(line))
            matched=pattern.fullmatch(line)
            self.observed.append(line)
            if matched:
                return matched
        raise TimeoutError('Debugger event missing: '+pattern.pattern+'; last output '+repr(self.observed[-4:])[:400])

    def values(self, tag, fields):
        self.send('log "'+tag+' '+' '.join('{p:'+field+'}' for field in fields)+'"')
        return [int(x,16) for x in self.wait(tag+(' ([0-9a-f]{16})'*len(fields))).groups()]


class WindowsDebugger:
    digest=FIXTURE_SHA256
    operation=OPERATION
    kind=KIND
    verify=staticmethod(verify_result)
    def __init__(self, config, targets, root, platform):
        self.runtime = Path(config['runtime'])
        self.files = config['files']
        self.platform = platform
        if (set(targets)!={self.digest} or set(self.files)!=set(NATIVE_FILES)
                or set(config)!={'runtime','files'}):
            raise ValueError('Sealed W5-A debugger profile required')
        self.scratch = platform.storage.private_directory(Path(root)/'x64dbg-private')
        self.identity = dict(backend='x64dbg-headless',release=RELEASE,archive_sha256=ARCHIVE_SHA256,
                             files_sha256=fingerprint(self.files),debugger_sha256=self.files['headless.exe'],
                             plugins=[])
        self.native_identity = dict(x64dbg=self.identity,x64dbg_files=self.files,
                                    x64dbg_image_path_sha256=path_hash(self.runtime/'headless.exe'))

    def register(self, registry):
        registry.register(Operation('analysis.'+OPERATION,'1',object_schema({}),self.execute,
            privilege=PRIVILEGE,effect='instrumentation',resource='owned-x64dbg',
            discover=lambda m,i:dict(ready=m.digest==FIXTURE_SHA256),
            verification='Owned Windows Jobs, debugger breakpoint and steps, target receipt and exit',
            rollback='Both owned Jobs are closed on failure; no external attach or replay'))

    def execute(self, ctx, params):
        if params or ctx.master.digest!=self.digest:
            raise PermissionError('Unapproved debugger target or parameters')
        operation = ctx.operation_identity['operation_id']
        store = self.platform.lifecycle.store
        owner = self.platform.processes
        audit = lambda name,value:store.event(operation,'x64dbg_'+name,value)
        work = self.platform.storage.private_directory(self.scratch/operation)
        if any(work.iterdir()) or set(p.name for p in self.runtime.iterdir())!=set(NATIVE_FILES):
            raise PermissionError('Debugger dependency closure or private workspace changed')
        system = Path(os.environ['SystemRoot'])
        env = {key:str(work) for key in ('APPDATA','LOCALAPPDATA','USERPROFILE','TEMP','TMP')}
        env.update(SystemRoot=str(system),WINDIR=str(system),PATH=str(system/'System32'))
        with ExitStack() as pins:
            path, raw = pins.enter_context(pinned_read(self.platform.storage,ctx.path,65536,private=True))
            if path.name.casefold()!='input.exe' or hashlib.sha256(raw).hexdigest()!=self.digest:
                raise PermissionError('Debugger fixture hash or path mismatch')
            for name, sha in self.files.items():
                # The sealed service runtime is operator-owned and read-only
                # to the Executor. Startup verified its ACL and all hashes.
                _, raw = pins.enter_context(pinned_read(self.platform.storage,self.runtime/name,8*1024**2,private=False))
                if hashlib.sha256(raw).hexdigest()!=sha:
                    raise PermissionError('Debugger dependency hash mismatch: '+name)
            value = self.observe(ctx,owner,audit,work,env,path)
        self.verify(value,operation,self.files)
        payload = dict(engine='x64dbg',operation=self.operation,result=value,
            provenance=dict(operation_identity=ctx.operation_identity,target_sha256=self.digest,
                            service=self.platform.lifecycle.execution_metadata()))
        return dict(payload,evidence_ref=ctx.publish(self.kind,payload))

    def observe(self, ctx, owner, audit, work, env, path):
        def start(argv, memory, label, stderr=subprocess.DEVNULL):
            child = owner.spawn(argv,cwd=work,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                stderr=stderr,max_processes=1,cpu_seconds=LIMITS['cpu_seconds'],memory_bytes=memory)
            children.append(child)
            identity=owner.require_owned(child)
            if identity['session_id']!=0 or identity['image_path_sha256']!=path_hash(argv[0]):
                raise PermissionError('Owned child image or Session 0 identity differs')
            audit(label,dict(identity=identity,job_id=child.job_id))
            return child
        children=[]
        log=None
        try:
            target=start([str(path)],128*1024**2,'target_started')
            debugger=start([str(self.runtime/'headless.exe'),'-userdir',str(work)],
                           LIMITS['memory_bytes'],'debugger_started',subprocess.STDOUT)
            log=DebugLog(debugger,ctx.check,time.monotonic()+LIMITS['wall_seconds'])
            log.wait(r'\[headless\] entering command loop\.\.\.')
            audit('ready',{'backend':'x64dbg-headless'})
            # No PID is supplied by the caller. The held handle and Job are
            # checked immediately before attach and each debugger observation.
            owner.require_owned(target)
            log.send('attach '+format(target.pid,'x'))
            log.wait(r'Attached to process!')
            base, = log.values('REA_BASE',('mod.main()',))
            started = 'Process Started: '+format(base,'016X')+' '+str(path)
            if not base or base&4095 or started.casefold() not in (line.casefold() for line in log.observed):
                raise ValueError('Debugger reported a different target or module')
            log.send('bpx '+format(base+ENTRY,'x'))
            log.wait(r'Breakpoint at 0*'+format(base+ENTRY,'x')+r' set!')
            audit('attached',dict(target=target.identity,module_base=base))
            rows=[]
            registers=('rip','rsp','rax','rcx','rdx','eflags')
            for a,b in CASES[:2]:
                owner.require_owned(target)
                # Attach and the preceding iteration's continue leave the
                # target running. Another run after stdin can resume this INT3.
                target.stdin.write(b'P')
                log.wait(r'INT3 breakpoint at .*\(0*'+format(base+ENTRY,'x')+r'\)!')
                owner.require_owned(target)
                owner.require_owned(debugger)
                log.send('switchthread '+format(target.initial_thread_id,'x'))
                rip,rsp,rax,rcx,rdx,flags,tid,stack=log.values('REA_REG',(*registers,'tid()','[rsp]'))
                if rip!=base+ENTRY or tid!=target.initial_thread_id:
                    raise ValueError('Breakpoint does not match the owned entry and creation thread')
                memory=read_stack(target,rsp)
                if memory['value']!=stack:
                    raise ValueError('Debugger stack differs from independent Win32 observation')
                audit('breakpoint',dict(target=target.identity,debugger=debugger.identity,tid=tid,rip=rip))
                # A short fixed observation window lets the Control crash test
                # observe the active native debugger without pausing either service.
                if not rows:
                    end=time.monotonic()+3
                    while time.monotonic()<end:
                        ctx.check()
                        time.sleep(.05)
                addresses=[rip]
                for _ in range(2):
                    log.send('sti')
                    log.wait(r'\[STATE\] running')
                    log.wait(r'\[STATE\] paused')
                    address,branch_flags,step_tid=log.values('REA_STEP',('rip','eflags','tid()'))
                    if step_tid!=tid:
                        raise ValueError('Debugger changed the stepping thread')
                    addresses.append(address)
                log.send('run')
                log.wait(r'\[STATE\] running')
                answer=read_output(target,log)
                rows.append(dict(input=[a,b],result=answer,hit_count=1,tid=tid,
                    registers=dict(zip(('rip','rsp','rax','rcx','rdx','flags'),(rip,rsp,rax,rcx,rdx,flags))),
                    memory=memory,instruction_addresses=addresses,rvas=[x-base for x in addresses],
                    branch_rva=JCC,branch_taken=addresses[-1]!=base+0x1005,branch_flags=branch_flags))
            target.stdin.write(b'Q')
            log.wait(r'Process stopped with exit code 0x0 \(0\)')
            target_exit=target.wait(timeout=3)
            log.wait(r'Debugging stopped!')
            log.send('exit')
            debugger_exit=debugger.wait(timeout=5)
            log.thread.join(2)
            if log.thread.is_alive() or log.error.is_set():
                raise RuntimeError('Debugger output cleanup unconfirmed')
            cleanup=dict(target_exit=target_exit,debugger_exit=debugger_exit,
                         target_exit_verified=owner.exited(target.identity),debugger_exit_verified=owner.exited(debugger.identity))
            return dict(schema='rea.x64dbg-owned-debug/1',operation_id=ctx.operation_identity['operation_id'],
                target_sha256=FIXTURE_SHA256,module=dict(name='input.exe',base=base,rva=ENTRY),cases=rows,
                runtime=self.identity,limits=LIMITS,coverage=dict(truncated=False,timed_out=False,steps=4),
                debugger=dict(identity=debugger.identity,job_id=debugger.job_id),
                target=dict(identity=target.identity,job_id=target.job_id),cleanup=cleanup,
                stdout_sha256=log.digest.hexdigest())
        finally:
            for child in reversed(children):
                try:
                    if child.poll() is None:child.terminate()
                    code=child.wait(timeout=5)
                    audit('process_exit',dict(identity=child.identity,exit_code=code,verified=owner.exited(child.identity)))
                finally:
                    child.close()


def path_hash(path):
    return hashlib.sha256(str(path).casefold().encode()).hexdigest()


def read_output(target, log):
    result=queue.Queue(maxsize=1)
    threading.Thread(target=lambda:result.put(target.stdout.read(4)),daemon=True).start()
    end=min(log.deadline,time.monotonic()+4)
    while time.monotonic()<end:
        log.check()
        try:raw=result.get(timeout=.05)
        except queue.Empty:continue
        if len(raw)!=4:
            raise ValueError('Incomplete owned fixture stdout')
        return struct.unpack('<i',raw)[0]
    raise TimeoutError('Owned fixture result deadline expired')
