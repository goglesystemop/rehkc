"""Reviewed extended x64dbg adapter. Caller cannot supply code/PID/address."""
import hashlib
import io
import re
import subprocess
import time
from rea_lab_windows_debugger import WindowsDebugger, DebugLog, path_hash, read_stack, read_output
from rea_lab_windows_debug_registers import snapshot, cell_value
from rea_model_adapter import object_schema
from rea_operations import Operation
from rea_x64dbg_advanced import SHA256, OPERATION, KIND, LIMITS, verify_result, ENTRY, B, CELL
from rea_x64dbg_trace import PEImage, parse_trace, unwind, watchpoint, trace_document, classify_coverage, hardware_slot


class WindowsDebugTrace(WindowsDebugger):
    digest=SHA256
    operation=OPERATION
    kind=KIND
    verify=staticmethod(verify_result)

    def register(self, registry):
        registry.register(Operation('analysis.'+OPERATION,'1',object_schema({}),self.execute,
            privilege='instrument_owned_process',effect='instrumentation',resource='owned-x64dbg',
            discover=lambda m,i:dict(ready=m.digest==self.digest),
            verification='Independent native TRAC parse, hardware hits, PE unwind and process exit',
            rollback='Owned target/debugger Jobs closed; no native replay'))

    def observe(self, ctx, owner, audit, work, env, path):
        started=time.monotonic_ns()
        children=[];log=None
        store=self.platform.lifecycle.store
        image=PEImage(path.read_bytes())
        executor=owner.identity()
        def start(argv,memory,label,stderr=subprocess.DEVNULL):
            import uuid
            name='Local\\REA-debug-'+uuid.uuid4().hex
            audit(label+'_intent',dict(job_name=name,executor=executor,kill_on_close=True,noninherited=True,maximum_processes=1))
            child=owner.spawn(argv,cwd=work,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=stderr,
                max_processes=1,cpu_seconds=LIMITS['cpu_seconds'],memory_bytes=memory,job_name=name)
            children.append(child)
            identity=owner.require_owned(child)
            if identity['session_id']!=0 or identity['image_path_sha256']!=path_hash(argv[0]):raise PermissionError('Unexpected native identity')
            audit(label,dict(identity=identity,job_id=child.job_id,job_name=name,executor=executor,kill_on_close=True,held_handle_verified=True))
            return child
        def step(count=1):
            if not 1<=count<=LIMITS['max_steps']:raise ValueError('Step budget exceeded')
            log.send('sti .'+str(count));log.wait(r'\[STATE\] paused')
            log.values('REA_STEP_BARRIER',('rip',))
        try:
            target=start([str(path)],128*1024**2,'target_started')
            debugger=start([str(self.runtime/'headless.exe'),'-userdir',str(work)],LIMITS['memory_bytes'],'debugger_started',subprocess.STDOUT)
            trace_path=work/'execution.trace64'
            deadline=time.monotonic()+LIMITS['wall_seconds']
            def bounded_check():
                ctx.check()
                if time.monotonic()>deadline:raise TimeoutError('Extended debugger wall-time budget exhausted')
                if trace_path.exists() and trace_path.stat().st_size>LIMITS['trace_bytes']:raise ValueError('Native trace disk quota exhausted')
            log=DebugLog(debugger,bounded_check,deadline)
            log.wait(r'\[headless\] entering command loop\.\.\.')
            owner.require_owned(target);log.send('attach '+format(target.pid,'x'));log.wait('Attached to process!')
            base,=log.values('REA_BASE',('mod.main()',))
            audit('module',dict(base=base))
            started_line='Process Started: '+format(base,'016X')+' '+str(path)
            if not base or base&4095 or started_line.casefold() not in (line.casefold() for line in log.observed):raise ValueError('Native module or image path differs')
            log.send('bpx '+format(base+ENTRY,'x'));log.wait(r'Breakpoint at 0*'+format(base+ENTRY,'x')+' set!')
            # The pinned attach callback leaves the target RUNNING. Sending
            # run after stdin can race the newly hit breakpoint and resume it.
            # Submit the owned input once and wait for that real breakpoint.
            target.stdin.write(b'P');log.wait(r'INT3 breakpoint at .*\(0*'+format(base+ENTRY,'x')+r'\)!')
            owner.require_owned(target);owner.require_owned(debugger)
            # Only the creation TID of our held, owned target may be selected.
            log.send('switchthread '+format(target.initial_thread_id,'x'))
            rip,tid=log.values('REA_ENTRY',('rip','tid()'))
            if rip!=base+ENTRY:raise ValueError('Entry breakpoint selected a different thread/address')
            audit('breakpoint',dict(target=target.identity,debugger=debugger.identity,rip=rip,tid=tid))
            trace_path=work/'execution.trace64'
            log.send('StartRunTrace "'+str(trace_path)+'"');log.wait(r'Started trace recording to file: .*')
            for _ in range(4):step()
            rip,rsp,tid=log.values('REA_STACK',('rip','rsp','tid()'))
            if rip!=base+B:raise ValueError('Call chain did not reach B')
            stack=unwind(image,base,rip,rsp,lambda slot:read_stack(target,slot)['value'])
            before,=log.values('REA_BEFORE',('dword:['+format(base+CELL,'x')+']',))
            # A paused, recording native session is externally observable for cuts.
            audit('trace_active',dict(target=target.identity,debugger=debugger.identity,thread_id=tid,trace=str(trace_path),stack=stack))
            end=time.monotonic()+3
            while time.monotonic()<end:ctx.check();time.sleep(.05)
            step(268)
            terminal_ip,terminal_tid=log.values('REA_TERMINAL',('rip','tid()'))
            if terminal_tid!=tid or terminal_ip!=stack['frames'][-1]['return_address']:raise ValueError('Trace did not return to its validated caller')
            log.send('StopRunTrace');log.wait('Trace recording stopped.')
            if trace_path.stat().st_size>LIMITS['trace_bytes']:raise ValueError('Native trace disk quota exceeded')
            raw=trace_path.read_bytes();trace=parse_trace(raw,base,image,maximum=LIMITS['max_steps'])
            with store.artifact_lock:artifact=store.artifacts.put(io.BytesIO(raw))
            self.platform.storage.flush_directory(store.artifacts.root)
            artifact['store']='lab-artifacts/1'
            trace['document']=trace_document(trace,ctx.operation_identity['operation_id'],self.digest,target.identity,time.monotonic_ns()-started)
            trace.update(artifact=artifact,terminal_context=dict(ip=terminal_ip,thread_id=terminal_tid),coverage=dict(classify_coverage(trace['count'],LIMITS['max_steps'],returned=True),scope='first eval invocation only; one thread'))
            log.send('run');log.wait(r'\[STATE\] running');answer=read_output(target,log)
            cases=[dict(input=[1,4],result=answer)]
            target.stdin.write(b'P');log.wait(r'INT3 breakpoint at .*\(0*'+format(base+ENTRY,'x')+r'\)!')
            log.send('switchthread '+format(target.initial_thread_id,'x'))
            before,=log.values('REA_WATCH_BEFORE',('dword:['+format(base+CELL,'x')+']',))
            watch=[]
            # Capture hardware accesses in the second invocation with normal
            # continue, separately from Trap-Flag trace stepping. The pinned
            # engine otherwise leaves a pending single-step after a HW hit.
            # Settle the software-breakpoint single-step BEFORE arming a read
            # slot. Arming on the load itself loses the first #DB to the
            # engine's pending breakpoint restore path in the pinned release.
            for number,(kind,source,paused,a,b) in enumerate((('w',0x1031,0x1037,7,3),('r',0x1037,0x103d,11,2))):
                if number:
                    target.stdin.write(b'P');log.wait(r'INT3 breakpoint at .*\(0*'+format(base+ENTRY,'x')+r'\)!')
                    log.send('bpc '+format(base+ENTRY,'x'));log.values('REA_ENTRY_CLEARED',('rip',))
                    log.send('bpx '+format(base+0x1031,'x'));log.wait(r'Breakpoint at 0*'+format(base+0x1031,'x')+' set!')
                    log.send('run');log.wait(r'INT3 breakpoint at (?:.*\(0*'+format(base+0x1031,'x')+r'\)|input\.0*'+format(base+0x1031,'x')+r')!')
                    log.send('switchthread '+format(target.initial_thread_id,'x'))
                    log.send('bpc '+format(base+0x1031,'x'));log.values('REA_READ_PAUSE_CLEARED',('rip',))
                    step()
                    read_ip,read_tid=log.values('REA_READ_READY',('rip','tid()'))
                    if read_ip!=base+0x1037 or read_tid!=tid:raise ValueError('Read preparation did not reach the real memory load')
                    before,=log.values('REA_READ_BEFORE',('dword:['+format(base+CELL,'x')+']',))
                config=watchpoint(base+CELL,4,kind)
                log.send('bphws '+format(base+CELL,'x')+', '+kind+', 4')
                log.wait(r'Hardware breakpoint at 0*'+format(base+CELL,'x')+r' set!')
                arm_ip=base+(ENTRY if kind=='w' else source)
                context_before=snapshot(log,owner,target,arm_ip)
                hardware_slot(context_before['windows'],base+CELL,4,kind)
                if kind=='r' and context_before['windows']['eflags']&0x100:raise ValueError('Read watchpoint arm refused while software/step Trap Flag remains active')
                memory_before=cell_value(owner,target,base,base+CELL)
                if memory_before['value']!=before:raise ValueError('Debugger cell differs from independent pre-access read')
                audit('watchpoint_installed',dict(config,thread_id=tid,target=target.identity,context=context_before,memory=memory_before))
                log.send('run')
                try:
                    hit=log.wait(r'Hardware breakpoint \(dword, '+('write' if kind=='w' else 'read/write')+r'\) at .*\(0*'+format(base+CELL,'x')+r'\)!').group(0)
                except TimeoutError:
                    if kind!='r':raise
                    # A missing notification alone proves nothing. Only an
                    # independently received complete third call response,
                    # followed by normal owned exits, permits a PARTIAL result.
                    answer=read_output(target,log)
                    owner.require_owned(target);owner.require_owned(debugger)
                    after,=log.values('REA_AFTER_RETURN',('dword:['+format(base+CELL,'x')+']',))
                    if answer!=35 or after!=35:raise ValueError('Read/write probe did not finish its known call')
                    watch.append(dict(config,hits=0,installed=True,status='not_observed',thread_id=None,
                        planned_instruction_rva=source,instruction_rva=None,paused_rva=None,before=before,after=after,
                        target=target.identity,input=[a,b],completed_call_result=answer,
                        reason='Read/write command accepted; no hardware event before verified owned call response'))
                    audit('watchpoint_unavailable',watch[-1])
                    log.send('bphwc '+format(base+CELL,'x'));log.wait('Hardware breakpoint deleted!')
                    cases.append(dict(input=[a,b],result=answer))
                    continue
                log.send('switchthread '+format(target.initial_thread_id,'x'))
                ip,hit_tid,after=log.values('REA_WATCH',('rip','tid()','dword:['+format(base+CELL,'x')+']'))
                if ip!=base+paused or hit_tid!=tid:raise ValueError('Watchpoint paused at wrong instruction/thread')
                context_after=snapshot(log,owner,target,base+paused)
                memory_after=cell_value(owner,target,base,base+CELL)
                code,exception_address,first_chance,exception_flags=log.values('REA_EXCEPTION',('ex.code()','ex.addr()','ex.firstchance()','ex.flags()'))
                watch.append(dict(config,context_before=context_before,context_after=context_after,memory_before=memory_before,memory_after=memory_after,
                    instruction_bytes=image.read(source,6 if kind=='r' else 6,True).hex(),
                    exception=dict(code=code,address=exception_address,first_chance=first_chance,flags=exception_flags),hits=1,installed=True,thread_id=tid,instruction_rva=source,paused_rva=ip-base,before=before,after=after,target=target.identity,hit_message=hit,input=[a,b]))
                audit('watchpoint_hit',watch[-1])
                if kind=='r':
                    audit('read_hit_ready',watch[-1])
                    until=time.monotonic()+3
                    while time.monotonic()<until:bounded_check();time.sleep(.05)
                log.send('bphwc '+format(base+CELL,'x'));log.wait('Hardware breakpoint deleted!')
                cleared=snapshot(log,owner,target,base+paused)
                if cleared['windows']['dr7']&0xff:raise ValueError('Hardware slot still enabled after delete')
                watch[-1]['context_cleared']=cleared
                audit('watchpoint_cleared',dict(kind=kind,context=cleared))
                log.send('run');log.wait(r'\[STATE\] running');cases.append(dict(input=[a,b],result=read_output(target,log)))
            target.stdin.write(b'Q');log.wait(r'Process stopped with exit code 0x0 \(0\)');target_exit=target.wait(timeout=3)
            log.wait('Debugging stopped!');log.send('exit');debugger_exit=debugger.wait(timeout=5);log.thread.join(2)
            if log.thread.is_alive() or log.error.is_set():raise ValueError('Incomplete debugger output')
            return dict(schema='rea.x64dbg-behavior/1',operation_id=ctx.operation_identity['operation_id'],target_sha256=self.digest,
                module=dict(name='input.exe',base=base,rva=ENTRY),cases=cases,runtime=self.identity,limits=LIMITS,trace=trace,
                watchpoints=watch,stack=stack,target=dict(identity=target.identity,job_id=target.job_id),
                debugger=dict(identity=debugger.identity,job_id=debugger.job_id),stdout_sha256=log.digest.hexdigest(),
                cleanup=dict(target_exit=target_exit,debugger_exit=debugger_exit,target_exit_verified=owner.exited(target.identity),debugger_exit_verified=owner.exited(debugger.identity),breakpoints_cleared=True,watchpoints_cleared=True))
        except Exception:
            if log is not None:audit('failure_log',dict(lines=log.observed[-150:]))
            raise
        finally:
            for child in reversed(children):
                verified=False
                try:
                    if child.poll() is None:child.terminate()
                    code=child.wait(timeout=5)
                    verified=owner.exited(child.identity)
                    audit('process_exit',dict(identity=child.identity,exit_code=code,verified=verified))
                finally:
                    name=child.job_name;identity=child.identity;child.close()
                    audit('job_closed',dict(identity=identity,job_name=name,verified=verified,executor=executor))
