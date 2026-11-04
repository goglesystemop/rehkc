"""Reviewed private helper, started by the owned Windows Executor Job."""
import hashlib
import json
from pathlib import Path
import queue
import re
import struct
import subprocess
import sys
import threading
import time

from rea_lab_frida import (EXPECTED, FIXTURE_SHA256, FRIDA_VERSION, SCRIPT, SCRIPT_SHA256,
                           FIXTURE_HASHES, POST_DETACH, fixture_cases, trace_document, script_pin)
from rea_semantic_fixture import CASES, SHA256 as SEMANTIC_SHA256
from rea_lab_platform import get_platform
from rea_lab_tshark import pinned_read
from rea_operations import fingerprint


def emit(**record):
    print(json.dumps(record, separators=(',', ':'), allow_nan=False), flush=True)


def instrument(frida, target_path, operation, report=emit):
    platform = get_platform()
    owner = platform.processes
    parent = owner.identity()
    start = time.monotonic_ns()
    messages = queue.Queue(maxsize=8)
    overflow = threading.Event()
    detached = threading.Event()
    reasons = []

    def on_message(message, data):
        try:
            messages.put_nowait((time.monotonic_ns()-start,message,data))
        except queue.Full:
            overflow.set()

    def on_detached(reason, crash):
        if not detached.is_set():
            reasons.append(str(reason))
            detached.set()

    def get(kind):
        stamp,message,data = messages.get(timeout=3)
        payload = message.get('payload')
        if (overflow.is_set() or data is not None or message.get('type')!='send'
                or not isinstance(payload,dict) or payload.get('kind')!=kind):
            description=message.get('description','Unexpected instrumentation message')
            raise ValueError(str(description)[:200])
        return dict(payload,time_ns=stamp)

    with pinned_read(platform.storage,target_path,65536,private=True) as (path,raw):
        digest=hashlib.sha256(raw).hexdigest()
        if path.name.casefold()!='input.exe' or digest not in (FIXTURE_SHA256,*FIXTURE_HASHES):
            raise PermissionError('Only the sealed reviewed fixture can execute')
        source, script_sha, version=(SCRIPT,SCRIPT_SHA256,'1') if digest==FIXTURE_SHA256 else script_pin(digest)
        child=owner.spawn([str(path)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL,cwd=Path.cwd(),cpu_seconds=5,
                          memory_bytes=128*1024**2,max_processes=1)
        session = script = None
        unloaded = False
        attach_attempted = False
        attach_completed = False
        error = None
        result = None
        try:
            identity=owner.require_owned(child)
            if (identity['sid']!=parent['sid'] or identity['session_id']!=parent['session_id']
                    or identity['session_id']!=0 or identity['image_path_sha256']
                    != hashlib.sha256(str(path).casefold().encode()).hexdigest()):
                raise PermissionError('Target service, Session 0 or executable identity mismatch')
            report(audit='frida_owned_target',payload=dict(identity=identity,job_id=child.job_id))
            device=frida.get_local_device()
            owner.require_owned(child)
            attach_attempted=True
            session=device.attach(child.pid)
            attach_completed=True
            attached_utc=time.time()
            session.on('detached',on_detached)
            owner.require_owned(child)
            script=session.create_script(source, name='rea-owned-fixture-v'+version,runtime='qjs')
            script.on('message',on_message)
            script.load()
            hook=get('ready')
            hook={k:hook[k] for k in (('module','symbol','rva','base','address','size') if version!='1' else ('module','symbol','rva'))}
            report(audit='frida_attached',payload=dict(identity=identity,job_id=child.job_id,
                         hook=hook,attach_utc=attached_utc,script_sha256=script_sha))
            time.sleep(2)
            calls=[]
            answers=[]
            expected=EXPECTED if version=='1' else fixture_cases(digest)
            for sequence,(a,b,answer) in enumerate(expected,1):
                owner.require_owned(child)
                child.stdin.write(b'P')
                answers.append(struct.unpack('<i',child.stdout.read(4))[0])
                call=get('call')
                if [call[k] for k in ('sequence','a','b','result')]!=[sequence,a,b,answer]:
                    raise ValueError('Observed call is out of order or differs from fixture')
                calls.append(call)
                time.sleep(.18)
            script.unload()
            unloaded=True
            session.detach()
            if not detached.wait(3) or reasons!=['application-requested']:
                raise RuntimeError('Explicit Frida detach event unconfirmed')
            detached_utc=time.time()
            owner.require_owned(child)
            child.stdin.write(b'P')
            after=struct.unpack('<i',child.stdout.read(4))[0]
            child.stdin.write(b'Q')
            exit_code=child.wait(timeout=3)
            if not messages.empty() or overflow.is_set() or after!=POST_DETACH or exit_code!=0:
                raise ValueError('Unexpected events, arithmetic or exit after detach')
            # v1 still uses its original contract and test seams.
            trace=(trace_document(operation,identity,calls,digest) if version!='1'
                   else trace_document(operation,identity,calls))
            result=dict(trace=trace,trace_sha256=fingerprint(trace),target=identity,job_id=child.job_id,
                hook=hook,script_sha256=script_sha,script_version=version,frida_version=frida.__version__,
                attach_utc=attached_utc,detach_utc=detached_utc,fixture_results=answers,post_detach_result=after,
                coverage=dict(events=len(calls),dropped=0,truncated=False,timed_out=False,script_errors=0),
                cleanup=dict(script_unloaded=True,session_detached=True,detached_reason=reasons[0],
                    process_exit_code=exit_code,process_exit_verified=True,post_detach_events=0))
        except Exception as exc:
            error=type(exc).__name__+': '+str(exc)[:250]
        finally:
            if script is not None and not unloaded and not detached.is_set():
                try:
                    script.unload()
                    unloaded=True
                except Exception:
                    pass
            if session is not None and not detached.is_set():
                try:
                    session.detach()
                except Exception:
                    pass
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=3)
            exit_code=child.poll()
            child.close()
            if attach_completed and not detached.is_set():
                detached.wait(1)
            cleanup=dict(process_exit_verified=exit_code is not None,process_exit_code=exit_code,
                         script_unloaded=unloaded,detached_reason=reasons[0] if reasons else None,
                         attach_outcome_known=not attach_attempted or (attach_completed and detached.is_set()))
            report(audit='frida_cleanup',payload=cleanup)
        if result is None:
            result=dict(failure=error or 'No verified observation',**cleanup)
        return result


def holdout(target_path, operation):
    platform=get_platform()
    owner=platform.processes
    with pinned_read(platform.storage,target_path,65536,private=True) as (path,raw):
        if path.name.casefold()!='input.exe' or hashlib.sha256(raw).hexdigest()!=SEMANTIC_SHA256:
            raise PermissionError('Independent oracle requires the approved v2 fixture')
        child=owner.spawn([str(path)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL,cwd=Path.cwd(),cpu_seconds=5,
                          memory_bytes=128*1024**2,max_processes=1)
        try:
            identity=owner.require_owned(child)
            if (identity['session_id']!=0 or identity['image_path_sha256']
                    !=hashlib.sha256(str(path).casefold().encode()).hexdigest()):
                raise PermissionError('Oracle target identity mismatch')
            emit(audit='frida_owned_target',payload=dict(identity=identity,job_id=child.job_id))
            rows=[]
            for a,b in CASES:
                owner.require_owned(child)
                child.stdin.write(b'V'+struct.pack('<ii',a,b))
                rows.append([a,b,struct.unpack('<i',child.stdout.read(4))[0]])
            child.stdin.write(b'Q')
            code=child.wait(timeout=3)
            if code!=0 or child.stdout.read(1):
                raise ValueError('Oracle exit or output mismatch')
            emit(audit='frida_cleanup',payload=dict(process_exit_verified=True,process_exit_code=code))
            return dict(schema='rea.fixture-holdout/1',target_sha256=SEMANTIC_SHA256,
                operation_id=operation,method='owned-stdio-without-instrumentation',
                target=identity,job_id=child.job_id,exit_code=code,cases=rows,
                inputs_sha256=fingerprint(CASES))
        finally:
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=3)
            child.close()


def main(argv):
    target,operation,*mode=argv
    if mode not in ([],['--holdout']):
        raise ValueError('Unknown owned fixture mode')
    if not re.fullmatch('[0-9a-f]{64}',operation):
        raise ValueError('Immutable operation identity required')
    if mode:
        emit(result=holdout(Path(target),operation))
        return
    site=Path(sys.executable).parent/'frida-site'
    sys.path.insert(0,str(site))
    import frida
    if frida.__version__!=FRIDA_VERSION or not Path(frida.__file__).is_relative_to(site):
        raise RuntimeError('Frida native runtime version or source changed')
    emit(result=instrument(frida,Path(target),operation))


if __name__=='__main__':
    main(sys.argv[1:])
