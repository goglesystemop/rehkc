"""Trusted, inert native CHILD fixture for real ownership/crash tests. Not an LLM tool.

Only test-controlled files in a private temporary directory are touched. Its small
child process records a dispatch and waits for a release file, then returns JSON.
No user binary or command is executed.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'app'))
from rea_lab_execution import run_gateway,run_executor
from rea_lab_worker import NativeOperationFailed
from rea_operations import Operation,OperationRegistry
from rea_model_adapter import object_schema


def discover(master,invocation):master.check();return {'ready':True}


def backend(config):
    directory=Path(config['fixture']);registry=OperationRegistry()
    def execute(ctx,parameters):
        task=parameters['procedure'];release=directory/(task+'.release')
        command=[sys.executable,str(Path(__file__).resolve()),'native','--directory',str(directory),'--task',task]
        child=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1'))
        try:
            while child.poll() is None:
                ctx.check();time.sleep(.01)
            out,err=child.communicate(timeout=2)
            if child.returncode:raise NativeOperationFailed('fixture child final exit '+str(child.returncode))
            result=json.loads(out);assert result['task']==task
            return dict(engine='fixture',result=result)
        finally:
            if child.poll() is None:child.terminate();child.wait(timeout=3)
    registry.register(Operation('analysis.fixture','1',object_schema({'procedure':{'type':'string','pattern':'^[a-z]+$','maxLength':32}}),
        execute,effect='temporary',resource='fixture',discover=discover))
    return None,registry


def main():
    p=argparse.ArgumentParser();p.add_argument('command',choices=['serve','executor','native']);p.add_argument('--config',type=Path)
    p.add_argument('--directory',type=Path);p.add_argument('--task')
    p.add_argument('--pause-ready',action='store_true');a=p.parse_args()
    if a.command=='serve':
        if a.pause_ready:
            from rea_lab_platform import get_platform
            lifecycle=get_platform().lifecycle
            original_notify=lifecycle.notify
            def notify(state):
                if state=='ready':
                    (a.config.parent/'control-notifying').touch()
                    deadline=time.monotonic()+8
                    while not (a.config.parent/'control-notified').exists():
                        if time.monotonic()>=deadline:
                            raise TimeoutError('Control readiness test was not released')
                        time.sleep(.01)
                original_notify(state)
            lifecycle.notify=notify
        return run_gateway(a.config,command=[sys.executable,str(Path(__file__).resolve()),'executor','--config',str(a.config.resolve())])
    if a.command=='executor':return run_executor(a.config,backend)
    with (a.directory/'dispatches.jsonl').open('a') as f:
        f.write(json.dumps(dict(task=a.task,pid=os.getpid()))+'\n');f.flush();os.fsync(f.fileno())
    until=time.monotonic()+15
    while not (a.directory/(a.task+'.release')).exists():
        if time.monotonic()>until:return 5
        time.sleep(.01)
    print(json.dumps(dict(task=a.task,value=7)),flush=True)
    return 0


if __name__=='__main__':raise SystemExit(main())
