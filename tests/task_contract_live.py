"""Opt-in single-Gemma/Ghidra functional check, never a tournament runner.

Records real responses unchanged. SIGKILL is only after our Ghidra pool has
closed and the final checkpoint exists. No VM/installed-desktop operations.
"""
import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.request
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]


def append(path,value):
    with path.open('a') as f:f.write(json.dumps(value,ensure_ascii=False)+'\n')


def loaded():
    with urllib.request.urlopen('http://127.0.0.1:1234/api/v1/models',timeout=10) as r:catalog=json.load(r)
    instances=[i for m in catalog.get('models',[]) if m.get('key')=='gemma4-12b' for i in m.get('loaded_instances',[])
               if i.get('id')=='gemma4-12b']
    if len(instances)!=1:raise RuntimeError('Gemma not already loaded; automatic loading refused')
    return instances[0]


def child(work,gate,args):
    from rea_agent_tools import AgentTools
    from rea_analysis import StaticAnalysis
    from rea_llm_orchestration import main
    from rea_model_adapter import LocalModelAdapter
    from rea_run_coordinator import RunCoordinator
    assert args[args.index('--model')+1]=='gemma4-12b' and '--functional-only' in args
    assert not any(s in args for s in ('--decision-policy','--quality-policy','--allow-cloud','--lab-config'))
    pin=json.loads((work/'model-before.json').read_text());context=threading.local();coordinators=[];held=False
    old_complete=LocalModelAdapter.complete;old_request=LocalModelAdapter.request
    old_execute=RunCoordinator.execute;old_native=AgentTools.execute;old_close=AgentTools.close;old_command=StaticAnalysis.command
    def execute(c,key,invocation,**kw):
        if c not in coordinators:coordinators.append(c)
        previous=getattr(context,'operation',None);context.operation=c.run_id+'/'+key
        try:return old_execute(c,key,invocation,**kw)
        finally:context.operation=previous
    def request(a,path,payload,check=lambda:None,timeout=120):
        assert a.model=='gemma4-12b' and path=='/v1/chat/completions'
        append(work/'http.jsonl',dict(path=path,model=a.model,operation=getattr(context,'operation',None)))
        return old_request(a,path,payload,check,timeout)
    def complete(a,messages,schema,**kw):
        if '--resume' in args:
            append(work/'resume-rejected-dispatch.jsonl',dict(kind='model'))
            raise AssertionError('Completed functional decision attempted fresh inference on resume')
        assert a.model=='gemma4-12b' and loaded()==pin
        response=old_complete(a,messages,schema,**kw)
        append(work/'responses.jsonl',dict(role=json.loads(messages[-1]['content'])['role'],response=response))
        return response
    def native(t,ctx,action):
        if '--resume' in args:
            append(work/'resume-rejected-dispatch.jsonl',dict(kind='native',action=action))
            raise AssertionError('Completed native operation attempted redispatch on resume')
        append(work/'native.jsonl',dict(action=action,target_sha256=ctx.master.digest,operation=getattr(context,'operation',None)))
        return old_native(t,ctx,action)
    def command(t,*a,**kw):
        if kw.get('operation')=='Independent claim disassembly':append(work/'decoder.jsonl',dict(operation=getattr(context,'operation',None)))
        return old_command(t,*a,**kw)
    def close(t):
        nonlocal held
        result=old_close(t)
        append(work/'cleanup.jsonl',dict(confirmed=result,child_pids=[dict(pid=c.process.pid,exit_code=c.process.poll()) for c in t.clients]))
        if gate and not held and result:
            c=next((c for c in coordinators if c.journal.load_checkpoint(c.run_id,'llm-final') is not None),None)
            if c:
                held=True;(work/'ready.json').write_text(json.dumps(dict(run_id=c.run_id,cleanup=True,pid=os.getpid())))
                while not (work/'release').exists():time.sleep(.1)
        return result
    with (patch.object(RunCoordinator,'execute',execute),patch.object(LocalModelAdapter,'request',request),
          patch.object(LocalModelAdapter,'complete',complete),patch.object(AgentTools,'execute',native),
          patch.object(AgentTools,'close',close),patch.object(StaticAnalysis,'command',command)):
        main(args,static_ui=True)


def lines(path):return [json.loads(s) for s in path.read_text().splitlines()] if path.exists() else []


def wait_state(path,run,timeout=5):
    from rehkc_goal_state import read_state
    until=time.monotonic()+timeout
    while time.monotonic()<until:
        state=read_state(path)
        if state is not None:
            if state['run_id']!=run:raise ValueError('Foreign functional run')
            if state.get('report') is not None:return state
        time.sleep(.05)
    raise TimeoutError('Read-only final checkpoint snapshot is still busy/unready')


def snapshot(path,run):
    with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)) as c:
        result={}
        for name in ('evidence','durable_tasks','durable_attempts','durable_checkpoints','durable_imports'):
            rows=c.execute('SELECT * FROM '+name+' WHERE run=? ORDER BY 1',(run,)).fetchall()
            # Checkpoint envelopes include revision updates from the scheduler.
            # Evidence/receipts/task attempts must not be duplicated.
            result[name]=dict(count=len(rows),sha256=hashlib.sha256(json.dumps(rows,sort_keys=True).encode()).hexdigest())
        return result


def main():
    from test_claim_validation import SOURCE
    from rehkc_goal_state import read_state
    p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--engine',required=True)
    p.add_argument('--ghidra-install',type=Path);a=p.parse_args()
    work=a.work.resolve();work.mkdir(parents=True,mode=0o700,exist_ok=False)
    try:pin=loaded()
    except (OSError,RuntimeError) as exc:
        (work/'proof.json').write_text(json.dumps(dict(status='blocked',reason=str(exc),model_load_attempted=False)));return
    (work/'model-before.json').write_text(json.dumps(pin,ensure_ascii=False,indent=2))
    (work/'known.c').write_text(SOURCE)
    subprocess.run(['cc','-O0','-no-pie','-o',str(work/'known.elf'),str(work/'known.c')],check=True,capture_output=True)
    target=work/'known.elf';target_sha=hashlib.sha256(target.read_bytes()).hexdigest()
    base=[str(target),'--state',str(work/'state.sqlite'),'--engine',a.engine,'--goal',
        'Decompile checksum with the required engine. Answer exactly checksum(3) with a typed function_return claim, and cite the actual tool observation. No execution or whole-program equivalence.',
        '--provider','lmstudio','--base','http://127.0.0.1:1234','--model','gemma4-12b','--context','16384','--output-tokens','1024',
        '--timeout','900','--functional-only','--require-engine','ghidra','--procedure','checksum','--arguments','[3]']
    (work/'argv.json').write_text(json.dumps(base,ensure_ascii=False,indent=2))
    env=dict(os.environ,REHKC_CONFIG_DIR=str(work/'config'),REHKC_DATA_DIR=str(work/'data'),REHKC_TOOLS_DIR=str(work/'tools'),PYTHONDONTWRITEBYTECODE='1')
    if a.ghidra_install:
        if not (a.ghidra_install/'support/analyzeHeadless').is_file():raise ValueError('Existing Ghidra installation required')
        env['GHIDRA_INSTALL_DIR']=str(a.ghidra_install.resolve())
        (work/'test-environment.json').write_text(json.dumps(dict(GHIDRA_INSTALL_DIR=env['GHIDRA_INSTALL_DIR'],scope='test child processes only')))
    def spawn(label,args,gate=False):
        out=(work/(label+'.json')).open('wb');err=(work/(label+'.stderr')).open('wb')
        proc=subprocess.Popen([sys.executable,'-B',str(Path(__file__).resolve()),'--child',str(work),'gate' if gate else 'none',*args],stdout=out,stderr=err,env=env)
        out.close();err.close();return proc
    proc=spawn('interrupted',base+['--durable'],True)
    deadline=time.monotonic()+1000
    while not (work/'ready.json').exists() and proc.poll() is None:
        if time.monotonic()>deadline:
            proc.terminate();proc.wait(timeout=30);raise TimeoutError('Functional worker deadline')
        time.sleep(.2)
    if not (work/'ready.json').exists():
        (work/'proof.json').write_text(json.dumps(dict(status='failed',reason='No cleanup/final-checkpoint gate',exit_code=proc.wait())));return
    ready=json.loads((work/'ready.json').read_text());run=ready['run_id'];state=wait_state(work/'state.sqlite',run);report=state['report']
    coverage=report.get('task_contract',{}).get('coverage',{})
    if not coverage.get('satisfied'):
        (work/'release').write_text('finish');proc.wait(timeout=60)
        (work/'proof.json').write_text(json.dumps(dict(status='failed',reason='Task requirements not fulfilled; original result retained',run_id=run,report=report),ensure_ascii=False,indent=2));return
    observed=report['task_contract']['coverage']['observations']
    assert observed and all(o['engine']=='ghidra' and o['action']['procedure']=='checksum' for o in observed)
    counts={f:len(lines(work/f)) for f in ('http.jsonl','responses.jsonl','native.jsonl','decoder.jsonl')}
    before=snapshot(work/'state.sqlite',run)
    (work/'pre-cut.json').write_text(json.dumps(dict(run_id=run,counts=counts,snapshot=before,report=report),ensure_ascii=False,indent=2))
    assert ready['cleanup'] and all(c['confirmed'] for c in lines(work/'cleanup.jsonl'))
    proc.kill();proc.wait(timeout=5)
    checks=[]
    for repeat in range(3):
        child_proc=spawn('resume-'+str(repeat),base+['--resume',run]);rc=child_proc.wait(timeout=180)
        if rc!=0:raise RuntimeError('Resume failed; inspect preserved stderr '+str(repeat))
        resumed=json.loads((work/f'resume-{repeat}.json').read_text())
        after=snapshot(work/'state.sqlite',run);after_counts={f:len(lines(work/f)) for f in counts}
        assert after_counts==counts,(counts,after_counts)
        assert after['evidence']==before['evidence'] and after['durable_tasks']==before['durable_tasks']
        assert after['durable_attempts']==before['durable_attempts'] and after['durable_imports']==before['durable_imports']
        assert resumed['run_id']==run and resumed['task_contract']==report['task_contract']
        assert resumed['goal_verified'] is False
        checks.append(dict(repeat=repeat,counts=after_counts,snapshot=after,run_id=run))
    assert loaded()==pin
    rows=read_state(work/'state.sqlite')['evidence']
    assert not any(r['kind'] in ('model_evaluation_result','model_evaluation_finished','model_function_check') for r in rows)
    assert {r['agent'] for r in rows if r['kind']=='agent_decision'}>={'planner','analyst','critic'}
    failures=[dict(id=r['id'],reason=r['payload']['reason']) for r in rows if r['kind']=='model_failure']
    proof=dict(status='passed',purpose='functional_validation',run_id=run,target_sha256=target_sha,
        contract=report['task_contract'],model='gemma4-12b',model_config_unchanged=True,
        transport='/v1/chat/completions',counts=counts,model_failures=failures,
        roles={role:[r['id'] for r in rows if r['kind']=='agent_decision' and r['agent']==role] for role in ('planner','analyst','critic')},
        cleanup=lines(work/'cleanup.jsonl'),cut='SIGKILL of test worker after llm-final checkpoint and test-owned Ghidra cleanup',
        resumes=checks,goal_verified=False,new_tournament_results=0,
        note='One model family is not independent validation; only bounded ELF/objdump claims are independently checked.')
    (work/'proof.json').write_text(json.dumps(proof,ensure_ascii=False,indent=2))
    print(json.dumps(dict(status='passed',run_id=run,counts=counts,model_failures=failures)),flush=True)


if __name__=='__main__':
    if '--child' in sys.argv:child(Path(sys.argv[2]),sys.argv[3]=='gate',sys.argv[4:])
    else:main()
