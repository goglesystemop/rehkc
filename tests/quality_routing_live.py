"""Actual configured-model escalation from a preserved real failed-model run.

No rewritten responses, native dispatch or target execution. SIGKILL gates only
the test process after a committed model receipt or completed child decision.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import time
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app')]
from rea_model_adapter import LocalModelAdapter
from rea_operations import fingerprint
from rea_orchestrator import EvidenceStore
from rea_quality_routing import route
from rea_run_coordinator import RunCoordinator


def snapshot(path):
    db=sqlite3.connect(path)
    try:
        tables=['evidence','durable_tasks','durable_attempts','durable_checkpoints','durable_imports']
        result={t:fingerprint(list(db.execute('SELECT * FROM '+t+' ORDER BY rowid'))) for t in tables}
        result['consumed']=list(db.execute('SELECT id,consumed FROM durable_runs ORDER BY id'))
        return result
    finally:db.close()


def child(a):
    store=EvidenceStore(a.work/'state.sqlite');source=EvidenceStore(a.source_state)
    execute=RunCoordinator.execute;request=LocalModelAdapter.request
    def traced(adapter,path,payload,check=lambda:None,timeout=120):
        if path in ('/v1/chat/completions','/api/chat'):
            with (a.work/'http-dispatch.jsonl').open('a') as f:
                f.write(json.dumps(dict(model=adapter.model,path=path,request_sha256=fingerprint(payload)))+'\n')
                f.flush();os.fsync(f.fileno())
        return request(adapter,path,payload,check,timeout)
    def gated(c,task,invocation,**kw):
        value=execute(c,task,invocation,**kw)
        match=(a.cut=='call' and invocation.operation=='routing.inference' and
            isinstance(value.get('response',{}).get('value'),dict) and 'claims' in value['response']['value']) or (
                a.cut=='decision' and invocation.operation=='agent.decision')
        if match and not (a.work/'killed').exists():
            run=c.run_id if a.cut=='call' else c.journal.run(c.run_id)['document']['configuration']['configuration']['parent_run']
            (a.work/'ready.json').write_text(json.dumps(dict(run_id=run,task=task,cut=a.cut)))
            while True:time.sleep(.05)
        return value
    try:
        with patch.object(LocalModelAdapter,'request',traced),patch.object(RunCoordinator,'execute',gated):
            result=route(a.target,store,source,a.source_run,json.loads(a.policy.read_text()),resume=a.resume)
        (a.work/'result.json').write_text(json.dumps(result,ensure_ascii=False,indent=2))
    finally:source.close();store.close()


def main(a):
    a.work.mkdir(mode=0o700,parents=True,exist_ok=False)
    original=snapshot(a.source_state);source_sha=hashlib.sha256(a.source_state.read_bytes()).hexdigest()
    args=[sys.executable,'-B',__file__,'--child','--target',str(a.target),'--source-state',str(a.source_state),
        '--source-run',a.source_run,'--policy',str(a.policy),'--work',str(a.work),'--cut',a.cut]
    with (a.work/'first.log').open('w') as log:
        worker=subprocess.Popen(args,stdout=log,stderr=log)
        try:
            deadline=time.monotonic()+600
            while not (a.work/'ready.json').exists():
                if worker.poll() is not None:raise RuntimeError('Worker stopped before cut: '+(a.work/'first.log').read_text()[-2000:])
                if time.monotonic()>deadline:raise TimeoutError('Live receipt gate deadline')
                time.sleep(.1)
            ready=json.loads((a.work/'ready.json').read_text());worker.kill();worker.wait(timeout=10)
        finally:
            if worker.poll() is None:worker.kill();worker.wait(timeout=10)
    (a.work/'killed').touch();before=(a.work/'http-dispatch.jsonl').read_text().splitlines()
    run=subprocess.run([*args,'--resume',ready['run_id']],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=600)
    (a.work/'resume.log').write_bytes(run.stdout)
    if run.returncode:raise RuntimeError('Resume failed: '+run.stdout.decode(errors='replace')[-2000:])
    result=json.loads((a.work/'result.json').read_text());after=(a.work/'http-dispatch.jsonl').read_text().splitlines()
    assert before==after,'Completed model response was dispatched again'
    stable=snapshot(a.work/'state.sqlite')
    for index in range(2):
        run=subprocess.run([*args,'--resume',ready['run_id']],capture_output=True,timeout=600)
        (a.work/f'repeat-{index}.log').write_bytes(run.stdout+run.stderr)
        assert run.returncode==0,(run.stdout+run.stderr).decode()[-2000:]
        assert snapshot(a.work/'state.sqlite')==stable,'Repeated resume changed analysis state'
    assert (a.work/'http-dispatch.jsonl').read_text().splitlines()==before
    assert snapshot(a.source_state)==original,'Source evidence/history changed'
    assert hashlib.sha256(a.source_state.read_bytes()).hexdigest()==source_sha
    db=sqlite3.connect(a.work/'state.sqlite')
    try:
        invocations=[json.loads(r[0])['invocation']['operation'] for r in db.execute('SELECT spec FROM durable_tasks')]
        assert not any(x.startswith('analysis.') for x in invocations)
        refs=list(db.execute("SELECT id,run,kind FROM evidence WHERE kind IN ('model_transition_result','claim_verdict','narrative_report','routing_inference_receipt')"))
    finally:db.close()
    proof=dict(run_id=result['run_id'],source_run=a.source_run,target=str(a.target),target_sha256=result['target_sha256'],
        quality_resolved=result['quality_resolved'],attempts=result['attempts'],cut=ready,sigkill=True,
        http_dispatches=[json.loads(x) for x in before],repeat_resume_unchanged=True,source_unchanged=True,
        native_dispatches=0,goal_verified=result['goal_verified'],budget=result['budget'],evidence=refs)
    (a.work/'proof.json').write_text(json.dumps(proof,ensure_ascii=False,indent=2))
    print(json.dumps(dict(run_id=result['run_id'],quality_resolved=result['quality_resolved'],
        http_dispatches=len(before),native_dispatches=0,resume='no repeated inference',source_unchanged=True)),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--child',action='store_true');p.add_argument('--target',type=Path,required=True)
    p.add_argument('--source-state',type=Path,required=True);p.add_argument('--source-run',required=True)
    p.add_argument('--policy',type=Path,required=True);p.add_argument('--work',type=Path,required=True)
    p.add_argument('--cut',choices=['call','decision'],default='call');p.add_argument('--resume')
    a=p.parse_args()
    for k in ('target','source_state','policy','work'):setattr(a,k,getattr(a,k).resolve())
    if a.child:child(a)
    else:main(a)
