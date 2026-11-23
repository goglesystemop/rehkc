"""Opt-in one-POST LM Studio role-call interruption, never a benchmark.

Controlled local preconditions + real byte verification admit one REAL model
call. No native engine or target is run. Only the child worker is SIGKILLed,
and only after server token-generation telemetry while its HTTP read is pending.
"""
import argparse
from contextlib import closing
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import signal
import sqlite3
import subprocess
import sys
import time
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]


def digest(value): return hashlib.sha256(value).hexdigest()
def append(path, value):
    with path.open('a') as f:
        f.write(json.dumps(dict(time_ns=time.time_ns(),pid=os.getpid(),**value))+'\n');f.flush();os.fsync(f.fileno())
def lines(path): return [json.loads(s) for s in path.read_text().splitlines()] if path.exists() else []


def observed_policy(policy,marker):
    # LM Studio truncates each logged message to its first/last ~50 chars.
    # Trusted inert correlation text is pinned in the operator test config;
    # no reply, timing pause, generation result or model setting is fabricated.
    if len(marker)>48:raise ValueError('Marker must survive server log prefix truncation')
    return marker+'\n'+policy


def generation(text, marker):
    """Conservative: reject ambiguous concurrent POSTs or completed generations."""
    posts=list(re.finditer(r'Received request: POST to /v1/chat/completions',text))
    if len(posts)!=1 or marker not in text[posts[0].end():]:return None
    start=text.index(marker,posts[0].end())
    launch=re.search(r'slot launch_slot_.*?task\s+(\d+)\s*\|\s*processing task',text[start:])
    if not launch:return None
    tail=text[start+launch.end():];task=int(launch[1])
    terminal=('Generated prediction:','stop processing:','prompt eval time =','Stopping generation','Client disconnected')
    if any(s in tail for s in terminal):return None
    progress=re.search(r'task\s+'+str(task)+r'\s*\|\s*n_gen\s*=\s*([1-9][0-9]*)',tail)
    if not progress:return None
    return dict(task=task,generated_tokens=int(progress[1]),marker=marker,
                launch=launch[0],progress=progress[0],other_posts=0)


def snapshot(path, run):
    with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True,timeout=.1)) as db:
        db.row_factory=sqlite3.Row
        data={}
        for table in ('evidence','durable_tasks','durable_attempts','durable_checkpoints','durable_imports'):
            data[table]=[dict(row) for row in db.execute('SELECT * FROM '+table+' WHERE run=? ORDER BY 1,2',(run,))]
        data['run']=dict(db.execute('SELECT * FROM durable_runs WHERE id=?',(run,)).fetchone())
        data['integrity']=db.execute('PRAGMA integrity_check').fetchone()[0]
    return data


def pending(snap,role='closing'):
    checkpoints={r['key'] for r in snap['durable_checkpoints']}
    actual_role='critic' if role=='closing' else 'analyst' if role=='metered-analyst' else role
    task='decision/'+actual_role+'/0'
    issued='issued-closure' if role=='closing' else 'issued-initial' if role=='metered-analyst' else 'issued-initial-1'
    return (snap['integrity']=='ok' and
        'decision-response/'+task+'/'+issued in checkpoints and
        'decision-response/'+task+'/outcome-0' not in checkpoints and
        (role!='closing' or 'critic-closure/result' not in checkpoints) and
        (role!='metered-analyst' or any(t['id'].startswith('routing-call/') and t['state']=='running' and
            t['receipt'] is None for t in snap.get('durable_tasks',[]))) and
        not any(r['kind']=='agent_decision' and json.loads(r['payload']).get('request_id') is not None
                for r in snap['evidence']))


def worker(work, marker, resume, role='closing'):
    from rea_claims import collect
    from rea_critic_closure import close_no_actions
    from rea_durable_analysis import registry_for,local_authority
    from rea_llm_orchestration import LlmAnalysis
    from rea_model_adapter import LocalModelAdapter
    from rea_orchestrator import EvidenceStore
    from rea_run_coordinator import RunCoordinator
    from rea_task_contract import TaskContract
    from rea_task_store import RecoveryRequired
    from test_claim_validation import claim
    store=EvidenceStore(work/'state.sqlite')
    model=LocalModelAdapter('lmstudio','http://127.0.0.1:1234','gemma4-12b',context=16384,output_tokens=1024)
    target=work/'known.elf'
    contract=TaskContract.create(digest(target.read_bytes()),[dict(procedure='checksum',arguments=[3])]).document
    goal='Evaluate the finite checksum(3) claim using independent evidence; general equivalence is unverified. Test correlation '+marker
    policy=None
    if role=='metered-analyst':
        from rea_decision_routing import decision_policy,DecisionRouter
        policy=decision_policy(dict(schema='rea.decision-routing/1',profiles=[dict(id='same-primary-only',
            provider='lmstudio',base=model.base,model=model.model,family='gemma',tasks=['analysis'],
            context=16384,memory_mib=0,allow_load=False,priority=0,cost_per_call_micros=0)],
            limits=dict(models=1,model_calls=12,tokens=1048576,seconds=120,cost_micros=0),
            resource_directory=str(work/'model-locks'),cloud_consent=None,cloud_auth_directory=None))
    registry=registry_for(model=model,decision_policy=policy)
    configuration=dict(model=model.identity,goal=goal,task_contract=contract,purpose='functional_validation',
                       transport_observer=dict(version='role-inflight/3',policy_prefix=marker,role=role))
    if policy:configuration['decision_routing']=policy
    c=RunCoordinator(target,store,registry,local_authority(registry),run_id=resume,
        configuration=configuration,
        window_seconds=120,budgets=dict(tokens=1048576,active_ms=14400000))
    loop=LlmAnalysis(c.master,model,None,goal)
    if policy:loop.decision_router=DecisionRouter(c,model,policy)
    loop.policy=observed_policy(loop.policy,marker)
    def seed():
        # Explicit test preconditions, never presented as real earlier LLM calls.
        decision=dict(rationale='Controlled test precondition: independent validation was pending.',
                      evidence_refs=[loop.contract_ref],hypotheses=[],actions=[],assessment='insufficient',claims=[])
        critic=c.master.record('critic','agent_decision',dict(role='critic',decision=decision,
            fixture='controlled_precondition_not_a_model_response',task_contract_sha256=loop.contract.digest))
        value=dict(decision,claims=[claim(expected=18,refs=[loop.contract_ref])])
        source_role='planner' if role in ('analyst','metered-analyst') else 'analyst'
        analyst=c.master.record(source_role,'agent_decision',dict(role=source_role,decision=value,
            fixture='controlled_precondition_not_a_model_response',task_contract_sha256=loop.contract.digest))
        return dict(critic=decision,critic_id=critic,analyst_id=analyst)
    pre=c.once('inflight/preconditions',seed)
    collect(loop)
    actual_role='critic' if role=='closing' else 'analyst' if role=='metered-analyst' else role
    task='decision/'+actual_role+'/0'
    (work/'worker-ready.json').write_text(json.dumps(dict(pid=os.getpid(),ppid=os.getppid(),run_id=c.run_id,
        target_sha256=c.master.digest,task=task,role=role,marker=marker)))
    request=http.client.HTTPConnection.request;response=http.client.HTTPConnection.getresponse
    complete=LocalModelAdapter.complete
    def sent(conn, method, url, *args, **kwargs):
        own=method=='POST' and url=='/v1/chat/completions' and conn.host=='127.0.0.1' and conn.port==1234
        conn._ankare_observed_post=own
        if own and resume:
            append(work/'network-events.jsonl',dict(event='forbidden_resume_post_attempt'))
            raise AssertionError('Resume attempted to resend ambiguous model call')
        result=request(conn,method,url,*args,**kwargs)
        if own:
            body=kwargs.get('body',args[0] if args else None)
            raw=body.encode() if isinstance(body,str) else body
            assert marker.encode() in raw
            append(work/'network-events.jsonl',dict(event='http_post_sent',body_sha256=digest(raw),
                body_bytes=len(raw),local=list(conn.sock.getsockname()),peer=list(conn.sock.getpeername()),
                model=json.loads(raw)['model'],stream=json.loads(raw)['stream'],run_id=c.run_id,task=task))
        return result
    def waiting(conn,*args,**kwargs):
        own=getattr(conn,'_ankare_observed_post',False)
        if own:append(work/'network-events.jsonl',dict(event='http_response_wait_entered'))
        result=response(conn,*args,**kwargs)
        if own:append(work/'network-events.jsonl',dict(event='http_response_headers_received',status=result.status))
        return result
    def generated(adapter,*args,**kwargs):
        if resume:
            append(work/'network-events.jsonl',dict(event='forbidden_resume_complete_attempt'))
            raise AssertionError('Resume attempted new inference')
        result=complete(adapter,*args,**kwargs)
        append(work/'network-events.jsonl',dict(event='model_response_returned'))
        return result
    try:
        recovery_reason=None
        with patch.object(http.client.HTTPConnection,'request',sent),patch.object(http.client.HTTPConnection,'getresponse',waiting),patch.object(LocalModelAdapter,'complete',generated):
            if role=='closing':result=close_no_actions(loop,pre['critic'],pre['critic_id'])
            else:
                try:result=loop.decide(actual_role,'Evaluate the bounded shared evidence and requested function/input. '
                    'Give a cited structured decision; choose no actions. General equivalence is unverified.',
                    allowed_actions=[],required_refs=(pre['critic_id'],pre['analyst_id']))
                except RecoveryRequired as exc:
                    if role!='metered-analyst':raise
                    recovery_reason=str(exc);result=(None,None)
        summary=dict(run_id=c.run_id,role=role,task=task,
                     status=loop.closure_result['state'] if role=='closing' else 'unresolved' if result[0] is None else 'completed',
                     goal_verified=False,closure=loop.closure_result,decision=result[0],decision_ref=result[1],
                     recovery_reason=recovery_reason,
                     returned_original_critic=result==(pre['critic'],pre['critic_id']))
        (work/('resume-result.json' if resume else 'natural-result.json')).write_text(json.dumps(summary,indent=2))
    finally:
        # A handled uncertainty is not a completed analysis goal.
        c.close(completed=False,reason='Narrow inflight test; unresolved response retained');store.close()


def main():
    from task_contract_live import loaded
    from test_claim_validation import SOURCE
    import uuid
    p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--server-log',type=Path,required=True)
    p.add_argument('--role',choices=['closing','planner','analyst','metered-analyst'],default='closing');a=p.parse_args()
    work=a.work.resolve();work.mkdir(mode=0o700,exist_ok=False)
    try:pin=loaded()
    except Exception as exc:
        (work/'proof.json').write_text(json.dumps(dict(status='blocked',reason=str(exc),model_load_attempted=False)));return
    (work/'model-before.json').write_text(json.dumps(pin,indent=2))
    (work/'known.c').write_text(SOURCE)
    subprocess.run(['cc','-O0','-no-pie','-o',str(work/'known.elf'),str(work/'known.c')],check=True,capture_output=True)
    marker='ANKARE_INFLIGHT_'+uuid.uuid4().hex
    log=a.server_log.resolve();offset=log.stat().st_size
    def tail():
        with log.open('rb') as f:f.seek(offset);return f.read(256*1024).decode(errors='replace')
    trace=work/'worker-network.trace'
    argv=['strace','-f','-ttt','-s','160','-e','trace=network','-e','signal=SIGKILL','-o',str(trace),
          sys.executable,'-B',str(Path(__file__).resolve()),'--worker',str(work),marker,'-',a.role]
    env=dict(os.environ,REHKC_DATA_DIR=str(work/'data'),REHKC_CONFIG_DIR=str(work/'config'),REHKC_TOOLS_DIR=str(work/'tools'),PYTHONDONTWRITEBYTECODE='1')
    with (work/'worker.stdout').open('wb') as out,(work/'worker.stderr').open('wb') as err:
        process=subprocess.Popen(argv,stdout=out,stderr=err,env=env)
    proof=dict(status='not_exercised',role=a.role,scope='One real '+a.role+' inference; controlled local preconditions, no native engine',
               marker=marker,server_log=str(log),server_log_offset=offset,model='gemma4-12b')
    before=None;ready=None;cut=False
    try:
        deadline=time.monotonic()+110
        while process.poll() is None and time.monotonic()<deadline:
            ready_path=work/'worker-ready.json'
            if not ready_path.exists():time.sleep(.02);continue
            ready=json.loads(ready_path.read_text());events=lines(work/'network-events.jsonl')
            active=generation(tail(),marker)
            if active and any(e['event']=='http_response_wait_entered' for e in events) and not any(e['event'] in ('http_response_headers_received','model_response_returned') for e in events):
                before=snapshot(work/'state.sqlite',ready['run_id'])
                if not pending(before,a.role):break
                # Check immediately again; never kill a recorded/finished reply.
                if generation(tail(),marker) is None:continue
                if any(e['event']=='http_response_headers_received' for e in lines(work/'network-events.jsonl')):continue
                assert ready['ppid']==process.pid and Path('/proc/'+str(ready['pid'])).exists()
                sent_events=[e for e in events if e['event']=='http_post_sent'];assert len(sent_events)==1
                (work/'pre-cut.json').write_text(json.dumps(before,indent=2))
                proof.update(status='cut_pending',worker=ready,server_generation=active,
                    sent=sent_events[0],signal_sent_ns=time.time_ns(),response_headers_seen=False,
                    durable_outcome_present=False,request=argv)
                os.kill(ready['pid'],signal.SIGKILL);cut=True
                process.wait(timeout=10);proof['tracer_exit_code']=process.returncode
                proof['signal_observed_ns']=time.time_ns();break
            time.sleep(.02)
        if not cut:
            # Do not manufacture a pending response by pausing receipt code.
            process.wait(timeout=135)
            proof.update(status='not_exercised',reason='No unambiguous server-token-generation/pending-read cut window observed',exit_code=process.returncode)
            return
        evidence_lines=[s for s in tail().splitlines() if marker in s or
            any(t in s for t in ('Received request: POST','Running chat completion','launch_slot_','n_gen =','n_gen = ',
                                 'print_timing','stop processing','disconnect','Stopping generation','Generated prediction:'))]
        (work/'server-cut-excerpt.log').write_text('\n'.join(evidence_lines)+'\n')
        killed=snapshot(work/'state.sqlite',ready['run_id']);assert pending(killed,a.role)
        (work/'post-kill.json').write_text(json.dumps(killed,indent=2))
        assert not any(e['event'] in ('http_response_headers_received','model_response_returned') for e in lines(work/'network-events.jsonl'))
        initial_events=lines(work/'network-events.jsonl');checks=[];previous=None
        for repeat in range(2):
            with (work/f'resume-{repeat}.stdout').open('wb') as out,(work/f'resume-{repeat}.stderr').open('wb') as err:
                resumed=subprocess.run([sys.executable,'-B',str(Path(__file__).resolve()),'--worker',str(work),marker,ready['run_id'],a.role],stdout=out,stderr=err,env=env,timeout=30)
            assert resumed.returncode==0,(work/f'resume-{repeat}.stderr').read_text()
            after=snapshot(work/'state.sqlite',ready['run_id']);result=json.loads((work/'resume-result.json').read_text())
            assert result['status']=='unresolved' and result['goal_verified'] is False
            assert lines(work/'network-events.jsonl')==initial_events,'Fresh inference attempted on resume'
            old_evidence={r['id']:r for r in before['evidence']};now={r['id']:r for r in after['evidence']}
            assert all(now[i]==row for i,row in old_evidence.items())
            old_cp={(r['key'],r['revision']):r for r in before['durable_checkpoints']};cp={(r['key'],r['revision']):r for r in after['durable_checkpoints']}
            assert all(cp[k]==v for k,v in old_cp.items())
            for task in before['durable_tasks']:
                if task['state']=='completed':assert next(t for t in after['durable_tasks'] if t['id']==task['id'])==task
            assert json.loads(after['run']['consumed'])['model_calls']==json.loads(before['run']['consumed'])['model_calls']==1
            if previous is not None:
                for table in ('evidence','durable_attempts','durable_checkpoints','durable_imports'):assert after[table]==previous[table],table
                if a.role!='metered-analyst':assert after['durable_tasks']==previous['durable_tasks']
                else:
                    # The exhausted local wrapper may move failed→approval_required.
                    # That reconciliation is not another inference or task attempt.
                    assert [{k:v for k,v in t.items() if k not in ('state','error')} for t in after['durable_tasks']]==[{k:v for k,v in t.items() if k not in ('state','error')} for t in previous['durable_tasks']]
            checks.append(dict(repeat=repeat,result=result,model_posts=1,model_reservations=1,
                               evidence_count=len(after['evidence']),task_attempts={t['id']:t['attempts'] for t in after['durable_tasks']}))
            (work/f'after-resume-{repeat}.json').write_text(json.dumps(after,indent=2));previous=after
        assert loaded()==pin
        # Observe only this request's server tail, never alter the server.
        (work/'server-after-resume-excerpt.log').write_text('\n'.join(s for s in tail().splitlines() if
            marker in s or any(t in s for t in ('Running chat completion','launch_slot_','n_gen =','print_timing','stop processing','disconnect','Stopping generation','Generated prediction:')))+'\n')
        proof.update(status='passed',run_id=ready['run_id'],resumes=checks,http_posts=1,model_config_unchanged=True,
                     cut_kind='Real server token generation and pending original HTTP read, before response receipt',
                     prior_scenario='Previous test killed only after accepted closing outcome/final checkpoint; different boundary')
    finally:
        (work/'proof.json').write_text(json.dumps(proof,ensure_ascii=False,indent=2))
        print(json.dumps(dict(status=proof['status'],run_id=proof.get('run_id'),reason=proof.get('reason'))),flush=True)


if __name__=='__main__':
    if '--worker' in sys.argv:worker(Path(sys.argv[2]),sys.argv[3],None if sys.argv[4]=='-' else sys.argv[4],sys.argv[5] if len(sys.argv)>5 else 'closing')
    else:main()
