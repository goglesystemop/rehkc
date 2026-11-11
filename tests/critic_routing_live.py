"""Real Llama/Gemma/Ghidra with explicitly controlled Critic faults and SIGKILL.
Original model replies remain intact in logs. No target executable is run.
"""
import argparse,copy,json,os,sqlite3,subprocess,sys,threading,time
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
from decision_repair_live import append,lines
from quality_routing_live import snapshot


def child(work,case,args):
    from rea_agent_tools import AgentTools
    from rea_analysis import StaticAnalysis
    from rea_claims import ABI
    from rea_llm_orchestration import LlmAnalysis,main
    from rea_model_adapter import LocalModelAdapter
    from rea_operations import fingerprint
    from rea_run_coordinator import RunCoordinator
    infer=LocalModelAdapter.complete;request=LocalModelAdapter.request;decide=LlmAnalysis.decide
    once=RunCoordinator.once;execute=RunCoordinator.execute;native=AgentTools.execute;command=StaticAnalysis.command
    trace=threading.local();procedure='transform' if case=='arithmetic' else 'classify' if case=='branch' else 'checksum'
    def inference(model,messages,schema,**kw):
        body=json.loads(messages[-1]['content']);role=body.get('role','probe')
        append(work/'adapter-calls.jsonl',dict(model=model.model,role=role,operation=getattr(trace,'operation',None)))
        response=infer(model,messages,schema,**kw)
        append(work/'real-responses.jsonl',dict(role=role,model=model.model,response=response))
        if model.model=='dolphin3.0-llama3.1-8b' and role=='critic' and 'rationale' in response['value']:
            original=copy.deepcopy(response);response=copy.deepcopy(response)
            if case=='arithmetic':response['value']['evidence_refs']=[999999999]
            else:
                observation=next(e['id'] for e in reversed(body['evidence']) if e['kind']=='tool_result')
                refs=list(dict.fromkeys([*body.get('decision_constraints',{}).get('required_evidence_refs',[]),observation]))
                response['value'].update(evidence_refs=refs,actions=[],assessment='sufficient',hypotheses=[],
                    rationale=f'{procedure}({2 if case=="branch" else 3}) = 15. This indicates a Ghidra decompiler inaccuracy.',
                    claims=[dict(kind='function_return',abi=ABI,procedure=procedure,arguments=[2 if case=='branch' else 3],
                        expected_return=15 if case=='branch' else 18,evidence_refs=[observation])])
            append(work/'controlled-faults.jsonl',dict(label='Controlled post-transport Critic mutation, NOT a spontaneous model error',
                case=case,original=original,rejected=response))
        return response
    def admitted(loop,role,instruction,**kw):
        if role in ('planner','analyst'):kw['allowed_actions']=[dict(operation='ghidra_decompile',procedure=procedure)]
        return decide(loop,role,instruction,**kw)
    def gate(c,where):
        if (work/'killed').exists():return
        deadline=time.monotonic()+60
        # Do not kill an unrelated, still-running parallel analyst-review call.
        while True:
            peers=[v for k,v in c.journal.tasks(c.run_id).items() if k.endswith('/analyst-review')]
            if peers and all(v['state']=='completed' for v in peers):break
            if time.monotonic()>deadline:raise TimeoutError('Parallel review did not finish before Critic cut')
            time.sleep(.05)
        (work/'ready.json').write_text(json.dumps(dict(run_id=c.run_id,where=where,operation=getattr(trace,'operation',None))))
        while True:time.sleep(.05)
    def checkpoint(c,key,callback,**kw):
        value=once(c,key,callback,**kw)
        if case=='branch' and key.startswith('critic-check/') and not key.endswith('/basis') and value.get('status')=='refuted_or_inconsistent':
            gate(c,'primary-validation')
        if case=='loop' and key=='stage/decision/critic/0/final' and value.get('imported'):gate(c,'critic-accepted')
        return value
    def operation(c,key,invocation,**kw):
        old=getattr(trace,'operation',None);trace.operation=c.run_id+'/'+key
        try:
            value=execute(c,key,invocation,**kw)
            response=value.get('response',{}) if isinstance(value,dict) else {}
            if (case=='arithmetic' and invocation.operation=='routing.inference' and getattr(trace,'role',None)=='critic'
                    and response.get('model')=='gemma4-12b' and 'rationale' in response.get('value',{})):
                gate(c,'candidate-receipt')
            return value
        finally:trace.operation=old
    def http(model,path,payload,check=lambda:None,timeout=120):
        if path in ('/v1/chat/completions','/api/chat'):
            body=json.loads(payload['messages'][-1]['content']);trace.role=body.get('role')
            append(work/'http-calls.jsonl',dict(model=model.model,role=trace.role,operation=getattr(trace,'operation',None),sha256=fingerprint(payload)))
        return request(model,path,payload,check,timeout)
    def decode(service,*a,**kw):
        if kw.get('operation')=='Independent claim disassembly':append(work/'decoder-calls.jsonl',dict(operation=getattr(trace,'operation',None)))
        return command(service,*a,**kw)
    def tool(tools,ctx,action):
        append(work/'native-calls.jsonl',dict(run_id=ctx.master.run_id,action=action));result=native(tools,ctx,action)
        if action['operation']=='ghidra_decompile':
            closed=tools.close();append(work/'cleanup.jsonl',dict(confirmed=closed))
            if not closed:raise RuntimeError('Owned Ghidra pool did not drain')
            tools._pool=None
        return result
    with patch.object(LocalModelAdapter,'complete',inference),patch.object(LocalModelAdapter,'request',http),\
        patch.object(LlmAnalysis,'decide',admitted),patch.object(RunCoordinator,'once',checkpoint),\
        patch.object(RunCoordinator,'execute',operation),patch.object(StaticAnalysis,'command',decode),patch.object(AgentTools,'execute',tool):
        main(args,static_ui=True)


def main(a):
    from goal_ui_live import SOURCES
    a.work.mkdir(mode=0o700,parents=True,exist_ok=False);results=[]
    for case,source,_ in SOURCES:
        if a.cases and case not in a.cases:continue
        work=a.work/case;work.mkdir(mode=0o700);(work/'sample.c').write_text(source);target=work/'sample.elf'
        subprocess.run(['cc','-g','-O0','-fno-inline','-no-pie','-o',str(target),str(work/'sample.c')],check=True)
        procedure='transform' if case=='arithmetic' else 'classify' if case=='branch' else 'checksum';inputs=[4] if case=='arithmetic' else [2,8] if case=='branch' else [3]
        goal=f'Analyze {procedure} with ghidra_decompile, procedure {procedure}. In critic state typed function_return claims for integer inputs {inputs}; ABI sysv_amd64_int32_1arg, causal evidence refs. State limited scope, no general equivalence.'
        args=[sys.executable,'-B',__file__,'--child',str(work),case,str(target),'--engine',str(a.engine),'--goal',goal,
            '--provider','lmstudio','--base','http://127.0.0.1:1234','--model','dolphin3.0-llama3.1-8b','--context','16384','--output-tokens','1024',
            '--timeout','1200','--state',str(work/'state.sqlite'),'--decision-policy',str(a.policy)]
        env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1',REHKC_DATA_DIR=str(work/'data'),REHKC_CONFIG_DIR=str(work/'config'),REHKC_TOOLS_DIR=str(work/'tools'),GHIDRA_INSTALL_DIR=str(a.ghidra_install))
        with (work/'first.json').open('w') as out,(work/'first.stderr').open('w') as err:
            worker=subprocess.Popen([*args,'--durable'],env=env,stdout=out,stderr=err)
            try:
                deadline=time.monotonic()+1250
                while not (work/'ready.json').exists():
                    if worker.poll() is not None:raise RuntimeError('Worker stopped before gate: '+(work/'first.stderr').read_text()[-2500:]+' '+(work/'first.json').read_text()[-1000:])
                    if time.monotonic()>deadline:raise TimeoutError('Critic live gate deadline')
                    time.sleep(.1)
                ready=json.loads((work/'ready.json').read_text());worker.kill();worker.wait(timeout=10)
            finally:
                if worker.poll() is None:worker.kill();worker.wait(timeout=10)
        (work/'killed').touch();db=sqlite3.connect(work/'state.sqlite');before=list(db.execute('SELECT id,payload FROM evidence'));db.close()
        run=subprocess.run([*args,'--resume',ready['run_id']],env=env,capture_output=True,timeout=1250)
        (work/'final.json').write_bytes(run.stdout);(work/'resume.stderr').write_bytes(run.stderr)
        if run.returncode:raise RuntimeError(run.stderr.decode(errors='replace')[-2500:])
        report=json.loads(run.stdout);assert report['durable_state']=='completed',report.get('reason')
        db=sqlite3.connect(work/'state.sqlite');after=dict(db.execute('SELECT id,payload FROM evidence'));assert all(after[i]==v for i,v in before)
        critics=[e for e in report['evidence'] if e['agent']=='critic' and e['kind']=='agent_decision' and e['payload'].get('source_child_run')]
        assert critics,'No real alternate Critic decision'
        checks=[e for e in report['evidence'] if e['kind']=='critic_quality_assessment'];selected=critics[-1]['id']
        q=next(e for e in checks if e['payload']['source_decision']==selected);assert not q['payload']['blocking']
        if case!='arithmetic':
            kinds={f['kind'] for e in report['evidence'] if e['kind']=='narrative_audit' for f in e['payload']['findings']}
            assert 'unsupported_tool_attribution' in kinds
            if case=='loop':assert 'numeric_conflict' in kinds
        native=lines(work/'native-calls.jsonl');assert len(native)==1
        wire=lines(work/'http-calls.jsonl');decoder=lines(work/'decoder-calls.jsonl')
        from collections import Counter
        counts=Counter(e['operation'] for e in wire if '/routing-call/' in e['operation']);assert counts and max(counts.values())==1
        counts=Counter(e['operation'] for e in decoder);assert counts and max(counts.values())==1
        stable=snapshot(work/'state.sqlite')
        for index in range(2):
            repeat=subprocess.run([*args,'--resume',ready['run_id']],env=env,capture_output=True,timeout=1250)
            (work/f'repeat-{index}.json').write_bytes(repeat.stdout);(work/f'repeat-{index}.stderr').write_bytes(repeat.stderr)
            assert repeat.returncode==0,repeat.stderr.decode()[-1000:];assert snapshot(work/'state.sqlite')==stable
        assert wire==lines(work/'http-calls.jsonl') and decoder==lines(work/'decoder-calls.jsonl') and native==lines(work/'native-calls.jsonl')
        db.close();proof=dict(case=case,run_id=report['run_id'],target_sha256=report['target_sha256'],cut=ready,critics=critics,quality_checks=checks,
            http_calls=wire,decoder_calls=decoder,native_calls=native,cleanup=lines(work/'cleanup.jsonl'),controlled_faults=lines(work/'controlled-faults.jsonl'),
            final_quality=q,repeat_resume_unchanged=True,status=report['status'],goal_verified=report['goal_verified'])
        (work/'proof.json').write_text(json.dumps(proof,ensure_ascii=False,indent=2));results.append(proof)
        print(json.dumps(dict(case=case,run_id=report['run_id'],critic_ref=selected,quality=q['payload']['status'],http=len(wire),decoder=len(decoder),native=1,resume='no repeated dispatch')),flush=True)
    (a.work/'proof.json').write_text(json.dumps(results,ensure_ascii=False,indent=2))


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--child':child(Path(sys.argv[2]),sys.argv[3],sys.argv[4:])
    else:
        p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--engine',type=Path,required=True)
        p.add_argument('--ghidra-install',type=Path,required=True);p.add_argument('--policy',type=Path,required=True);p.add_argument('--cases',nargs='*',choices=['arithmetic','branch','loop'])
        a=p.parse_args()
        for k in ('work','engine','ghidra_install','policy'):setattr(a,k,getattr(a,k).resolve())
        main(a)
