"""Real LM Studio + Ghidra; clearly labeled controlled citation faults.

Models are actually called. No fabricated successful replies. Only primary
planner/analyst citations are deliberately corrupted, with original responses
retained, to reproducibly exercise admission. Targets are never executed.
"""
import argparse,copy,json,os,sqlite3,subprocess,sys,time,threading
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
from decision_repair_live import append,lines
from quality_routing_live import snapshot


def child(work,case,args):
    from rea_llm_orchestration import LlmAnalysis,main
    from rea_model_adapter import LocalModelAdapter
    from rea_run_coordinator import RunCoordinator
    from rea_agent_tools import AgentTools
    from rea_operations import fingerprint
    infer=LocalModelAdapter.complete;decide=LlmAnalysis.decide;once=RunCoordinator.once
    execute=RunCoordinator.execute;native=AgentTools.execute;request=LocalModelAdapter.request;trace=threading.local()
    name='transform' if case=='arithmetic' else 'classify' if case=='branch' else 'checksum'
    selected={'planner'} if case=='arithmetic' else {'analyst'} if case=='branch' else {'planner','analyst'}
    def inference(model,messages,schema,**kw):
        body=json.loads(messages[-1]['content']);role=body.get('role','probe')
        append(work/'model-dispatch.jsonl',dict(model=model.model,role=role,repair='decision_repair' in body))
        response=infer(model,messages,schema,**kw)
        append(work/'real-responses.jsonl',dict(role=role,model=model.model,response=response))
        if model.model=='dolphin3.0-llama3.1-8b' and role in selected and 'actions' in response['value']:
            original=copy.deepcopy(response);response=copy.deepcopy(response)
            response['value']['evidence_refs']=[999999999]
            append(work/'controlled-faults.jsonl',dict(label='Controlled post-transport citation corruption, not a natural model error',
                role=role,original=original,rejected=response))
        return response
    def admitted(loop,role,instruction,**kw):
        if role in ('planner','analyst'):
            kw['allowed_actions']=[dict(operation='ghidra_decompile',procedure=name)]
        return decide(loop,role,instruction,**kw)
    def gate(c,where):
        if (work/'killed').exists():return
        (work/'ready.json').write_text(json.dumps(dict(run_id=c.run_id,where=where,operation=getattr(trace,'operation',None))))
        while True:time.sleep(.05)
    def checkpoint(c,key,callback,**kw):
        value=once(c,key,callback,**kw)
        if case=='arithmetic' and key=='stage/decision/planner/0/final' and value.get('imported'):gate(c,'import')
        return value
    def operation(c,key,invocation,**kw):
        prior=getattr(trace,'operation',None);trace.operation=c.run_id+'/'+key
        try:
            value=execute(c,key,invocation,**kw)
            if case=='branch' and invocation.operation=='routing.inference':
                v=value.get('response',{}).get('value',{})
                if v.get('actions') and value['response']['model']=='gemma4-12b':gate(c,'candidate-response')
            if case=='loop' and invocation.operation=='analysis.ghidra_decompile':gate(c,'native-receipt')
            return value
        finally:trace.operation=prior
    def http(model,path,payload,check=lambda:None,timeout=120):
        if path in ('/v1/chat/completions','/api/chat'):
            append(work/'http-dispatch.jsonl',dict(model=model.model,operation=getattr(trace,'operation',None),
                payload_sha256=fingerprint(payload)))
        return request(model,path,payload,check,timeout)
    def tool(tools,ctx,action):
        append(work/'tool-dispatch.jsonl',dict(run_id=ctx.master.run_id,action=action))
        result=native(tools,ctx,action)
        if action['operation']=='ghidra_decompile':
            closed=tools.close();append(work/'cleanup.jsonl',dict(confirmed=closed,pids=[c.process.pid for c in tools.clients]))
            if not closed:raise RuntimeError('Owned Ghidra pool failed to drain')
            tools._pool=None
        return result
    with patch.object(LocalModelAdapter,'complete',inference),patch.object(LlmAnalysis,'decide',admitted),\
        patch.object(RunCoordinator,'once',checkpoint),patch.object(RunCoordinator,'execute',operation),\
        patch.object(LocalModelAdapter,'request',http),patch.object(AgentTools,'execute',tool):
        main(args,static_ui=True)


def main(a):
    from goal_ui_live import SOURCES
    a.work.mkdir(mode=0o700,parents=True,exist_ok=False);results=[]
    for case,source,_ in SOURCES:
        if a.cases and case not in a.cases:continue
        work=a.work/case;work.mkdir(mode=0o700)
        (work/'sample.c').write_text(source);target=work/'sample.elf'
        subprocess.run(['cc','-g','-O0','-fno-inline','-no-pie','-o',str(target),str(work/'sample.c')],check=True)
        procedure='transform' if case=='arithmetic' else 'classify' if case=='branch' else 'checksum'
        inputs=[4] if case=='arithmetic' else [2,8] if case=='branch' else [3]
        goal=f'Analyze {procedure}, using ghidra_decompile with procedure {procedure}. Explain its integer results for inputs {inputs}. '
        goal+='In reviews emit typed function_return claims with ABI sysv_amd64_int32_1arg and causal evidence IDs. Do not claim general equivalence.'
        argv=[str(target),'--engine',str(a.engine),'--goal',goal,'--provider','lmstudio','--base','http://127.0.0.1:1234',
            '--model','dolphin3.0-llama3.1-8b','--context','16384','--output-tokens','1024','--timeout','1200',
            '--state',str(work/'state.sqlite'),'--decision-policy',str(a.policy)]
        env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1',REHKC_DATA_DIR=str(work/'data'),REHKC_CONFIG_DIR=str(work/'config'),
            REHKC_TOOLS_DIR=str(work/'tools'),GHIDRA_INSTALL_DIR=str(a.ghidra_install))
        args=[sys.executable,'-B',__file__,'--child',str(work),case,*argv]
        with (work/'first.json').open('w') as out,(work/'first.stderr').open('w') as err:
            process=subprocess.Popen([*args,'--durable'],env=env,stdout=out,stderr=err)
            try:
                deadline=time.monotonic()+1250
                while not (work/'ready.json').exists():
                    if process.poll() is not None:raise RuntimeError('Worker stopped before gate: '+(work/'first.stderr').read_text()[-2400:]+' '+(work/'first.json').read_text()[-1200:])
                    if time.monotonic()>deadline:raise TimeoutError('Live gate deadline')
                    time.sleep(.1)
                ready=json.loads((work/'ready.json').read_text());process.kill();process.wait(timeout=10)
            finally:
                if process.poll() is None:process.kill();process.wait(timeout=10)
        (work/'killed').touch();cut_calls=lines(work/'model-dispatch.jsonl');cut_tools=lines(work/'tool-dispatch.jsonl')
        db=sqlite3.connect(work/'state.sqlite');before_rows=list(db.execute('SELECT id,payload FROM evidence ORDER BY id'));db.close()
        run=subprocess.run([*args,'--resume',ready['run_id']],env=env,capture_output=True,timeout=1250)
        (work/'final.json').write_bytes(run.stdout);(work/'resume.stderr').write_bytes(run.stderr)
        if run.returncode:raise RuntimeError(run.stderr.decode(errors='replace')[-2400:])
        report=json.loads(run.stdout);assert report['durable_state']=='completed',report.get('reason')
        db=sqlite3.connect(work/'state.sqlite');after={i:p for i,p in db.execute('SELECT id,payload FROM evidence')}
        assert all(after[i]==p for i,p in before_rows),'Pre-cut evidence changed'
        handoffs=[e for e in report['evidence'] if e['kind']=='agent_decision' and e['payload'].get('source_child_run')]
        roles={e['agent'] for e in handoffs};expected={'planner'} if case=='arithmetic' else {'analyst'} if case=='branch' else {'planner','analyst'}
        assert expected<=roles,(case,roles)
        ghidra=[e['id'] for e in report['evidence'] if e['kind']=='tool_result' and e['payload']['result'].get('engine')=='ghidra'];assert ghidra
        calls=lines(work/'model-dispatch.jsonl');tools=lines(work/'tool-dispatch.jsonl');assert len(tools)==1,tools
        # Compare a durable operation, not role names: another later decision
        # may legitimately use the same model/role for a distinct workflow step.
        if case=='branch':
            wire=lines(work/'http-dispatch.jsonl')
            assert sum(x['operation']==ready['operation'] for x in wire)==1
        if case=='loop':assert len(cut_tools)==len(tools)==1
        stable=snapshot(work/'state.sqlite')
        for index in range(2):
            repeat=subprocess.run([*args,'--resume',ready['run_id']],env=env,capture_output=True,timeout=1250)
            (work/f'repeat-{index}.json').write_bytes(repeat.stdout);(work/f'repeat-{index}.stderr').write_bytes(repeat.stderr)
            assert repeat.returncode==0,repeat.stderr.decode()[-1000:]
            assert snapshot(work/'state.sqlite')==stable
        assert lines(work/'model-dispatch.jsonl')==calls and lines(work/'tool-dispatch.jsonl')==tools
        db.close()
        proof=dict(case=case,run_id=report['run_id'],target_sha256=report['target_sha256'],cut=ready,
            real_model_calls=calls,real_native_dispatches=tools,ghidra_evidence=ghidra,
            imported_decisions=[dict(id=e['id'],role=e['agent'],child_run=e['payload']['source_child_run'],
                child_decision=e['payload']['source_child_decision'],decision=e['payload']['decision']) for e in handoffs],
            controlled_faults=lines(work/'controlled-faults.jsonl'),native_cleanup=lines(work/'cleanup.jsonl'),
            model_failures=[e for e in report['evidence'] if e['kind']=='model_failure'],
            http_calls=lines(work/'http-dispatch.jsonl'),goal_verified=report['goal_verified'],status=report['status'],repeat_resume_unchanged=True)
        (work/'proof.json').write_text(json.dumps(proof,ensure_ascii=False,indent=2));results.append(proof)
        print(json.dumps(dict(case=case,run_id=report['run_id'],roles=sorted(roles),calls=len(calls),native_calls=len(tools),resume='no repeated dispatch')),flush=True)
    (a.work/'proof.json').write_text(json.dumps(results,ensure_ascii=False,indent=2))


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--child':child(Path(sys.argv[2]),sys.argv[3],sys.argv[4:])
    else:
        p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--engine',type=Path,required=True)
        p.add_argument('--ghidra-install',type=Path,required=True);p.add_argument('--policy',type=Path,required=True)
        p.add_argument('--cases',nargs='*',choices=['arithmetic','branch','loop']);a=p.parse_args()
        for k in ('work','engine','ghidra_install','policy'):setattr(a,k,getattr(a,k).resolve())
        main(a)
