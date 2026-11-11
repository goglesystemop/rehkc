"""Opt-in real LM Studio/Ghidra ELF acceptance. Fault injection is explicitly labelled.

No target execution. Only this driver's REA children receive SIGKILL. Native
Ghidra leases are drained before cutting a completed-receipt worker.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import time
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]


def append(path,value):
    with path.open('a') as stream:stream.write(json.dumps(value,ensure_ascii=False)+'\n')


def child(work,controlled,args):
    from rea_model_adapter import LocalModelAdapter
    from rea_run_coordinator import RunCoordinator
    from rea_agent_tools import AgentTools
    from rea_llm_orchestration import main
    real_complete=LocalModelAdapter.complete;real_once=RunCoordinator.once;real_execute=RunCoordinator.execute
    real_tool=AgentTools.execute
    def complete(self,messages,schema,**kw):
        inputs=json.loads(messages[-1]['content'])
        append(work/'model-dispatch.jsonl',dict(role=inputs['role'],repair='decision_repair' in inputs,model=self.identity))
        response=real_complete(self,messages,schema,**kw)
        append(work/'real-responses.jsonl',dict(role=inputs['role'],response=response))
        if controlled and inputs['role']=='planner' and not (work/'injected.json').exists():
            original=copy.deepcopy(response)
            response=copy.deepcopy(response);response['value']['evidence_refs']=[999999999]
            (work/'injected.json').write_text(json.dumps(dict(
                type='controlled post-transport citation corruption; not a spontaneous model error',
                original=original,rejected=response),ensure_ascii=False,indent=2))
        return response
    def gate(coordinator,where):
        if not controlled or (work/('killed-'+where)).exists():return
        (work/'ready.json').write_text(json.dumps(dict(run_id=coordinator.run_id,where=where)))
        while True:time.sleep(.05)
    def once(self,key,callback,**kw):
        result=real_once(self,key,callback,**kw)
        if key.endswith('/outcome-1') and result.get('value') is not None:gate(self,'repair')
        return result
    def tool(self,ctx,action):
        append(work/'tool-dispatch.jsonl',action)
        value=real_tool(self,ctx,action)
        if action['operation']=='ghidra_decompile':
            closed=self.close()
            append(work/'native-cleanup.jsonl',dict(confirmed=closed,pids=[c.process.pid for c in self.clients]))
            if not closed:raise RuntimeError('Test-owned native pool did not drain')
            self._pool=None
        return value
    def execute(self,key,invocation,**kw):
        result=real_execute(self,key,invocation,**kw)
        if invocation.operation=='analysis.ghidra_decompile':
            evidence=self.master.store.read(self.run_id,self.master.digest,'tool_result')
            if any(e['payload']['action']['operation']=='ghidra_decompile' for e in evidence):gate(self,'native')
        return result
    with patch.object(LocalModelAdapter,'complete',complete),patch.object(RunCoordinator,'once',once),\
            patch.object(RunCoordinator,'execute',execute),patch.object(AgentTools,'execute',tool):
        main(args,static_ui=True)


def rows(path,run):
    db=sqlite3.connect(path);db.row_factory=sqlite3.Row
    try:
        return {table:[dict(r) for r in db.execute('SELECT * FROM '+table+' WHERE run=? ORDER BY rowid',(run,))]
                for table in ('evidence','durable_tasks','durable_attempts','durable_checkpoints','durable_imports')}
    finally:db.close()


def lines(path):return [json.loads(s) for s in path.read_text().splitlines()] if path.exists() else []


def main():
    from goal_ui_live import SOURCES
    from hybrid_resume_proof import snapshot
    parser=argparse.ArgumentParser();parser.add_argument('--work',required=True,type=Path)
    parser.add_argument('--engine',required=True);parser.add_argument('--model',default='gemma4-12b')
    parser.add_argument('--ghidra-install',type=Path,help='Existing extracted Ghidra; read only, no installation')
    parser.add_argument('--continue-existing',action='store_true')
    a=parser.parse_args();a.work=a.work.resolve();a.work.mkdir(parents=True,mode=0o700,exist_ok=a.continue_existing)
    results=[]
    for index,(name,source,goal) in enumerate(SOURCES):
        work=a.work/name;work.mkdir(mode=0o700,exist_ok=a.continue_existing);target=work/'sample.elf';src=work/'sample.c'
        if not target.exists():
            src.write_text(source+'\n')
            subprocess.run(['cc','-g','-O0','-fno-inline','-no-pie','-o',str(target),str(src)],check=True)
        else:assert src.read_text()==source+'\n','Existing target source changed'
        argv=[str(target),'--engine',str(Path(a.engine).resolve()),'--goal',goal,
              '--provider','lmstudio','--base','http://127.0.0.1:1234','--model',a.model,
              '--context','16384','--output-tokens','1024','--timeout','900','--state',str(work/'state.sqlite')]
        env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1',REHKC_CONFIG_DIR=str(work/'config'),
                 REHKC_DATA_DIR=str(work/'data'),REHKC_TOOLS_DIR=str(work/'tools'))
        if a.ghidra_install:
            assert (a.ghidra_install/'support'/'analyzeHeadless').is_file()
            env['GHIDRA_INSTALL_DIR']=str(a.ghidra_install.resolve())
        run=None;cuts=[];generation=0
        if (work/'state.sqlite').exists():
            connection=sqlite3.connect(work/'state.sqlite')
            try:run=connection.execute('SELECT id FROM durable_runs').fetchone()[0]
            finally:connection.close()
            generation=len(list(work.glob('worker-*.json')))
            for marker in sorted(work.glob('killed-*')):
                where=marker.name.removeprefix('killed-');before=json.loads((work/f'before-{where}.json').read_text())
                cuts.append(dict(where=where,run_id=run,recovered_driver_record=True,
                    completed={r['id']:r['attempts'] for r in before['durable_tasks'] if r['state']=='completed'}))
        while True:
            out=work/f'worker-{generation}.json';err=work/f'worker-{generation}.stderr'
            cmd=[sys.executable,'-B',str(Path(__file__).resolve()),'--child',str(work),str(index==0),
                 *argv,*(['--resume',run] if run else ['--durable'])]
            with out.open('wb') as stdout,err.open('wb') as stderr:
                process=subprocess.Popen(cmd,env=env,stdout=stdout,stderr=stderr)
                try:
                    deadline=time.monotonic()+1100
                    while process.poll() is None:
                        ready=work/'ready.json'
                        if ready.exists():
                            info=json.loads(ready.read_text());run=info['run_id'];where=info['where']
                            before=rows(work/'state.sqlite',run)
                            (work/f'before-{where}.json').write_text(json.dumps(before,indent=2))
                            counts=dict(model=len(lines(work/'model-dispatch.jsonl')),tools=len(lines(work/'tool-dispatch.jsonl')))
                            (work/('killed-'+where)).write_text(run);ready.unlink();process.kill();process.wait(timeout=10)
                            cuts.append(dict(where=where,run_id=run,counts=counts,
                                completed={r['id']:r['attempts'] for r in before['durable_tasks'] if r['state']=='completed'}))
                            break
                        if time.monotonic()>deadline:raise TimeoutError('Live acceptance deadline')
                        time.sleep(.1)
                    else:
                        pass
                    killed=process.returncode==-9
                finally:
                    if process.poll() is None:process.kill();process.wait(timeout=10)
            generation+=1
            if killed:continue
            if process.returncode:raise AssertionError(err.read_text()[-4000:])
            report=json.loads(out.read_text());run=report['run_id'];break
        (work/'final.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
        assert report['status']=='partial' and report['goal_verified'] is False,report
        assert report['durable_state']=='completed' and report['native_cleanup_confirmed'] is True,report
        evidence=report['evidence'];byid={e['id']:e for e in evidence}
        native=[e for e in evidence if e['kind']=='tool_result' and e['payload']['result'].get('engine')=='ghidra']
        assert native,'No real Ghidra result'
        roles={e['agent'] for e in evidence if e['kind']=='agent_decision'}
        assert {'planner','analyst','critic'}<=roles,roles
        if index==0:
            assert {x['where'] for x in cuts}=={'repair','native'},cuts
            repairs=[e for e in evidence if e['kind']=='model_repair_outcome' and e['payload']['state']=='accepted']
            assert repairs,'Controlled invalid decision was not corrected by real model'
        tasks={r['id']:r for r in rows(work/'state.sqlite',run)['durable_tasks']}
        for cut in cuts:
            for key,attempts in cut['completed'].items():assert tasks[key]['attempts']==attempts,(key,cut)
            previous=json.loads((work/f"before-{cut['where']}.json").read_text())
            for old in previous['evidence']:
                assert old['id'] in byid
                # Compare database rows, including payload, provenance parents and digest.
                current={r['id']:r for r in rows(work/'state.sqlite',run)['evidence']}
                assert current[old['id']]==old
        before=snapshot(work/'state.sqlite',run)
        model_before=len(lines(work/'model-dispatch.jsonl'));tools_before=len(lines(work/'tool-dispatch.jsonl'))
        for repeat in range(2):
            cmd=[sys.executable,'-B',str(Path(__file__).resolve()),'--child',str(work),'False',*argv,'--resume',run]
            completed=subprocess.run(cmd,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60)
            (work/f'repeat-{repeat}.json').write_bytes(completed.stdout);(work/f'repeat-{repeat}.stderr').write_bytes(completed.stderr)
            assert completed.returncode==0,completed.stderr.decode()
            assert snapshot(work/'state.sqlite',run)==before
            assert len(lines(work/'model-dispatch.jsonl'))==model_before
            assert len(lines(work/'tool-dispatch.jsonl'))==tools_before
        result=dict(name=name,run_id=run,target_sha256=hashlib.sha256(target.read_bytes()).hexdigest(),
            controlled_injection=index==0,cuts=cuts,status=report['status'],goal_verified=report['goal_verified'],
            models=[e['payload']['model'] for e in evidence if e['kind']=='agent_decision'],
            decisions=[dict(id=e['id'],role=e['agent'],refs=e['payload']['decision']['evidence_refs'],repair=e['payload'].get('repair_attempt',0))
                       for e in evidence if e['kind']=='agent_decision'],
            ghidra_evidence=[e['id'] for e in native],repair_outcomes=[e for e in evidence if e['kind']=='model_repair_outcome'],
            model_dispatches=model_before,tool_dispatches=lines(work/'tool-dispatch.jsonl'),
            repeated_resume_unchanged=True,snapshot=before)
        results.append(result);(a.work/'proof.json').write_text(json.dumps(results,ensure_ascii=False,indent=2))
        print(json.dumps(dict(name=name,run_id=run,models=model_before,ghidra=[e['id'] for e in native],passed=True)),flush=True)


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--child':child(Path(sys.argv[2]),sys.argv[3]=='True',sys.argv[4:])
    else:main()
