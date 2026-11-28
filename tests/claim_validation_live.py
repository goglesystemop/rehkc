"""Real local-model/Ghidra/independent-decoder acceptance; no ELF execution.

An explicitly transcribed historical model error is imported only for the exact
original binary SHA256. It is NOT represented as a new spontaneous LLM response.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
from decision_repair_live import append,lines,rows


def child(work,archive,args):
    from rea_agent_tools import AgentTools
    from rea_analysis import StaticAnalysis
    from rea_claims import ABI
    from rea_llm_orchestration import main
    from rea_model_adapter import LocalModelAdapter
    from rea_run_coordinator import RunCoordinator
    init=RunCoordinator.__init__;execute=RunCoordinator.execute;complete=LocalModelAdapter.complete
    tool=AgentTools.execute;command=StaticAnalysis.command
    def start(self,*a,**kw):
        init(self,*a,**kw)
        if archive:
            old=json.loads(Path(archive).read_text());assert old['target_sha256']==self.master.digest
            original=old['critic_assessment'];assert '15' in original['rationale']
            source=next(e for e in reversed(old['evidence']) if e['kind']=='agent_decision'
                        and e['agent']=='critic' and e['payload']['decision']==original)
            def import_claim():
                ref=self.master.record('archive-import','archived_agent_assertion',dict(
                    origin_run=old['run_id'],origin_evidence=source['id'],original=source,
                    report_sha256=hashlib.sha256(Path(archive).read_bytes()).hexdigest(),
                    transcription='Test-owned explicit transcription: checksum(3) == 15 from original rationale. Not generic prose extraction.'))
                value=copy.deepcopy(original);value['evidence_refs']=[ref]
                value['actions']=[];value['claims']=[dict(kind='function_return',abi=ABI,procedure='checksum',
                    arguments=[3],expected_return=15,evidence_refs=[ref])]
                return self.master.record('critic-archive','agent_decision',dict(decision=value,
                    origin_run=old['run_id'],origin_evidence=source['id'],historical_transcription=True),[ref])
            self.once('historical-claim-import',import_claim)
    def inference(self,messages,schema,**kw):
        inp=json.loads(messages[-1]['content']);append(work/'model-dispatch.jsonl',dict(role=inp['role'],repair='decision_repair' in inp))
        value=complete(self,messages,schema,**kw)
        append(work/'real-responses.jsonl',dict(role=inp['role'],response=value));return value
    def analysis(self,ctx,action):
        append(work/'tool-dispatch.jsonl',action);value=tool(self,ctx,action)
        if action['operation']=='ghidra_decompile':
            closed=self.close();append(work/'native-cleanup.jsonl',dict(confirmed=closed,pids=[c.process.pid for c in self.clients]))
            if not closed:raise RuntimeError('Owned Ghidra pool did not drain')
            self._pool=None
        return value
    def decoder(self,*a,**kw):
        if kw.get('operation')=='Independent claim disassembly':append(work/'decoder-dispatch.jsonl',dict(argv=list(a[0])))
        return command(self,*a,**kw)
    def operation(self,key,invocation,**kw):
        value=execute(self,key,invocation,**kw)
        if archive and invocation.operation=='core.claim_verify' and value['status']=='refuted' and not (work/'killed').exists():
            (work/'ready.json').write_text(json.dumps(dict(run_id=self.run_id,claim=value)))
            while True:time.sleep(.05)
        return value
    with patch.object(RunCoordinator,'__init__',start),patch.object(RunCoordinator,'execute',operation),\
            patch.object(LocalModelAdapter,'complete',inference),patch.object(AgentTools,'execute',analysis),\
            patch.object(StaticAnalysis,'command',decoder):main(args,static_ui=True)


def main():
    from goal_ui_live import SOURCES
    from hybrid_resume_proof import snapshot
    p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--engine',type=Path,required=True)
    p.add_argument('--ghidra-install',type=Path,required=True);p.add_argument('--model',default='gemma4-12b')
    p.add_argument('--archive-report',type=Path,required=True);p.add_argument('--archive-target',type=Path,required=True)
    a=p.parse_args();a.work=a.work.resolve();a.work.mkdir(mode=0o700,parents=True,exist_ok=False);results=[]
    for index,(name,source,_) in enumerate(SOURCES):
        work=a.work/name;work.mkdir(mode=0o700);src=work/'sample.c';src.write_text(source+'\n')
        target=a.archive_target.resolve() if name=='loop' else work/'sample.elf'
        if name!='loop':subprocess.run(['cc','-g','-O0','-fno-inline','-no-pie','-o',str(target),str(src)],check=True)
        procedure,inputs=('transform',[4]) if index==0 else ('classify',[2,8]) if index==1 else ('checksum',[3])
        goal=(f'Analyze {procedure} using ghidra_decompile, procedure {procedure}. '
              f'Explain the function and its results for integer inputs {inputs}. In analyst-review and critic emit '
              f'a claims array containing a function_return claim for each requested input: abi sysv_amd64_int32_1arg, '
              f'procedure {procedure}, arguments [input], expected_return your computed integer, evidence_refs source IDs. '
              'Use independent claim_verdict counterexamples when present. Never claim general equivalence.')
        argv=[str(target),'--engine',str(a.engine.resolve()),'--goal',goal,'--provider','lmstudio',
            '--base','http://127.0.0.1:1234','--model',a.model,'--context','16384','--output-tokens','1024',
            '--timeout','900','--state',str(work/'state.sqlite')]
        env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1',REHKC_DATA_DIR=str(work/'data'),REHKC_CONFIG_DIR=str(work/'config'),
                 REHKC_TOOLS_DIR=str(work/'tools'),GHIDRA_INSTALL_DIR=str(a.ghidra_install.resolve()))
        run=None;before_cut=None;generation=0
        while True:
            output=work/f'worker-{generation}.json';error=work/f'worker-{generation}.stderr'
            cmd=[sys.executable,'-B',__file__,'--child',str(work),str(a.archive_report.resolve()) if index==2 else '-',
                 *argv,*(['--resume',run] if run else ['--durable'])]
            with output.open('wb') as out,error.open('wb') as err:
                process=subprocess.Popen(cmd,env=env,stdout=out,stderr=err)
                try:
                    until=time.monotonic()+1100
                    while process.poll() is None:
                        if (work/'ready.json').exists() and not (work/'killed').exists():
                            ready=json.loads((work/'ready.json').read_text());run=ready['run_id'];before_cut=rows(work/'state.sqlite',run)
                            (work/'before-cut.json').write_text(json.dumps(before_cut,indent=2))
                            (work/'killed').write_text(run);process.kill();process.wait(timeout=10);break
                        if time.monotonic()>until:raise TimeoutError('Live claim workflow deadline')
                        time.sleep(.1)
                    killed=process.returncode==-9
                finally:
                    if process.poll() is None:process.kill();process.wait(timeout=10)
            generation+=1
            if killed:continue
            assert process.returncode==0,error.read_text()[-4000:]
            report=json.loads(output.read_text());run=report['run_id'];break
        (work/'final.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
        assert report['status']=='partial' and report['goal_verified'] is False and report['native_cleanup_confirmed'] is True,report
        assert report['durable_state']=='completed',report
        evidence=report['evidence'];claims=report['claim_validation'];byid={e['id']:e for e in evidence}
        ghidra=[e['id'] for e in evidence if e['kind']=='tool_result' and e['payload']['result'].get('engine')=='ghidra']
        assert ghidra,'No real Ghidra result'
        observed={tuple(v['claim']['arguments']):v['observed_return'] for v in claims['verdicts'] if v['status']=='verified' and v['claim']['procedure']==procedure}
        assert all((x,) in observed for x in inputs),claims
        if index==2:
            refuted=[v for v in claims['verdicts'] if v['status']=='refuted' and v['source_role']=='critic-archive']
            assert len(refuted)==1 and refuted[0]['claim']['expected_return']==15 and refuted[0]['observed_return']==18
            verdict=refuted[0]['evidence_ref']
            reviews=[e for e in evidence if e['kind']=='agent_decision' and e['agent']=='critic' and verdict in e['payload']['decision']['evidence_refs']]
            assert reviews,'Real critic did not cite independent refutation'
            assert before_cut,'No real claim-receipt SIGKILL'
            current=rows(work/'state.sqlite',run)
            for old in before_cut['evidence']:assert next(r for r in current['evidence'] if r['id']==old['id'])==old
            tasks={r['id']:r for r in current['durable_tasks']}
            for old in before_cut['durable_tasks']:
                if old['state']=='completed':assert tasks[old['id']]['attempts']==old['attempts']
        before=snapshot(work/'state.sqlite',run)
        counts={k:len(lines(work/(k+'-dispatch.jsonl'))) for k in ('model','tool','decoder')}
        for repeat in range(2):
            cmd=[sys.executable,'-B',__file__,'--child',str(work),str(a.archive_report.resolve()) if index==2 else '-',*argv,'--resume',run]
            result=subprocess.run(cmd,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60)
            (work/f'repeat-{repeat}.json').write_bytes(result.stdout);(work/f'repeat-{repeat}.stderr').write_bytes(result.stderr)
            assert result.returncode==0,result.stderr.decode()
            assert snapshot(work/'state.sqlite',run)==before
            assert {k:len(lines(work/(k+'-dispatch.jsonl'))) for k in counts}==counts
        result=dict(name=name,run_id=run,target=str(target),target_sha256=report['target_sha256'],ghidra_evidence=ghidra,
            claims=claims,critic=report['critic_assessment'],effective_critic_assessment=report['effective_critic_assessment'],
            counts=counts,sigkill=before_cut is not None,repeated_resume_unchanged=True,snapshot=before)
        results.append(result);(a.work/'proof.json').write_text(json.dumps(results,ensure_ascii=False,indent=2))
        print(json.dumps(dict(name=name,run_id=run,verified=claims['verified'],refuted=claims['refuted'],unsupported=claims['unsupported'],passed=True)),flush=True)


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--child':child(Path(sys.argv[2]),None if sys.argv[3]=='-' else sys.argv[3],sys.argv[4:])
    else:main()
