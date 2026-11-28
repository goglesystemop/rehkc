"""Labelled non-LLM negative controls through real production admission/decoder.
No model responses are forged; no inference, VM or native engine is run.
"""
import argparse,json,sys
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
from rea_task_contract import TaskContract,ContractViolation
from rea_durable_analysis import registry_for,local_authority
from rea_run_coordinator import RunCoordinator
from rea_agent_tools import AgentTools
from rea_model_adapter import LocalModelAdapter
from rea_operations import Invocation
from rea_orchestrator import EvidenceStore
from rea_analysis import StaticAnalysis,digest_file
from test_claim_validation import claim


def main():
    p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--target',type=Path,required=True);p.add_argument('--engine',required=True);a=p.parse_args()
    work=a.work.resolve();work.mkdir(parents=True,mode=0o700,exist_ok=False)
    tools=AgentTools(a.engine);model=LocalModelAdapter('lmstudio','http://127.0.0.1:1234','gemma4-12b')
    contract=TaskContract.create(digest_file(a.target),[dict(procedure='transform',arguments=[4]),dict(procedure='classify',arguments=[2])],'ghidra')
    store=EvidenceStore(work/'state.sqlite');registry=registry_for(tools,model)
    c=RunCoordinator(a.target,store,registry,local_authority(registry),configuration=dict(task_contract=contract.document,purpose='non_llm_negative_control'),window_seconds=30)
    results=[];decoder_calls=[];original=StaticAnalysis.command
    def decode(self,*args,**kw):
        if kw.get('operation')=='Independent claim disassembly':decoder_calls.append(kw['operation'])
        return original(self,*args,**kw)
    try:
        seed=c.master.record('negative-control','header_observation',dict(synthetic_control=True,target_sha256=c.master.digest))
        requests=[('wrong_input',Invocation('core.claim_verify',dict(source_decision=seed,index=0,claim=claim('classify',4,-1,refs=[seed])))),
                  ('wrong_function',Invocation('analysis.ghidra_decompile',dict(procedure='checksum'))),
                  ('unauthorized_engine',Invocation('analysis.radare_decompile',dict(procedure='transform')))]
        with patch.object(tools,'_execute',side_effect=AssertionError('Invalid request reached native backend')) as native,patch.object(StaticAnalysis,'command',decode),patch.object(model,'complete',side_effect=AssertionError('Control must not infer')) as infer:
            for name,request in requests:
                try:c.execute('negative/'+name,request)
                except ContractViolation as exc:
                    results.append(dict(control=name,status='rejected_as_required',reason=exc.code,native_calls=native.call_count,decoder_calls=len(decoder_calls)))
                else:raise AssertionError('Invalid scope admitted: '+name)
                assert native.call_count==0 and not decoder_calls
            wrong=claim('transform',4,0,refs=[seed])
            source=c.master.record('negative-control','agent_decision',dict(synthetic_control=True,model_generated=False,
                task_contract_sha256=contract.digest,decision=dict(rationale='Synthetic known-wrong numeric assertion; not a Gemma response',
                    evidence_refs=[seed],hypotheses=[],actions=[],claims=[wrong],assessment='insufficient')),[seed])
            verdict=c.execute('negative/numeric',Invocation('core.claim_verify',dict(source_decision=source,index=0,claim=wrong),evidence_refs=(source,seed)))
            assert verdict['status']=='refuted' and verdict['observed_return']==19 and len(decoder_calls)==1 and native.call_count==0
            infer.assert_not_called()
            results.append(dict(control='wrong_numeric_return',status='refuted_by_real_elf_decoder',claim=wrong,verdict=verdict,decoder_calls=1))
        rows=store.read(c.run_id,c.master.digest);c.close(completed=True)
        report=dict(status='passed',purpose='non_llm_negative_controls',model_calls=0,native_calls=0,
            target_sha256=c.master.digest,run_id=c.run_id,contract=contract.document,controls=results,
            admission_rejections=[r for r in rows if r['kind']=='task_contract_rejection'],
            note='These requests are deliberately synthetic. The same production admission and independent ELF/objdump evaluator ran; no actual model failure is claimed.')
        (work/'proof.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
        print(json.dumps(dict(status='passed',run_id=c.run_id,controls=len(results),model_calls=0,native_calls=0)))
    finally:c.close();tools.close();store.close()


if __name__=='__main__':main()
