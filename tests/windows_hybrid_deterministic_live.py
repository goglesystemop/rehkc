"""Real Ghidra and Windows Frida with a static-derived, models-free candidate."""
import argparse
import time
from unittest.mock import patch
import json
from pathlib import Path
import sys
from types import SimpleNamespace

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_durable_analysis import configuration_for, local_authority, registry_for
from rea_hybrid_analysis import HybridTools, bootstrap, collect_correlation, validate_candidate
from rea_lab_client import LabTools
from rea_lab_frida import OPERATION as FRIDA
from rea_operations import Invocation
from rea_orchestrator import EvidenceStore
from rea_run_coordinator import RunCoordinator
from rea_semantic import STATIC
from windows_ida_client_live import save


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target',type=Path,required=True)
    parser.add_argument('--client',type=Path,required=True)
    parser.add_argument('--engine',required=True)
    parser.add_argument('--work',type=Path,required=True)
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument('--cut',action='store_true')
    mode.add_argument('--resume')
    parser.add_argument('--repeat',action='store_true')
    parser.add_argument('--repeat-index',type=int,choices=range(2,10))
    args=parser.parse_args()
    if (args.repeat and not args.resume) or (args.repeat_index is not None and not args.repeat):
        parser.error('--repeat requires --resume; --repeat-index requires --repeat')
    args.work.mkdir(mode=0o700,parents=True,exist_ok=bool(args.cut or args.resume))
    store=EvidenceStore(args.work/'evidence.sqlite')
    tools=HybridTools(args.engine,LabTools.from_config(args.client))
    registry=registry_for(tools)
    real_call=LabTools._call
    def instrumented_call(client, method, **parameters):
        if args.repeat and method=='submit':
            raise AssertionError('Completed resume attempted a native submission')
        if method!='submit' or parameters['document']['operation']!='analysis.'+FRIDA:
            return real_call(client,method,**parameters)
        if args.resume:
            raise AssertionError('Unexpected Frida replay after Control cut')
        if not args.cut:
            return real_call(client,method,**parameters)
        doc=parameters['document']
        save(args.work/'intent.json',dict(document=doc,holder=client.bound['holder']))
        until=time.monotonic()+30
        while not (args.work/'armed').exists():
            if time.monotonic()>until:
                raise TimeoutError('Own test was not armed')
            time.sleep(.05)
        real_call(client,method,**parameters)
        save(args.work/'submitted.json',doc)
        while True:
            time.sleep(.1)

    try:
        with patch.object(LabTools,'_call',instrumented_call), RunCoordinator(args.target,store,registry,local_authority(registry),
                            configuration=configuration_for(tools),window_seconds=300,run_id=args.resume) as run:
            def target(ctx,params):
                bootstrap(ctx)
                return ctx.evidence('semantic_target')[0]['id']
            ref=run.execute('fixture',Invocation('core.semantic_target'),handler=target)
            for operation in (STATIC,FRIDA):
                action={'operation':operation}
                def work(ctx,params):
                    if args.resume and operation==STATIC:
                        raise AssertionError('Completed Ghidra analysis was replayed')
                    return tools.record_result(ctx,action,tools.execute(ctx,action),ref,())
                run.execute('hybrid/'+operation,Invocation('analysis.'+operation,evidence_refs=(ref,)),handler=work)
            link=collect_correlation(SimpleNamespace(master=run.master,coordinator=run))
            correlation,=store.read(run.run_id,run.master.digest,'function_correlation')
            result=validate_candidate(run,tools.lab,link,correlation['payload']['static_hypothesis'],
                                      link,'static')
            assert result['status']=='tested_equivalent'
            report=dict(status='passed',run_id=run.run_id,semantic=result,
                        evidence=store.read(run.run_id,run.master.digest))
            if args.resume:
                doc=json.loads((args.work/'intent.json').read_text())['document']
                evidence=report['evidence']
                receipt,=[e for e in evidence if e['kind']=='lab_completion_receipt'
                          and e['payload']['receipt']['operation_id']==doc['operation_id']]
                provider,=[e for e in evidence if e['kind']=='frida_trace_observation']
                outcome,=[e for e in evidence if e['kind']=='tool_result' and e['payload']['action']['operation']==FRIDA]
                report.update(document=doc,receipt_id=receipt['id'],provider_id=provider['id'],tool_result_id=outcome['id'])
            if args.repeat_index is not None:
                name=f'repeat-{args.repeat_index}-report.json'
            elif args.repeat:
                name='repeat-report.json'
            else:
                name='resume-report.json' if args.resume else 'report.json'
            save(args.work/name,report)
            print(json.dumps(dict(status='passed',run_id=run.run_id,semantic=result)))
    finally:
        tools.close()
        store.close()


if __name__=='__main__':
    main()
