"""Opt-in W5-B native reference run. One sealed Worker; known-source target only."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import traceback
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'app')]
from rea_lab_client import LabTools
from rea_lab_registry import load_json
from rea_orchestrator import EvidenceStore
from rea_run_coordinator import RunCoordinator
from rea_operations import Invocation
from rea_durable_analysis import registry_for,configuration_for,local_authority
from rea_x64dbg_advanced import SHA256,OPERATION


def run(args):
    if hashlib.sha256(args.target.read_bytes()).hexdigest()!=SHA256:raise ValueError('Reviewed W5-B fixture required')
    args.work.mkdir(mode=0o700,parents=True,exist_ok=False)
    lab=LabTools(load_json(args.profile,True));store=EvidenceStore(args.work/'proof.sqlite')
    registry=registry_for(lab)
    coordinator=RunCoordinator(args.target,store,registry,local_authority(registry),configuration=configuration_for(lab),window_seconds=150)
    report=dict(schema='rea.w5b-native-proof/1',run_id=coordinator.run_id,status='failed')
    try:
        parent=coordinator.master.record('operator','validation',dict(scope='reviewed benign W5-B source',target_sha256=SHA256))
        invocation=Invocation('analysis.'+OPERATION,{},evidence_refs=(parent,))
        result=coordinator.execute('extended',invocation,handler=lambda ctx,_:lab.record_result(ctx,dict(operation=OPERATION),lab.execute(ctx,dict(operation=OPERATION)),parent,()))
        report.update(status='passed',result=result)
    except Exception as exc:report.update(error=type(exc).__name__+': '+str(exc),traceback=traceback.format_exc())
    finally:
        try:report['native']=lab._call('diagnostics')
        except Exception as exc:report['diagnostic_error']=str(exc)
        report['evidence']=store.read(coordinator.run_id,coordinator.master.digest)
        coordinator.close(completed=report['status']=='passed');lab.close();store.close()
        (args.work/'report.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ('status','run_id','error') if k in report}))
    return 0 if report['status']=='passed' else 2


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--profile',type=Path,required=True);p.add_argument('--target',type=Path,required=True)
    p.add_argument('--work',type=Path,required=True)
    raise SystemExit(run(p.parse_args()))
