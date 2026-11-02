"""Real controller-side durable native work over the enrolled Windows service relay."""
import argparse,json,os,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'app'))
from rea_lab_client import LabTools
from rea_durable_analysis import registry_for,local_authority,configuration_for
from rea_orchestrator import EvidenceStore,Context
from rea_run_coordinator import RunCoordinator
from rea_operations import Invocation,fingerprint
from rea_task_store import RecoveryRequired

def save(path,value):
    with path.open('x',encoding='utf-8') as f:json.dump(value,f,ensure_ascii=False,indent=2);f.flush();os.fsync(f.fileno())

def main():
    p=argparse.ArgumentParser();p.add_argument('--target',type=Path,required=True);p.add_argument('--client',type=Path,required=True)
    p.add_argument('--work',type=Path,required=True)
    inputs=p.add_mutually_exclusive_group(required=True)
    inputs.add_argument('--procedure');inputs.add_argument('--filter',choices=('all','tcp','udp'));inputs.add_argument('--frida',action='store_true')
    p.add_argument('--resume');p.add_argument('--cut',action='store_true');p.add_argument('--repeat',action='store_true');a=p.parse_args()
    a.work.mkdir(mode=0o700,parents=True,exist_ok=True);tools=LabTools.from_config(a.client);store=EvidenceStore(a.work/'evidence.sqlite')
    capture=a.filter is not None
    config=configuration_for(tools,goal='W3-C deterministic owned Frida trace' if a.frida else 'W3-B deterministic offline packet read' if capture else 'W3-A deterministic reviewed IDA read');registry=registry_for(tools)
    c=RunCoordinator(a.target,store,registry,local_authority(registry),run_id=a.resume,configuration=config,window_seconds=180)
    report=dict(run_id=c.run_id,worker=tools.worker_identity,source='Windows SCM '+('Frida' if a.frida else 'TShark' if capture else 'IDA')+' via pinned SSH',target_executed=a.frida)
    try:
        action=dict(operation='frida_attach_trace') if a.frida else dict(operation='tshark_packets',filter=a.filter) if capture else dict(operation='ida_pseudocode',procedure=a.procedure)
        task='native/'+action['operation'].replace('_','-');ctx=Context(c.master,'operator')
        known=ctx.evidence('lab_analysis_request');parent=known[0]['id'] if known else ctx.publish('lab_analysis_request',dict(action=action,worker=tools.worker_identity))
        inv=Invocation('analysis.'+action['operation'],{k:v for k,v in action.items() if k!='operation'},evidence_refs=(parent,))
        doc=tools.document(c.master,task,inv);report['document']=doc
        if a.cut:
            if a.resume:raise ValueError('Cut only on a fresh run')
            save(a.work/'intent.json',dict(document=doc,holder=fingerprint(dict(owner=c.owner,fence=c.fence))))
            until=time.monotonic()+30
            while not (a.work/'armed').exists():
                if time.monotonic()>until:raise TimeoutError('Own live cut harness did not arm')
                time.sleep(.05)
            def stop_after_submit(master,document):
                save(a.work/'submitted.json',document)
                while True:time.sleep(.1)
            tools.wait=stop_after_submit
        def work(ctx,params):
            if a.resume:raise AssertionError('Native dispatch was repeated instead of recovering receipt')
            packet=tools.execute(ctx,action);tools.record_result(ctx,action,packet,parent,());return None
        c.execute(task,inv,handler=work)
        kind='frida_trace_observation' if a.frida else 'packet_capture_observation' if capture else 'static_provider_observation'
        rows=ctx.evidence();receipts=[e for e in rows if e['kind']=='lab_completion_receipt'];obs=[e for e in rows if e['kind']==kind]
        results=[e for e in rows if e['kind']=='tool_result'];assert len(receipts)==len(obs)==len(results)==1
        assert receipts[0]['id'] in obs[0]['parents'] and obs[0]['id'] in results[0]['parents']
        assert obs[0]['payload']['provenance']['execution_host']=='windows-native-worker'
        report.update(status='passed',evidence=rows,tasks=c.journal.tasks(c.run_id),receipt_id=receipts[0]['id'],provider_id=obs[0]['id'],tool_result_id=results[0]['id'])
        c.close(completed=True)
    except BaseException as exc:report.update(status='blocked',error=type(exc).__name__+': '+str(exc))
    finally:
        c.close();tools.close();store.close();save(a.work/(('repeat' if a.repeat else 'resume' if a.resume else 'initial')+'-report.json'),report)
    print(json.dumps({k:report[k] for k in ('status','run_id','error','receipt_id','provider_id','tool_result_id') if k in report}));return 0 if report['status']=='passed' else 2
if __name__=='__main__':raise SystemExit(main())
