"""Real isolated Windows SCM -> existing IDA. No target execution/GUI ownership."""
import argparse,hashlib,json,os,sys,time,traceback,uuid
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
from rea_lab_windows_service_install import install,OwnedServices,PartialInstallError
from rea_lab_platform import get_platform
from rea_lab_scm import SCM
from rea_lab_windows_security import privilege,read_verified
from rea_ida import IDA_OPERATIONS
from windows_services_live import Client,wait,write,event_records

def permanent_status():
    with SCM() as scm:return {n:dict(config=scm.configuration(n),status=scm.status(n)) for n in ('REA-Lab-Executor','REA-Lab-Control')}
def query(client,task,name,procedure=''):
    doc=client.submit(task,'analysis.'+name,{'procedure':procedure});packet=client.finish(doc)
    r=packet['body']['result'];assert r['engine']=='ida' and r['provenance']['execution_host']=='windows-native-worker'
    assert r['validation']['instance_pin_matches'] and r['database']['opened_by_rea'] is False
    assert r['provenance']['service']['session_id']==0 and r['provenance']['service']['role']=='executor'
    diag=client.diagnostics(doc)
    calls=[e for e in diag['events'] if e['event']=='ida_mcp_call' and e['payload']['tool']=='execute_python']
    assert [e['payload']['phase'] for e in calls]==['started','completed']
    client.call('submit',document=doc);assert client.call('fetch',operation_id=doc['operation_id'])==packet
    assert sum(e['event']=='native_dispatch' for e in client.diagnostics(doc)['events'])==1
    return dict(document=doc,packet=packet,diagnostics=diag)

def setup(work,config):
    before=permanent_status();owned=None
    try:
        target=Path(config['target']);sha=hashlib.sha256(target.read_bytes()).hexdigest();assert sha==config['target_sha256']
        policy=dict(endpoint=config['endpoint'],targets={sha:str(target)},instances={sha:config['instance']},timeout=45)
        installed=install(ROOT,Path(sys.executable).parent,target,pair='REA-Test-'+uuid.uuid4().hex,ida_profile=policy,drain_seconds=30)
        owned=OwnedServices(installed['root']);owned.start('executor');owned.start('control')
        c=Client(installed);wait(c.ready);c.claim()
        results=[query(c,'deterministic/'+name,name,'' if name=='ida_functions' else config['procedure']) for name in IDA_OPERATIONS]
        assert set(c.identity['operations'])=={'lab.file.sha256',*('analysis.'+n for n in IDA_OPERATIONS)}
        profile_raw=Path(installed['client_profile']).read_bytes()
        state=dict(installed=installed,run=c.run,holder=c.holder,identity=c.identity,configuration=config,permanent_before=before)
        write(work/'state.json',json.dumps(state,ensure_ascii=False).encode())
        return dict(status='passed',classification='real Windows SCM and actual borrowed IDA reads',installed=installed,
            identity=c.identity,run_id=c.run,results=results,permanent_before=before,permanent_after=permanent_status(),
            client_profile_sha256=hashlib.sha256(profile_raw).hexdigest(),relay_sha256=hashlib.sha256((ROOT/'app/rea_lab_ssh_relay.py').read_bytes()).hexdigest())
    except BaseException as exc:
        if isinstance(exc,PartialInstallError):owned=OwnedServices(exc.root)
        if owned:owned.uninstall()
        raise

def main():
    p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--config',type=Path,required=True);a=p.parse_args()
    get_platform().storage.private_directory(a.work);config=json.loads(a.config.read_text(encoding='utf-8'));report={}
    try:report=setup(a.work,config)
    except BaseException as exc:report=dict(status='blocked',error=type(exc).__name__+': '+str(exc),traceback=traceback.format_exc())
    write(a.work/'report.json',json.dumps(report,ensure_ascii=False,indent=2).encode())
    print(json.dumps(dict(status=report['status'],error=report.get('error'))));return 0 if report['status']=='passed' else 2
if __name__=='__main__':raise SystemExit(main())
