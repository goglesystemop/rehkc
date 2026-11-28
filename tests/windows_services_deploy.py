"""Explicit controlled permanent REA pair activation AFTER isolated proof.

Production registry only. No fixture tasks, reboot, other service or existing
profile takeover. Existing same-name service causes a read-only refusal.
"""
import argparse,hashlib,json,os
from pathlib import Path
import sys,traceback
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
from windows_services_live import Client,wait,write,client_logon_context,event_records
from rea_lab_platform import get_platform
from rea_lab_windows_service_install import install,OwnedServices,PartialInstallError

def main():
    p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);a=p.parse_args();get_platform().storage.private_directory(a.work)
    target=a.work/'initial-input.dat';write(target,b'REA permanent service known inert health input\n')
    report=dict(schema='rea.scm-permanent-activation/1',permanent=True,reboot_tested=False,interactive_logoff_tested=False);owned=None
    try:
        installed=install(ROOT,Path(sys.executable).parent,target,pair='REA-Lab',automatic=True,drain_seconds=30)
        owned=OwnedServices(installed['root']);report['installed']=installed
        report['executor_start']=owned.start('executor');report['control_start']=owned.start('control')
        client=Client(installed);wait(client.ready);client.claim();assert set(client.identity['operations'])=={'lab.file.sha256'}
        doc=client.submit('initial-health');packet=client.finish(doc);client.call('submit',document=doc)
        assert client.call('fetch',operation_id=doc['operation_id'])==packet
        statuses=owned.status()
        for role,record in statuses.items():
            assert record['configuration']['start']==2 and record['configuration']['sid_type']==1 and record['status']['state']==4
            assert record['configuration']['required_privileges']==['SeChangeNotifyPrivilege']
        assert statuses['control']['configuration']['delayed_auto']
        persistence=dict(installed=installed,run=client.run,holder=client.holder,hash_document=doc,packet=packet,statuses=statuses,client_logon=client_logon_context())
        write(a.work/'persistence.json',json.dumps(persistence,ensure_ascii=False).encode())
        report.update(status='passed',identity=client.identity,document=doc,packet=packet,diagnostics=client.call('diagnostics'),statuses=statuses,event_log=event_records(owned.names.values()))
    except BaseException as exc:
        report.update(status='blocked',error=type(exc).__name__+': '+str(exc),traceback=traceback.format_exc())
        if isinstance(exc,PartialInstallError):owned=OwnedServices(exc.root)
        if owned:
            try:report['rollback_service_records']=owned.uninstall()
            except Exception as cleanup:report['cleanup_error']=str(cleanup)
    write(a.work/'report.json',json.dumps(report,ensure_ascii=False,indent=2).encode())
    print(json.dumps(dict(status=report['status'],error=report.get('error'))));return 0 if report['status']=='passed' else 2
if __name__=='__main__':raise SystemExit(main())
