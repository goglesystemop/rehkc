"""Second SSH session: same SCM processes, old receipt, fresh typed hash, cleanup."""
import hashlib,json,os,re,sys
from pathlib import Path
p=json.loads(sys.stdin.buffer.readline(4*1024**2));root=Path(p['root']);permanent=p.get('permanent') is True
assert root.parent==Path(os.environ['LOCALAPPDATA']) and re.fullmatch('REA-W2BB-[a-f0-9]{32}',root.name)
for name,sha in p['source_sha256'].items():
    path=root/name;assert path.is_relative_to(root) and '..' not in Path(name).parts and hashlib.sha256(path.read_bytes()).hexdigest()==sha
sys.path[:0]=[str(root/'app'),str(root/'tests')]
from windows_services_live import Client,wait,write,event_records,client_logon_context
from rea_lab_windows_service_install import OwnedServices
from rea_lab_windows_security import privilege,read_verified
from rea_lab_scm import SCM
state=json.loads((root/'proof/persistence.json').read_text());installed=state['installed'];owned=OwnedServices(installed['root'])
assert (owned.state['pair']=='REA-Lab')==permanent
report=dict(schema='rea.scm-ssh-persistence/1',classification='real_second_SSH_session',user_logoff_tested=False,reboot_tested=False)
try:
    after=owned.status()
    for role in ('executor','control'):
        assert after[role]['status']['state']==4 and after[role]['status']['pid']==state['statuses'][role]['status']['pid']
    client=Client(installed);client.run=state['run'];client.holder=state['holder'];wait(client.ready);client.claim()
    old=client.call('fetch',operation_id=state['hash_document']['operation_id']);assert old==state['packet']
    client.call('submit',document=state['hash_document']);old_diag=client.diagnostics(state['hash_document'])
    assert sum(e['event']=='native_dispatch' for e in old_diag['events'])==1
    new=client.submit('after-ssh');packet=client.finish(new)
    report.update(status='passed',same_service_processes=True,before=state['statuses'],after=after,run_id=client.run,
        old_packet=old,old_diagnostics=old_diag,new_document=new,new_packet=packet,final_diagnostics=client.call('diagnostics'))
    now=client_logon_context();report.update(client_logon_before=state['client_logon'],client_logon_after=now,
        ssh_authentication_context_changed=now['authentication_id']!=state['client_logon']['authentication_id'])
except BaseException as exc:
    import traceback
    report.update(status='blocked',error=type(exc).__name__+': '+str(exc),traceback=traceback.format_exc())
finally:
    try:
        if permanent:
            report['left_running']=owned.status()
            assert all(x['status']['state']==4 and x['configuration']['start']==2 for x in report['left_running'].values())
        else:
            report['uninstall']=owned.uninstall();assert len(report['uninstall']['removed'])==2
            with SCM() as scm:
                for name in owned.names.values():
                    try:scm.configuration(name)
                    except FileNotFoundError:pass
                    else:raise AssertionError('Test service registration still exists')
            report['service_records_removed']=True
        with privilege('SeBackupPrivilege'):
            report['service_logs']={role:read_verified(Path(installed['root'])/role/'state/service.log',value['sid'],max_bytes=1024*1024,backup=True).decode('utf-8',errors='replace') for role,value in installed['roles'].items()}
        report['event_log']=event_records(owned.names.values());report['evidence_preserved']=Path(installed['root']).exists()
    except BaseException as exc:report.update(status='blocked',cleanup_error=str(exc))
write(root/'proof/ssh-persistence-report.json',json.dumps(report,ensure_ascii=False,indent=2).encode())
print(json.dumps(report))
