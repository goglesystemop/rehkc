"""Fixed test operator entry; never part of the enrolled analysis relay."""
import hashlib,json,os,re,sys,time,traceback
from pathlib import Path
p=json.loads(sys.stdin.buffer.readline(4*1024**2));root=Path(p['root'])
assert root.parent==Path(os.environ['LOCALAPPDATA']) and re.fullmatch('REA-W3[AB]-[a-f0-9]{32}',root.name)
for name,digest in p['source_sha256'].items():
 path=root/name;assert path.is_relative_to(root) and '..' not in Path(name).parts
 assert hashlib.sha256(path.read_bytes()).hexdigest()==digest
sys.path[:0]=[str(root/'app'),str(root/'tests')]
from windows_ida_service_live import permanent_status
from windows_services_live import Client,wait
from rea_lab_windows_service_install import OwnedServices
from rea_lab_protocol import LabTransport
from rea_lab_scm import SCM
from rea_task_store import RecoveryRequired
from rea_win32 import *
state=json.loads((root/'proof/state.json').read_text(encoding='utf-8'));installed=state['installed'];own=OwnedServices(installed['root'])
capture=own.manifest['analysis_profile']=='tshark-offline-v1'
assert own.manifest['analysis_profile'] in ('ida-read-v1','tshark-offline-v1') and own.manifest['test_profile']
assert own.state['manifest_sha256']==p['manifest_sha256']
def cut(role):
 name=own.names[role];own.verify(role)
 with SCM() as scm:s=scm.status(name)
 assert s['state']==4
 from rea_lab_windows_process import birth
 h=handle(OpenProcess(0x101001,False,s['pid']))
 try:
  ident=birth(h,s['pid']);assert ident['sid']==own.manifest['roles'][role]['sid']
  assert ident['image_path_sha256']==hashlib.sha256(str(own.root/'runtime/python.exe').casefold().encode()).hexdigest()
  terminate=api(K,'TerminateProcess',w.BOOL,[HANDLE,w.UINT]);before=time.time();checked(terminate(h,1067));checked(Wait(h,10000)==0)
  return dict(identity=ident,requested_utc=before,exited_utc=time.time())
 finally:Close(h)
def main():
 action=p['action'];c=Client(installed)
 if action=='cleanup':
  r=own.uninstall();assert len(r['removed'])==2 and own.root.exists()
  return dict(status='passed',removed=r['removed'],state_retained=True,permanent_unchanged=permanent_status()==state['permanent_before'])
 if action=='cold':
  old=own.status();own.restart('executor');wait(c.ready,timeout=60);return dict(status='passed',before=old,after=own.status())
 if action=='negative':
  wait(c.ready);c.claim();errors={}
  calls=[('wrong_target',lambda:c.transport.call('claim',dict(run=c.run,target='0'*64,holder=c.holder))),
   ('stale_fence',lambda:c.transport.call('diagnostics',dict(run=c.run,holder=c.holder,fence=c.fence-1))),
   ('wrong_sid',lambda:LabTransport(**dict(c.profile,expected_server_sid='S-1-5-80-1-2-3-4-5')).call('capabilities',{}))]
  if capture:
   from rea_lab_worker import operation_id
   def document(machine, selection):
    parameters={'filter':selection};op='analysis.tshark_packets';task='denied'
    return dict(operation_id=operation_id(c.identity['worker_id'],c.run,task,op,c.sha,parameters),
     run_id=c.run,task_id=task,operation=op,parameters=parameters,target_sha256=c.sha,
     machine_id=machine,manifest_sha256=c.identity['manifest_sha256'])
   calls.extend([('wrong_machine',lambda:c.call('submit',document=document('0'*32,'all'))),
    ('injected_filter',lambda:c.call('submit',document=document(c.identity['machine_id'],'all -i 1')))])
  for label,call in calls:
   try:call()
   except (PermissionError,RecoveryRequired) as exc:
    message=str(exc)
    if label=='wrong_machine':assert 'identity/manifest mismatch' in message
    if label=='injected_filter':assert 'does not match schema' in message
    errors[label]=dict(error=type(exc).__name__,detail=message) if capture else type(exc).__name__
   else:raise AssertionError(label+' not rejected')
  assert c.call('diagnostics')['operations']==[]
  return dict(status='passed',rejections=errors)
 if action=='diagnostics':
  wait(c.ready);c.run=p['run'];c.holder=p['holder'];c.claim();return dict(status='passed',diagnostics=c.call('diagnostics'))
 assert action in ('control','executor')
 doc=p['document'];assert doc['operation']==('analysis.tshark_packets' if capture else 'analysis.ida_pseudocode') and doc['target_sha256']==c.sha
 wait(c.ready);initial=c.identity['execution'];c.run=doc['run_id'];c.holder=p['holder'];c.claim()
 until=time.monotonic()+35;renewed=time.monotonic();observation=None;native_handle=None
 while time.monotonic()<until:
  try:observation=c.diagnostics(doc)
  except KeyError:pass
  if observation:
   current=observation['status']['state'];events=observation['events']
   if current=='completed':return dict(status='missed',reason='real native read completed before cut',diagnostics=observation)
   dispatched=any(e['event']=='native_dispatch' for e in events)
   mcp_started=any(e['event']=='ida_mcp_call' and e['payload']['tool']=='execute_python' and e['payload']['phase']=='started' for e in events)
   if current=='running' and dispatched:
    if not capture and (action=='control' or mcp_started):break
    if capture:
     started=[e['payload']['identity'] for e in events if e['event']=='tshark_child_started']
     if len(started)==1:
      from rea_lab_windows_process import birth
      candidate=OpenProcess(0x101000,False,started[0]['pid'])
      if candidate:
       try:
        if Wait(candidate,0)==258 and birth(candidate,started[0]['pid'])==started[0]:
         native_handle=candidate
       except OSError:pass
       if native_handle:break
       Close(candidate)
  if time.monotonic()-renewed>2:c.call('renew');renewed=time.monotonic()
  time.sleep(.006)
 else:raise TimeoutError('Own in-progress operation not observed')
 try:
  if native_handle:assert Wait(native_handle,0)==258
  stopped=cut(action)
  if native_handle:
   stopped['tshark_child_alive_before_cut']=True
   stopped['tshark_child_alive_at_service_exit']=Wait(native_handle,0)==258
   if action=='executor':
    assert Wait(native_handle,10000)==0
    stopped['tshark_child_gone_after_executor_cut']=True
 finally:
  if native_handle:Close(native_handle)
 # Explicit start is safe if SCM recovery already restarted the isolated service.
 own.start(action);wait(c.ready,timeout=60);c.claim();diag=c.diagnostics(doc)
 if action=='control':
  packet=c.finish(doc);c.call('submit',document=doc);assert c.call('fetch',operation_id=doc['operation_id'])==packet
  assert c.identity['execution']['process']==initial['process']
  diag=c.diagnostics(doc);assert sum(e['event']=='native_dispatch' for e in diag['events'])==1
  if capture:assert sum(e['event']=='tshark_child_started' for e in diag['events'])==1
  return dict(status='passed',cut=stopped,at_cut=observation,after=diag,packet=packet,
   same_executor=True,completed_after_control_exit=packet['receipt']['completed_utc']>=stopped['exited_utc'])
 assert diag['status']['state']=='unknown' and diag['status']['receipt_sha'] is None
 c.call('submit',document=doc);diag=c.diagnostics(doc);assert sum(e['event']=='native_dispatch' for e in diag['events'])==1
 if capture:assert sum(e['event']=='tshark_child_started' for e in diag['events'])==1
 try:c.call('fetch',operation_id=doc['operation_id'])
 except RecoveryRequired:pass
 else:raise AssertionError('Unknown operation returned a receipt')
 return dict(status='passed',cut=stopped,at_cut=observation,after=diag,unknown_no_receipt=True,
  executor_changed=c.identity['execution']['process']!=initial['process'])
try:result=main()
except BaseException as exc:result=dict(status='blocked',error=type(exc).__name__+': '+str(exc),traceback=traceback.format_exc())
print(json.dumps(result,ensure_ascii=True))
