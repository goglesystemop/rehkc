"""Exact owned W4-D test cleanup or portable Control cut over the pinned operator."""
import argparse
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
from rea_lab_registry import load_json,validate_profile
from windows_worker_live import ssh

REMOTE=r'''
import hashlib,json,os,re,subprocess,sys,time
from pathlib import Path
p=json.loads(sys.stdin.buffer.readline());base=Path(os.environ['LOCALAPPDATA'])/p['proof']
assert base.parent==Path(os.environ['LOCALAPPDATA']) and re.fullmatch('REA-W4D-[a-f0-9]{32}',base.name)
sources=json.loads((base/'sources.json').read_text())
for name,digest in sources.items():assert hashlib.sha256((base/name).read_bytes()).hexdigest()==digest
sys.path[:0]=[str(base/'app'),str(base/'tests')]
from rea_lab_scm import SCM
from rea_lab_windows_service_install import OwnedServices
from windows_ida_service_live import permanent_status
from rea_lab_windows_security import privilege
row=json.loads((base/'proof/state.json').read_text())
paths=row['paths']
owners={role:OwnedServices(value['root']) for role,value in paths.items()}
if p['action']=='cut-control':
 assert list(owners)==['portable']
 owner=owners['portable']
 assert owner.manifest['analysis_profile']=='portable-cli-v1'
 cut=owner.crash_for_test('control')
 print(json.dumps(dict(cut=cut,permanent_unchanged=permanent_status()==row['before'])))
elif p['action']=='tamper-portable':
 import msvcrt,uuid
 from rea_lab_registry import load_json
 from rea_lab_protocol import LabTransport
 from rea_lab_portable_policy import ANALYSIS,MANALYZE
 from rea_lab_worker import operation_id
 from rea_lab_windows_security import read_verified,verify_acl
 from rea_win32 import CreateFile,handle,file_info
 assert list(owners)==['portable']
 owner=owners['portable']
 assert owner.manifest['analysis_profile']=='portable-cli-v1'
 path=owner.root/'executor/state/portable/active/manalyze.exe'
 sid=owner.manifest['roles']['executor']['sid']
 with privilege('SeBackupPrivilege'):
  original=read_verified(path,sid,backup=True,max_bytes=8*1024**2)
 assert hashlib.sha256(original).hexdigest()==MANALYZE['executable_sha256']
 def change(data):
  with privilege('SeBackupPrivilege'),privilege('SeRestorePrivilege'):
   h=handle(CreateFile(str(path),0x40020000,3,None,3,0x02200000,None))
  fd=msvcrt.open_osfhandle(h,os.O_WRONLY|os.O_BINARY)
  with os.fdopen(fd,'wb') as stream:
   assert file_info(h).links==1 and not file_info(h).attributes&0x400
   verify_acl(h,sid)
   stream.write(data);stream.flush();os.fsync(stream.fileno())
 client=LabTransport(**load_json(owner.root/'client/client.json',private=True))
 caps=client.call('capabilities',{})
 target=caps['providers']['request']['target_sha256'];run=uuid.uuid4().hex
 holder=uuid.uuid4().hex*2
 fence=client.call('claim',dict(run=run,target=target,holder=holder))['fence']
 auth=dict(run=run,holder=holder,fence=fence)
 op=operation_id(caps['worker_id'],run,ANALYSIS,ANALYSIS,target,{})
 doc=dict(operation_id=op,run_id=run,task_id=ANALYSIS,operation=ANALYSIS,parameters={},
          target_sha256=target,machine_id=caps['machine_id'],manifest_sha256=caps['manifest_sha256'])
 try:
  change(bytes([original[0]^1]))
  client.call('submit',dict(auth,document=doc))
  deadline=time.monotonic()+25
  while time.monotonic()<deadline:
   client.call('renew',auth)
   status=client.call('status',dict(auth,operation_id=op))
   if status['state']=='failed':break
   if status['state'] not in ('accepted','running'):raise RuntimeError('Tamper was not rejected: '+str(status))
   time.sleep(.1)
  else:raise TimeoutError('Tamper proof timed out')
  packet=client.call('fetch',dict(auth,operation_id=op))
  assert 'SHA256' in str(packet['body']['error'])
 finally:
  change(original[:1])
 with privilege('SeBackupPrivilege'):
  assert read_verified(path,sid,backup=True,max_bytes=8*1024**2)==original
 client.call('release',auth)
 print(json.dumps(dict(status='passed',run=run,receipt=packet['receipt_sha256'],native=packet['body']['error'],restored=True)))
else:
 assert p['action']=='cleanup'
 with SCM() as scm:
  if 'provisioner' in owners:
   name=owners['provisioner'].manifest['pair']+'-Fixture'
   try:scm.status(name)
   except FileNotFoundError:pass
   else:raise RuntimeError('Fixture still registered; use scoped rollback first')
 removed=[];expected=[]
 for owner in reversed(list(owners.values())):
  expected.extend(owner.names.values())
  removed.extend(owner.uninstall()['removed'])
 deadline=time.monotonic()+30
 while True:
  present=[]
  with SCM() as scm:
   for name in expected:
    try:scm.status(name)
    except FileNotFoundError:continue
    except OSError as e:
     if getattr(e,'winerror',None)!=1072:raise
    present.append(name)
  if not present:break
  if time.monotonic()>=deadline:raise RuntimeError('Owned services not confirmed absent')
  time.sleep(.1)
 print(json.dumps(dict(absent=expected,removed=removed,retained=[str(x.root) for x in owners.values()],
    permanent_unchanged=permanent_status()==row['before'])))
'''


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--profile',type=Path,required=True)
    p.add_argument('--python',required=True)
    p.add_argument('--enrollment',type=Path,required=True)
    p.add_argument('action',choices=('cleanup','cut-control','tamper-portable'))
    a=p.parse_args()
    report=json.loads(a.enrollment.read_bytes())
    rc,out,err=ssh(validate_profile(load_json(a.profile,True)),a.python,REMOTE,
        dict(proof=report['root'].rsplit('\\',1)[-1],action=a.action),timeout=210)
    if rc:
        sys.stderr.buffer.write(err)
    else:
        sys.stdout.buffer.write(out)
    raise SystemExit(rc)
