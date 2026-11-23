"""Typed Lab RPC data only. No command, path, Python or service-control RPC."""
import re
from rea_operations import canonical

PERMANENT_SCHEMA='rea.lab-ssh-client/2'
HASH_OPERATION='lab.file.sha256'
HASH_METHODS=frozenset(('capabilities','claim','renew','release','submit','status','fetch','diagnostics'))

def validate_hash_call(method,args,target):
    validate_call(method,args)
    if method not in HASH_METHODS:
        raise PermissionError('Permanent Worker route is scoped to the enrolled file hash')
    if method=='claim' and args['target']!=target:
        raise PermissionError('Target outside permanent Worker enrollment')
    if method=='submit':
        d=args['document']
        if d['operation']!=HASH_OPERATION or d['target_sha256']!=target or d['parameters']:
            raise PermissionError('Only the enrolled file SHA256 operation is admitted')

def validate_call(method,args):
    fields={'capabilities':set(),'claim':{'run','target','holder'},'renew':{'run','holder','fence'},
        'release':{'run','holder','fence'},'diagnostics':{'run','holder','fence'},
        'submit':{'run','holder','fence','document'},'status':{'run','holder','fence','operation_id'},
        'fetch':{'run','holder','fence','operation_id'},'cancel':{'run','holder','fence','operation_id'}}
    for name in ('resource_inspect','resource_reconcile','resource_release'):
        fields[name]={'run','holder','fence','operation_id'} | ({'proof_sha256'} if name!='resource_inspect' else set())
    if method not in fields or not isinstance(args,dict) or set(args)!=fields[method]:raise ValueError('Only typed enrolled Lab RPC is relayed')
    for key,size in [('run',32),('holder',64),('target',64),('operation_id',64),('proof_sha256',64)]:
        if key in args and (not isinstance(args[key],str) or not re.fullmatch('[a-f0-9]{'+str(size)+'}',args[key])):raise ValueError('Invalid relay '+key)
    if 'fence' in args and (type(args['fence']) is not int or not 1<=args['fence']<=2**53):raise ValueError('Invalid relay fence')
    if 'document' in args:
        d=args['document']
        if not isinstance(d,dict) or set(d)!={'operation_id','run_id','task_id','target_sha256','operation','parameters','machine_id','manifest_sha256'}:
            raise ValueError('Immutable native operation document required')
        if d['run_id']!=args['run'] or not isinstance(d['operation'],str) or not isinstance(d['parameters'],dict):raise ValueError('Relay operation scope mismatch')
    from rea_lab_portable_policy import STAGE, RELAY_LIMIT
    limit=RELAY_LIMIT if method=='submit' and args['document']['operation']==STAGE else 65536
    if len(canonical(args).encode())>limit:raise ValueError('Relay input budget exceeded')

# Fixed, reviewed bootstrap. Operator enrollment is data; no remote/model code.
BOOTSTRAP=r'''
import hashlib,json,os,re,sys
from pathlib import Path
raw=sys.stdin.buffer.readline(1073153);assert len(raw)<1073153
p=json.loads(raw);root=Path(p['root'])
assert root.parent==Path(os.environ['ProgramData']) and re.fullmatch('REA-Lab-[a-f0-9]{32}',root.name)
raw=(root/'manifest.json').read_bytes();assert hashlib.sha256(raw).hexdigest()==p['manifest_sha256']
m=json.loads(raw);assert m['root']==str(root) and m.get('analysis_profile') in ('ida-read-v1','tshark-offline-v1','frida-owned-v1','frida-semantic-v1','package-private-v1','service-broker-test-v1','service-provisioner-v1','service-delegation-v1','portable-cli-v1','x64dbg-owned-v1')
for name,digest in m['files'].items():
 path=root/name
 if path.suffix=='.py':
  assert '..' not in path.parts and path.is_relative_to(root/'runtime')
  assert hashlib.sha256(path.read_bytes()).hexdigest()==digest
relay=root/'runtime/app/rea_lab_ssh_relay.py'
assert hashlib.sha256(relay.read_bytes()).hexdigest()==p['relay_sha256']
sys.path.insert(0,str(root/'runtime/app'))
from rea_lab_ssh_relay import relay_request
print(json.dumps(relay_request(root,m,p),ensure_ascii=True))
'''

# The permanent base install predates the deployed relay. Use its sealed pipe
# client in the existing SSH operator session. The shim never reads out keys.
HASH_BOOTSTRAP=r'''
import hashlib,json,os,re,sys
from pathlib import Path
def require(ok):
 if not ok:raise ValueError('Permanent LAB enrollment verification failed')
raw=sys.stdin.buffer.readline(65537);require(len(raw)<65537)
p=json.loads(raw);root=Path(p['root'])
require(root.parent==Path(os.environ['ProgramData']) and re.fullmatch(r'REA-Lab-[a-f0-9]{32}',root.name))
raw=(root/'manifest.json').read_bytes()
require(hashlib.sha256(raw).hexdigest()==p['manifest_sha256'])
m=json.loads(raw)
require(m['root']==str(root) and m['pair']=='REA-Lab' and m['test_profile'] is False and not m.get('analysis_profile') and m['source_input_sha256']==p['target_sha256'])
for name,digest in m['files'].items():
 path=root/name
 if path.suffix=='.py':
  require('..' not in path.parts and path.is_relative_to(root/'runtime') and hashlib.sha256(path.read_bytes()).hexdigest()==digest)
sys.path.insert(0,str(root/'runtime/app'))
from rea_lab_platform import get_platform
from rea_lab_protocol import LabTransport
from rea_lab_windows_security import read_verified
owner=m['installer_sid'];require(get_platform().processes.sid==m['client_sid']==owner)
raw=read_verified(root/'client/client.json',owner,max_bytes=65536)
require(hashlib.sha256(raw).hexdigest()==p['client_profile_sha256'])
client=json.loads(raw)
require(client['client_id']=='operator' and client['expected_worker_id']==p['worker_id'] and client['expected_server_sid']==m['roles']['control']['sid'])
method,args=p['request']['method'],p['request']['arguments']
require(method in ('capabilities','claim','renew','release','submit','status','fetch','diagnostics'))
if method=='claim':require(args['target']==p['target_sha256'])
if method=='submit':
 d=args['document'];require(d['operation']=='lab.file.sha256' and not d['parameters'] and d['target_sha256']==p['target_sha256'])
try:
 value=LabTransport(**client).call(method,args,timeout=5)
 route=dict(installation_manifest_sha256=p['manifest_sha256'],worker_id=client['expected_worker_id'],relay_source_sha256=p['relay_sha256'])
 result=dict(ok=True,result=value,route=route)
except Exception as e:result=dict(ok=False,error=type(e).__name__+': '+str(e)[:500])
print(json.dumps(dict(result,schema='rea.lab-relay-result/1'),ensure_ascii=True))
'''
