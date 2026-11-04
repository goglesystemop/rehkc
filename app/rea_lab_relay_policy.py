"""Typed Lab RPC data only. No command, path, Python or service-control RPC."""
import re
from rea_operations import canonical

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
