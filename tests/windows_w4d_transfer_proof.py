"""Live partial SSH transfer and scoped package rejection on an enrolled W4-D worker."""
import argparse
import base64
import json
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import time
import uuid

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'app'))
from rea_lab_portable_policy import CHUNK, STAGE, VERIFY, parameters
from rea_lab_registry import load_json
from rea_lab_relay_policy import BOOTSTRAP
from rea_lab_ssh_transport import SshLabTransport
from rea_lab_worker import operation_id
from rea_operations import canonical
from rea_task_store import RecoveryRequired


def cut_transfer(client, arguments):
    profile=client.registry['transport']
    if profile['mode']!='endpoint':
        raise ValueError('Proof uses the existing explicit Windows endpoint')
    kind,key=client.observer._pin(lambda:None)
    code=BOOTSTRAP.replace('raw=sys.stdin.buffer.readline(1073153);assert len(raw)<1073153',
        "prefix=sys.stdin.buffer.read(65536);assert len(prefix)==65536;print('REA-PARTIAL-RECEIVED',flush=True)\n"
        'raw=prefix+sys.stdin.buffer.readline(1073153);assert len(raw)<1073153')
    encoded=base64.b64encode(code.encode()).decode()
    python=client.profile['root']+'\\runtime\\python.exe'
    remote='"'+python+'" -I -S -B -c "import base64;exec(base64.b64decode(\''+encoded+'\'))"'
    payload={k:client.profile[k] for k in ('root','manifest_sha256','relay_sha256','client_profile_sha256')}
    payload['request']=dict(method='submit',arguments=arguments)
    raw=canonical(payload).encode()
    assert len(raw)>65536 and b'\n' not in raw[:65536]
    with tempfile.TemporaryDirectory(prefix='rea-w4d-cut-') as directory:
        known=Path(directory)/'known'
        known.write_text('rea-w4d-pin '+kind+' '+key+'\n')
        known.chmod(0o600)
        algorithm='rsa-sha2-512,rsa-sha2-256' if kind=='ssh-rsa' else kind
        command=['ssh','-F','/dev/null','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
            '-o','UserKnownHostsFile='+str(known),'-o','GlobalKnownHostsFile=/dev/null',
            '-o','HostKeyAlias=rea-w4d-pin','-o','CheckHostIP=no','-o','UpdateHostKeys=no','-o','ClearAllForwardings=yes',
            '-o','ForwardAgent=no','-o','ForwardX11=no','-o','PermitLocalCommand=no',
            '-o','HostKeyAlgorithms='+algorithm,'-o','ConnectTimeout=5']
        if 'identity_file' in profile:
            command+=['-i',profile['identity_file'],'-o','IdentitiesOnly=yes']
        command+=['-p',str(profile['port']),'-l',profile['user'],profile['host'],remote]
        with subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as child:
            try:
                child.stdin.write(raw[:65536]);child.stdin.flush()
                ready,_,_=select.select([child.stdout],[],[],15)
                if not ready or child.stdout.readline().strip()!=b'REA-PARTIAL-RECEIVED':
                    raise RuntimeError('Guest did not attest receipt of partial bytes')
                child.kill()
                child.wait(timeout=5)
                return dict(guest_confirmed_bytes=65536,complete_request_bytes=len(raw),local_ssh_exit=child.returncode)
            finally:
                if child.poll() is None:
                    child.kill()


def prove(profile, archive):
    client=SshLabTransport(profile)
    caps=client.call('capabilities',{})
    request=caps['providers']['request']
    target=request['target_sha256']
    run=uuid.uuid4().hex
    holder=uuid.uuid4().hex+uuid.uuid4().hex
    def claim():
        fence=client.call('claim',dict(run=run,target=target,holder=holder))['fence']
        return dict(run=run,holder=holder,fence=fence)
    def doc(task,operation,params,**updates):
        value=dict(operation_id=operation_id(caps['worker_id'],run,task,operation,target,params),
            run_id=run,task_id=task,operation=operation,parameters=params,
            target_sha256=target,manifest_sha256=caps['manifest_sha256'],machine_id=caps['machine_id'])
        return dict(value,**updates)
    def denied(method,args):
        try:
            client.call(method,args)
        except RecoveryRequired as exc:
            return str(exc)
        raise AssertionError('Invalid request accepted')
    params=parameters(request,0,archive[:CHUNK])
    stage=doc(STAGE+'/0',STAGE,params)
    interrupted=cut_transfer(client,dict(claim(),document=stage))
    assert client.call('diagnostics',claim())['operations']==[]
    negatives={
        'bad_sha256':denied('submit',dict(claim(),document=doc(STAGE+'/0',STAGE,parameters(request,0,b'\0'*CHUNK)))),
        'wrong_machine':denied('submit',dict(claim(),document=dict(stage,machine_id='0'*32))),
        'stale_grant':denied('submit',dict(claim(),document=doc(STAGE+'/0',STAGE,dict(params,grant_sha256='0'*64)))),
    }
    fence=claim()
    negatives['stale_fence']=denied('submit',dict(fence,fence=fence['fence']+1,document=stage))
    def complete(document):
        client.call('submit',dict(claim(),document=document))
        deadline=time.monotonic()+40
        while time.monotonic()<deadline:
            result=client.call('status',dict(claim(),operation_id=document['operation_id']))
            if result['state']=='completed':
                return client.call('fetch',dict(claim(),operation_id=document['operation_id']))
            if result['state'] not in ('running','accepted'):
                raise RecoveryRequired(str(result))
            time.sleep(.1)
        raise TimeoutError('Portable native receipt missing')
    staged=complete(stage)
    assert staged['body']['result']['state']=='staged'
    assert complete(stage)==staged
    incomplete=complete(doc(VERIFY,VERIFY,parameters(request)))
    assert incomplete['body']['result']['state']=='blocked'
    diagnostics=client.call('diagnostics',claim())
    dispatches={row['status']['task']:sum(event['event']=='native_dispatch' for event in row['events'])
                for row in diagnostics['operations']}
    assert dispatches=={STAGE+'/0':1,VERIFY:1}
    client.call('release',claim())
    return dict(status='passed',run=run,interrupted=interrupted,negative=negatives,
                staged=staged,incomplete=incomplete,dispatches=dispatches)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile',type=Path,required=True)
    parser.add_argument('--archive',type=Path,required=True)
    args=parser.parse_args()
    print(json.dumps(prove(load_json(args.profile,True),args.archive.read_bytes()),indent=2))
