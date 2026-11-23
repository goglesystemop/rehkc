"""Enrolled Lab RPC over existing pinned SSH. W1 metadata observer is unchanged."""
import base64,hashlib,json,re,tempfile
from pathlib import Path
from rea_lab_registry import validate_profile,load_json,windows_path
from rea_lab_ssh import SSHObserver,InvalidObservation,bounded_process,decode_output
from rea_lab_relay_policy import BOOTSTRAP,HASH_BOOTSTRAP,PERMANENT_SCHEMA,validate_call,validate_hash_call
from rea_operations import canonical
from rea_task_store import RecoveryRequired

SCM_STOPPED = 1  # SERVICE_STOPPED from the Windows SCM wire response.

class SshLabTransport:
    def __init__(self,profile):
        required={'schema','registry_profile','root','manifest_sha256','relay_sha256','client_profile_sha256',
            'expected_worker_id','expected_machine_id','expected_worker_manifest'}
        self.permanent=profile.get('schema')==PERMANENT_SCHEMA
        if self.permanent:required.update(('target_sha256','hash_helper_sha256'))
        if set(profile)!=required or profile['schema'] not in ('rea.lab-ssh-client/1',PERMANENT_SCHEMA):raise ValueError('Sealed SSH Lab enrollment required')
        self.profile=dict(profile);self.registry=validate_profile(load_json(profile['registry_profile'],True))
        root=windows_path(profile['root'])
        if not re.fullmatch(r'[a-z]:\\[a-z0-9 ._\\-]+\\rea-lab-[a-f0-9]{32}',root):raise ValueError('New REA service root required')
        for key in ('manifest_sha256','relay_sha256','client_profile_sha256','expected_worker_manifest'):
            if not re.fullmatch('[a-f0-9]{64}',profile[key]):raise ValueError('Relay hash pin required')
        for key in ('expected_worker_id','expected_machine_id'):
            if not re.fullmatch('[a-f0-9]{32}',profile[key]):raise ValueError('Worker identity pin required')
        if self.permanent and (not re.fullmatch('[a-f0-9]{64}',profile['target_sha256'])
                or not re.fullmatch('[a-f0-9]{64}',profile['hash_helper_sha256'])
                or hashlib.sha256(HASH_BOOTSTRAP.encode()).hexdigest()!=profile['relay_sha256']):
            raise ValueError('Permanent LAB target and fixed bootstrap pins required')
        self.endpoint='ssh-lab:'+self.registry['lab_id'];self.client_id='operator';self.expected_worker_id=profile['expected_worker_id']
        self.observer=SSHObserver(self.registry)

    def call(self,method,arguments,timeout=5):
        if self.permanent:validate_hash_call(method,arguments,self.profile['target_sha256'])
        else:validate_call(method,arguments)
        result=self._run(dict(method=method,arguments=arguments),max(10,min(30,timeout+5)))
        if method=='capabilities' and any(result.get(field)!=self.profile[key] for field,key in (
            ('worker_id','expected_worker_id'),('machine_id','expected_machine_id'),('manifest_sha256','expected_worker_manifest'))):
            raise RecoveryRequired('Enrolled Worker/machine/manifest changed')
        return result

    def activation(self, action, document):
        if self.permanent:raise PermissionError('Permanent Worker route has no activation authority')
        if action not in ('inspect','activate','deactivate'):
            raise ValueError('Unknown provisioner activation method')
        try:result=self._run(dict(activation=action,document=document),240)
        except InvalidObservation as exc:raise RecoveryRequired('Invalid provisioner transport output') from exc
        from rea_operations import fingerprint
        if (not isinstance(result,dict) or result.get('activation_id')!=fingerprint(document)
                or result.get('machine_id')!=self.profile['expected_machine_id']
                or result.get('operation_id')!=document['operation_id']):
            raise RecoveryRequired('Provisioner activation response identity changed')
        scm=result.get('scm')
        if (result.get('phase') not in ('unrecorded','intent','active','closed')
                or not isinstance(scm,dict) or set(scm)!={'control','executor'}
                or any(not isinstance(row,dict) or type(row.get('state')) is not int
                       or type(row.get('pid')) is not int or row['pid']<0 for row in scm.values())):
            raise RecoveryRequired('Provisioner SCM response invalid; closure unconfirmed')
        stopped=all(row['state']==SCM_STOPPED and row['pid']==0 for row in scm.values())
        if result.get('stopped') is not stopped:
            raise RecoveryRequired('Provisioner SCM response disagrees with closure status')
        return result

    def _run(self, request, timeout):
        t=self.registry['transport'];kind,key=self.observer._pin(lambda:None)
        if kind not in ('ssh-rsa','ssh-ed25519','ecdsa-sha2-nistp256','ecdsa-sha2-nistp384','ecdsa-sha2-nistp521'):raise ValueError('Unsupported enrolled SSH key')
        python=self.profile['root']+'\\runtime\\python.exe'
        if not re.fullmatch(r'[A-Za-z]:\\[A-Za-z0-9 ._\\-]+',python):raise ValueError('Unsafe runtime path')
        bootstrap=HASH_BOOTSTRAP if self.permanent else BOOTSTRAP
        code=base64.b64encode(bootstrap.encode()).decode()
        remote='"'+python+'" -I -S -B -c "import base64;exec(base64.b64decode(\''+code+'\'))"'
        with tempfile.TemporaryDirectory(prefix='rea-lab-relay-') as directory:
            known=Path(directory)/'known';known.write_text('rea-relay-pin '+kind+' '+key+'\n');known.chmod(0o600)
            algorithm='rsa-sha2-512,rsa-sha2-256' if kind=='ssh-rsa' else kind
            command=['ssh']+(['-F','/dev/null'] if t['mode']=='endpoint' else [])+['-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
                '-o','UserKnownHostsFile='+str(known),'-o','GlobalKnownHostsFile=/dev/null','-o','HostKeyAlias=rea-relay-pin','-o','CheckHostIP=no',
                '-o','UpdateHostKeys=no','-o','ClearAllForwardings=yes','-o','ForwardAgent=no','-o','ForwardX11=no','-o','PermitLocalCommand=no',
                '-o','RemoteCommand=none','-o','SessionType=default','-o','ConnectTimeout=5','-o','HostKeyAlgorithms='+algorithm]
            if t.get('identity_file'):command+=['-i',t['identity_file'],'-o','IdentitiesOnly=yes']
            command+=['-p',str(t['port']),'-l',t['user'],t['host']] if t['mode']=='endpoint' else [t['ssh_alias']]
            payload={k:self.profile[k] for k in ('root','manifest_sha256','relay_sha256','client_profile_sha256')}
            if self.permanent:
                payload.update(target_sha256=self.profile['target_sha256'],worker_id=self.expected_worker_id)
            payload['request']=request
            rc,out,err=bounded_process(command+[remote],canonical(payload).encode()+b'\n',8*1024**2,65536,timeout)
        if rc:raise RecoveryRequired('Enrolled Lab SSH relay failed; no replay and remote completion not inferred (exit '+str(rc)+')')
        try:reply=decode_output(out)
        except InvalidObservation as exc:raise RecoveryRequired('Invalid SSH relay reply; remote completion unconfirmed') from exc
        if not isinstance(reply,dict) or reply.get('schema')!='rea.lab-relay-result/1':
            raise RecoveryRequired('Invalid SSH relay reply')
        if reply.get('ok') is not True:raise RecoveryRequired(str(reply.get('error','Invalid SSH relay reply')))
        route=reply.get('route',{})
        if not isinstance(route,dict) or route.get('worker_id')!=self.expected_worker_id or route.get('installation_manifest_sha256')!=self.profile['manifest_sha256'] or route.get('relay_source_sha256')!=self.profile['relay_sha256']:
            raise RecoveryRequired('SSH relay identity/source mismatch')
        if 'result' not in reply:raise RecoveryRequired('Missing SSH relay result')
        return reply['result']
