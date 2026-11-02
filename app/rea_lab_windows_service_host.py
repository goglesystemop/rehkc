"""Control-side service host: never starts an executor or reads its journal."""
import json
from pathlib import Path
import time
from rea_lab_platform import get_platform
from rea_lab_protocol import LabTransport,MAX_MESSAGE,decode
from rea_operations import canonical
from rea_task_store import RecoveryRequired

class ServiceExecutionHost:
    def __init__(self,config_path,*,command=None):
        if command is not None:raise ValueError('SCM controls execution lifetime; no spawn command')
        backend=get_platform();self.config=json.loads(backend.secrets.read_file(config_path,1024*1024))
        self.root=backend.storage.private_directory(self.config['root']);self.endpoint=self.config['probe']['endpoint']
        self.transport=LabTransport(**self.config['probe']);self.identity=None
    def probe(self):
        from rea_lab_scm import SCM,RUNNING
        from rea_run_coordinator import code_identity
        with SCM() as scm:status=scm.status(self.config['executor_name'])
        if status['state']!=RUNNING:raise TimeoutError('Executor SCM service is not RUNNING')
        value=self.transport.call('capabilities',{},timeout=2);execution=value.get('execution',{});service=execution.get('service',{})
        if not value.get('readiness',{}).get('ready'):raise TimeoutError('Executor admission not ready')
        if (execution.get('configuration_sha256')!=self.config['executor_configuration_sha256'] or execution.get('code_identity')!=code_identity()
                or service.get('name')!=self.config['executor_name'] or service.get('sid')!=self.config['executor_sid']
                or execution.get('process',{}).get('pid')!=status['pid'] or service.get('role')!='executor'):
            raise RecoveryRequired('Sealed executor service identity/code/config pin mismatch')
        self.identity=value;return value
    def ensure(self):
        deadline=time.monotonic()+30
        while True:
            try:return self.probe()
            except (OSError,EOFError,TimeoutError):
                if time.monotonic()>deadline:raise
                time.sleep(.1)
    def forward(self,request):
        raw=canonical(request).encode()
        if len(raw)>MAX_MESSAGE:raise ValueError('Executor wire budget exceeded')
        return decode(get_platform().channel.request(self.endpoint,raw,5,MAX_MESSAGE,expected_server_sid=self.config['executor_sid']))
    def stop_owned(self,timeout=120):raise PermissionError('Use the owned SCM manager; control has no executor stop privilege')
