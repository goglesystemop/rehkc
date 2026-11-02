"""Trusted isolated SCM-test registry; never installed in permanent services."""
import hashlib,json,os
from pathlib import Path
import sys
from rea_lab_platform import get_platform
from rea_lab_windows_backend import windows_backend
from rea_lab_worker import NativeOperationFailed
from rea_operations import Operation
from rea_model_adapter import object_schema

def ready(master,invocation):return {'ready':True,'scope':'known source isolated SCM fixture'}
def fixture_backend(config):
    tools,registry=windows_backend(config);root=Path(config['fixture_root']);child=Path(__file__).with_name('windows_service_child.py')
    def run(ctx,parameters,mode):
        ident=ctx.operation_identity['operation_id'];platform=get_platform()
        result=platform.processes.run_bounded([sys.executable,'-I','-S','-B',str(child),mode,str(ctx.path),str(root/(ident+'.release'))],timeout=110,
            check=ctx.check,on_started=lambda identity:ctx.publish('native_fixture_started',dict(process=identity,source_sha256=hashlib.sha256(child.read_bytes()).hexdigest(),mode=mode)))
        if result['exit_code']!=0:raise NativeOperationFailed('Known SCM fixture final child exit '+str(result['exit_code']))
        value=json.loads(result.pop('stdout'));result['stderr_sha256']=hashlib.sha256(result.pop('stderr')).hexdigest()
        if value['sha256']!=ctx.master.digest:raise ValueError('Known source child hash mismatch')
        return dict(engine='known-scm-fixture',result=value,process=result)
    def waiting(ctx,parameters):return run(ctx,parameters,'wait')
    def delay(ctx,parameters):return run(ctx,parameters,'delay')
    def release(ctx,parameters):
        ident=parameters['operation_id'];row=get_platform().lifecycle.store.operation(ident)
        if row['run']!=ctx.operation_identity['run'] or row['input']['target_sha256']!=ctx.master.digest or row['input']['operation'] not in ('lab.fixture.wait1','lab.fixture.wait2','lab.fixture.wait3'):
            raise PermissionError('Release outside own approved run/wait operation')
        path=root/(ident+'.release');storage=get_platform().storage
        if not path.exists():
            with os.fdopen(storage.open_file(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL),'wb') as f:f.write(b'release\n');storage.flush_file(f)
        elif path.read_bytes()!=b'release\n':raise ValueError('Release marker corrupted')
        return {'released_operation':ident}
    def peer_denied(ctx,parameters):
        from rea_lab_scm import service_sid
        from rea_lab_protocol import LabTransport
        platform=get_platform();store=platform.lifecycle.store;name=platform.lifecycle.name.removesuffix('-Executor')+'-Control'
        profile=dict(endpoint=platform.channel.control_endpoint(root,store.worker_id),client_id='operator',token_file=str(root/'operator.key'),
            expected_worker_id=store.worker_id,expected_server_sid=service_sid(name))
        try:LabTransport(**profile).call('capabilities',{},timeout=1)
        except PermissionError:return dict(denied=True,source_service_sid=platform.processes.sid,target_service_sid=profile['expected_server_sid'])
        raise AssertionError('Wrong service SID unexpectedly reached control pipe')
    def acl_probe(ctx,parameters):
        from rea_lab_windows_security import acl_snapshot
        from rea_win32 import file_info
        import msvcrt
        code=Path(__file__).resolve().parents[1]/'app/rea_lab_windows_hash.py';other=root.parent/'control/server.json'
        denied=[]
        for path,flags in ((code,os.O_WRONLY),(other,os.O_RDONLY)):
            try:fd=os.open(path,flags)
            except PermissionError:denied.append(True)
            else:os.close(fd);raise AssertionError('Least privilege ACL unexpectedly allowed '+str(path))
        platform=get_platform();key=platform.secrets.hmac_key(root/'operator.key');assert len(key)==32
        fd=platform.storage.open_file(root/'state/worker.sqlite',os.O_RDONLY)
        try:acl=acl_snapshot(msvcrt.get_osfhandle(fd))
        finally:os.close(fd)
        return dict(runtime_write_denied=denied[0],other_role_private_read_denied=denied[1],own_secret_readable=True,journal_acl=acl)
    for n in (1,2,3):registry.register(Operation('lab.fixture.wait'+str(n),'1',object_schema({}),waiting,discover=ready,effect='temporary',resource='fixture-wait-'+str(n)))
    registry.register(Operation('lab.fixture.delay','1',object_schema({}),delay,discover=ready,effect='temporary',resource='fixture-delay'))
    registry.register(Operation('lab.fixture.release','1',object_schema({'operation_id':{'type':'string','pattern':'^[a-f0-9]{64}$'}}),release,discover=ready,effect='temporary'))
    registry.register(Operation('lab.fixture.peer_denied','1',object_schema({}),peer_denied,discover=ready,effect='read'))
    registry.register(Operation('lab.fixture.acl_probe','1',object_schema({}),acl_probe,discover=ready,effect='read'))
    return tools,registry
