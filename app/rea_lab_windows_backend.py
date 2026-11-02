"""Minimal production Windows registry, no Linux analysis toolchain advertised.

First native operation validates approved input using a fixed source-known child.
Crash/wait test handlers are NOT exposed here or selected from config/RPC/model.
"""
import hashlib,json
from pathlib import Path
import sys
from rea_lab_platform import get_platform
from rea_operations import Operation,OperationRegistry
from rea_model_adapter import object_schema
from rea_lab_worker import NativeOperationFailed
def discover(master,invocation):
    return dict(ready=get_platform().name.startswith('windows-native') and master.path.stat().st_size<=64*1024**2,
        scope='approved input DATA only, 64 MiB maximum; no target execution')
def hash_approved_input(ctx,parameters):
    helper=Path(__file__).with_name('rea_lab_windows_hash.py')
    result=get_platform().processes.run_bounded([sys.executable,'-I','-S','-B',str(helper),str(ctx.path)],timeout=15,check=ctx.check)
    if result['exit_code']!=0:raise NativeOperationFailed('Windows approved-input child final exit '+str(result['exit_code']))
    value=json.loads(result.pop('stdout'));result['stderr_sha256']=hashlib.sha256(result.pop('stderr')).hexdigest()
    if value['sha256']!=ctx.master.digest:raise ValueError('Windows approved-input child hash differs')
    ctx.publish('windows_input_hash',dict(value,process=result,source_sha256=hashlib.sha256(helper.read_bytes()).hexdigest(),target_executed=False))
    return dict(engine='windows-input-hash',result=value,process=result,target_executed=False)
def windows_backend(config):
    registry=OperationRegistry()
    registry.register(Operation('lab.file.sha256','1',object_schema({}),hash_approved_input,discover=discover,resource='native-file-read',effect='temporary',
        verification='SHA256 checked against approved target and operation receipt',rollback='owned Job cleanup; read-only target'))
    return None,registry
