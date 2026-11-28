"""Trusted TEST registry using the production Windows Worker/executor/journal.

This file is a fixed operator-launched fixture, never an RPC-selected module.
Only source-known windows_benign_child.py is executed; target is inert text.
"""
import argparse,json,sys
from pathlib import Path
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'app'))
from rea_lab_platform import get_platform
from rea_lab_execution import run_executor,run_gateway
from rea_operations import Operation,OperationRegistry
from rea_model_adapter import object_schema
from rea_lab_worker import NativeOperationFailed

def discover(master,invocation):return {'ready':True,'scope':'known-source Windows platform fixture only'}
def fixture_backend(config):
    root=Path(config['fixture']);registry=OperationRegistry()
    def read(ctx,params):
        task=params['procedure'];proc=get_platform().processes
        result=proc.run_bounded([sys.executable,'-I','-S','-B',str(ROOT/'tests/windows_benign_child.py'),'wait',str(ctx.path),
            str(root/(task+'.release')),str(root/(task+'.pid.json'))],timeout=30,check=ctx.check)
        if result['exit_code']!=0:raise NativeOperationFailed('Known Windows fixture final exit '+str(result['exit_code']))
        value=json.loads(result.pop('stdout'));result['stderr_sha256']=__import__('hashlib').sha256(result.pop('stderr')).hexdigest()
        if value['sha256']!=ctx.master.digest:raise ValueError('Known child target hash mismatch')
        ctx.publish('windows_native_fixture',dict(result,child_result=value))
        return dict(engine='windows-known-source-fixture',result=value,process=result)
    schema=object_schema({'procedure':{'type':'string','enum':['one','two','three']}})
    registry.register(Operation('analysis.fixture','1',schema,read,resource='known-source-fixture',effect='temporary',discover=discover))
    return None,registry
def main():
    p=argparse.ArgumentParser();p.add_argument('role',choices=['serve','executor']);p.add_argument('--config',type=Path,required=True);a=p.parse_args()
    command=[sys.executable,'-I','-S','-B',str(Path(__file__).resolve()),'executor','--config',str(a.config)]
    if a.role=='serve':return run_gateway(a.config,command=command)
    return run_executor(a.config,fixture_backend)
if __name__=='__main__':main()
