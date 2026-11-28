"""Minimal production Windows registry, no Linux analysis toolchain advertised.

First native operation validates approved input using a fixed source-known child.
Crash/wait test handlers are NOT exposed here or selected from config/RPC/model.
"""
from dataclasses import replace
import hashlib,json,threading
from pathlib import Path
import sys
from rea_lab_platform import get_platform
from rea_operations import Operation,OperationRegistry
from rea_model_adapter import object_schema
from rea_lab_worker import NativeOperationFailed
from rea_ida import IdaProvider,IDA_OPERATIONS,PROCEDURE
from rea_mcp_http import McpToolError
from rea_operations import fingerprint

def validate_ida_profile(value,targets):
    """Trusted installer policy; never a model/RPC provider selector."""
    from urllib.parse import urlsplit
    if not isinstance(value,dict) or set(value)!={'endpoint','targets','instances','timeout'}:raise ValueError('Sealed IDA read profile required')
    u=urlsplit(value['endpoint'])
    if (u.scheme!='http' or u.hostname not in ('127.0.0.1','::1') or not u.port or u.username or u.password or u.query or u.fragment or u.path!='/mcp'):
        raise ValueError('Windows IDA must use existing local loopback MCP')
    if not set(value['targets'])==set(value['instances'])==set(targets) or type(value['timeout']) not in (int,float) or not 1<=value['timeout']<=60:
        raise ValueError('Every approved input requires a pinned borrowed IDA instance and bounded timeout')
    for digest,path in value['targets'].items():
        from rea_lab_registry import windows_path
        windows_path(path)
        import re
        if not re.fullmatch('[a-f0-9]{64}',digest) or not re.fullmatch('[A-Za-z0-9_-]{1,128}',value['instances'][digest]):raise ValueError('Invalid target/instance pin')
    return value

class WindowsIdaTools:
    """Existing provider, observations and operation handlers in SCM context."""
    sandbox=None
    def __init__(self,provider):
        self.ida=provider
        self.context=threading.local();provider.audit=self.audit
        self.native_identity=dict(provider='windows-native-ida-mcp',endpoint=provider.client.endpoint,
            targets=provider.targets,instances=provider.instances,template_version='rea.ida-read/1')
    def audit(self,phase,name,args):
        ctx=getattr(self.context,'ctx',None);store=getattr(get_platform().lifecycle,'store',None)
        if ctx is not None and store is not None:
            store.event(ctx.operation_identity['operation_id'],'ida_mcp_call',dict(phase=phase,tool=name,
                instance_id=args.get('instance_id'),parameters_sha256=fingerprint(args),
                template_sha256=hashlib.sha256(args['code'].encode()).hexdigest() if 'code' in args else None))
    def execute(self,ctx,action):
        self.context.ctx=ctx
        try:result=self.ida.query(ctx.master.digest,action['operation'],action['procedure'],ctx.check)
        finally:self.context.ctx=None
        lifecycle=get_platform().lifecycle
        result['provenance'].update(execution_host='windows-native-worker',operation_identity=ctx.operation_identity,
            provider_source_sha256=hashlib.sha256(Path(__file__).with_name('rea_ida.py').read_bytes()).hexdigest(),
            service=lifecycle.execution_metadata() if hasattr(lifecycle,'execution_metadata') else None)
        ident=ctx.publish('static_provider_observation',result)
        return dict(result,evidence_ref=ident)
    def close(self):return self.ida.close()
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
    if config.get('procmon_probe') is not None:
        from rea_lab_windows_procmon_probe import ProcmonProbe
        tools=ProcmonProbe(config,get_platform());tools.register(registry)
        return tools,registry
    if config.get('portable') is not None:
        from rea_lab_windows_portable import WindowsPortable
        tools=WindowsPortable(config,get_platform())
        tools.register(registry)
        return tools,registry
    if config.get('management') is not None:
        from rea_lab_service_management import ServiceManagement
        tools = ServiceManagement(config, get_platform())
        tools.register(registry)
        return tools, registry
    if config.get('broker') is not None:
        from rea_lab_service_broker import ServiceBroker
        tools=ServiceBroker(config,get_platform())
        tools.register(registry)
        return tools,registry
    if config.get('package') is not None:
        from rea_lab_windows_admin import WindowsPackage
        tools=WindowsPackage(config,get_platform())
        tools.register(registry)
        return tools,registry
    registry.register(Operation('lab.file.sha256','1',object_schema({}),hash_approved_input,discover=discover,resource='native-file-read',effect='temporary',
        verification='SHA256 checked against approved target and operation receipt',rollback='owned Job cleanup; read-only target'))
    if config.get('frida') is not None:
        from rea_lab_frida import WindowsFrida
        tools=WindowsFrida(config['frida'],config['targets'],config['root'],get_platform())
        tools.register(registry)
        if config.get('debugger') is not None:
            from rea_lab_windows_debugger import WindowsDebugger
            from rea_x64dbg_advanced import SHA256 as ADVANCED_SHA256
            if set(config['targets'])=={ADVANCED_SHA256}:
                from rea_lab_windows_debug_trace import WindowsDebugTrace
                WindowsDebugger=WindowsDebugTrace
            debugger=WindowsDebugger(config['debugger'],config['targets'],config['root'],get_platform())
            from rea_lab_reconciliation import inspect_debugger
            registry.resource_inspector=lambda ident:inspect_debugger(get_platform().lifecycle.store,ident,get_platform().processes)
            debugger.register(registry)
            tools.native_identity.update(debugger.native_identity)
        return tools,registry
    if config.get('tshark') is not None:
        from rea_lab_tshark import WindowsTshark
        tools = WindowsTshark(config['tshark'], config['targets'], config['root'], get_platform())
        tools.register(registry)
        return tools, registry
    if not config.get('ida'):
        from rea_lab_guest_privilege import maybe_register_production_guest_privilege
        guest_backend = maybe_register_production_guest_privilege(registry, config, guest_os_family='windows')
        return guest_backend, registry
    value=validate_ida_profile(config['ida'],config['targets'])
    provider=IdaProvider(**value,state_dir=Path(config['root'])/'ida-state',allow_open=False)
    tools=WindowsIdaTools(provider)
    from rea_durable_analysis import registry_for
    original=registry_for(tools)
    def provider_ready(master,invocation):
        master.check()
        return dict(ready=master.digest in provider.targets and not provider.dirty.exists(),
            scope='pinned borrowed IDA; native query verifies actual instance/hash',runtime_probe=False)
    for name in IDA_OPERATIONS:
        op=original.operations['analysis.'+name]
        def execute(ctx,parameters,original=op.handler):
            try:return original(ctx,parameters)
            except McpToolError as exc:
                if not provider.dirty.exists():raise NativeOperationFailed(str(exc)) from exc
                raise
        # Same reviewed handler and four names; narrower wire schema. No Python/path.
        procedure={'type':'string','enum':['']} if name=='ida_functions' else {'type':'string','pattern':PROCEDURE,'maxLength':256}
        registry.register(replace(op,schema=object_schema({'procedure':procedure}),handler=execute,discover=provider_ready,
            resource='ida-borrowed-'+fingerprint(value['instances']),implementation=''))
    from rea_lab_guest_privilege import maybe_register_production_guest_privilege
    maybe_register_production_guest_privilege(registry, config, guest_os_family='windows')
    return tools,registry
