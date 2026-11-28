"""Allowlisted static engine adapter for the phase-2 scheduler."""
import re
import threading
import time
from rea_analysis import StaticAnalysis, observation
from rea_ida import IDA_OPERATIONS, validate_ida_action
from rea_lab_frida import OPERATION as FRIDA_OPERATION
from rea_lab_tshark import OPERATION as TSHARK_OPERATION, validate_parameters as validate_tshark_parameters
from rea_x64dbg import OPERATION as DEBUG_OPERATION
from rea_x64dbg_advanced import OPERATION as EXTENDED_OPERATION

OPERATIONS = ('headers', 'strings', 'functions', 'ghidra_decompile', 'radare_disassemble',
              'radare_decompile', 'retdec_decompile')
SANDBOX_OPERATIONS = ('sandbox_inspect', 'sandbox_capture')


def validate_action(action):
    from rea_semantic import ACTION, CANDIDATE, STATIC
    from rea_semantic_fixture import HOLDOUT
    from rea_model_adapter import validate
    from rea_lab_portable_policy import ACTION as PORTABLE_ACTION
    from rea_lab_tools import LAB_TOOL_OPERATIONS, validate_lab_tool_action
    from rea_lab_x64dbg_gui import X64DBG_GUI_OPERATIONS, validate_x64dbg_gui_action
    from rea_lab_linux_tools import LINUX_STATIC_OPERATIONS, validate_linux_static_action
    if isinstance(action,dict):
        op_raw = str(action.get('operation') or '')
        if op_raw.startswith(('lab.guest.', 'self_dev.')):
            raise PermissionError(
                f'Privileged operation {op_raw!r} is strictly refused via local static AgentTools adapter'
            )
    if isinstance(action,dict) and action.get('operation') in LINUX_STATIC_OPERATIONS:
        return validate_linux_static_action(action)
    if isinstance(action,dict) and action.get('operation') in LAB_TOOL_OPERATIONS:
        return validate_lab_tool_action(action)
    if isinstance(action,dict) and action.get('operation') in X64DBG_GUI_OPERATIONS:
        return validate_x64dbg_gui_action(action)
    if isinstance(action,dict) and action.get('operation')==PORTABLE_ACTION:
        if set(action)!={'operation'}:raise ValueError('Portable PE preflight takes no arguments')
        return
    if isinstance(action,dict) and action.get('operation')==CANDIDATE:
        return validate(action,ACTION)
    if isinstance(action,dict) and action.get('operation') in (STATIC,HOLDOUT,DEBUG_OPERATION,EXTENDED_OPERATION):
        if set(action)!={'operation'}:raise ValueError('Fixed fixture operation takes no arguments')
        return
    if isinstance(action,dict) and action.get('operation')==FRIDA_OPERATION:
        if set(action)!={'operation'}:raise ValueError('Owned Frida instrumentation takes no arguments')
        return
    if isinstance(action, dict) and action.get('operation') == TSHARK_OPERATION:
        return validate_tshark_parameters({k: v for k, v in action.items() if k != 'operation'})
    if isinstance(action,dict) and action.get('operation') in IDA_OPERATIONS:
        return validate_ida_action(action)
    if isinstance(action,dict) and action.get('operation') in SANDBOX_OPERATIONS:
        if set(action)!={'operation','profile'} or not isinstance(action['profile'],str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}',action['profile']):
            raise ValueError('Expected an operator-registered sandbox profile name')
        return
    if set(action) != {'operation', 'procedure'} or action['operation'] not in OPERATIONS:
        raise ValueError('Action is not allowlisted')
    procedure = action['procedure']
    if not isinstance(procedure, str) or len(procedure)>256:
        raise ValueError('Invalid procedure')
    if action['operation'] in ('headers', 'strings', 'functions'):
        if procedure:
            raise ValueError('Discovery actions take no procedure')
    elif not re.fullmatch(r'(?:0x[0-9a-fA-F]{1,16}|[A-Za-z_?$@.][A-Za-z0-9_?$@.:]{0,255})', procedure):
        raise ValueError('Expected one symbol or address, never commands')


class AgentTools:
    def __init__(self, engine, sandbox_manager=None, ida_provider=None):
        self.engine = engine
        self.sandbox = sandbox_manager
        self.ida = ida_provider
        self._pool = None
        self.clients = []
        self.lock = threading.Lock()

    @property
    def pool(self):
        if self._pool is None:
            from rea_analysis_session import AnalysisSessionPool
            self._pool=AnalysisSessionPool()
        return self._pool

    @pool.setter
    def pool(self,value):self._pool=value

    def execute(self, ctx, action):
        validate_action(action)
        ctx.check()
        from rea_task_contract import bound_contract
        contract=bound_contract(ctx.master)
        if contract:contract.action(action)
        result=self._execute(ctx,action)
        ctx.check()
        if contract:contract.observation(action,result,ctx.master.digest)
        return result

    def _execute(self, ctx, action):
        operation = action['operation']
        if operation in IDA_OPERATIONS:
            if self.ida is None: raise ValueError('No operator-configured IDA provider')
            return self.ida.execute(ctx,action)
        if operation in SANDBOX_OPERATIONS:
            if self.sandbox is None:raise ValueError('No isolated sandbox profile configured; dynamic execution unavailable')
            if operation == 'sandbox_inspect':return self.sandbox.inspect_profile(action['profile'],ctx.check)
            return self.sandbox.run(ctx,action['profile'])
        procedure = action['procedure']
        service = StaticAnalysis(ctx.path, ctx.check)
        if operation == 'headers': return service.preflight()
        if operation == 'strings': return service.strings(max_rows=128, max_text_bytes=32768)
        if operation == 'functions': return observation(service.quick_functions())
        if operation == 'radare_disassemble': return observation(service.assembly(procedure))
        if operation == 'radare_decompile': return observation(service.assembly(procedure, pseudo=True))
        if operation == 'retdec_decompile': return observation(service.retdec(procedure))
        from rea_mcp import SelectedTargetTools
        # Lease enforces exclusivity even if a caller bypasses scheduler resource admission.
        m = ctx.master
        lease = self.pool.acquire(self.engine, ctx.path, m.digest, m.stop, m.deadline,
            time.monotonic(), check=ctx.check, expected_signature=m.before)
        healthy = False
        failure = None
        with self.lock: self.clients.append(lease.client)
        try:
            started_ns = time.monotonic_ns()
            router = SelectedTargetTools(lease.client, ctx.path, lease.inventory,
                lambda event: None, digest=m.digest, expected_signature=m.before,
                read_cache=False, enable_cache=False)
            result = router.execute('procedure_pseudo_code', {'procedure':procedure}, requested_by=ctx.agent)
            ctx.check()
            data = observation(result)
            if result.get('isError') or data.get('ok') is False:
                from rea_ghidra_diagnostics import provider_failure
                failure = provider_failure(data)
                failure.update(procedure=procedure, observed_at_ns=time.time_ns(),
                               started_monotonic_ns=started_ns,
                               observed_monotonic_ns=time.monotonic_ns(),
                               mcp_pid=lease.client.process.pid, session_reused=lease.reused)
                raise ValueError('Ghidra returned failure: '+failure['error'].get('code','unreported'))
            healthy = True
            return {'engine':'ghidra', 'session_reused':lease.reused,
                    'pid':lease.client.process.pid, 'result':data}
        finally:
            lease.release(healthy=healthy)
            if failure is not None:
                from rea_ghidra_diagnostics import KIND
                failure.update(released_monotonic_ns=time.monotonic_ns(),mcp_exit_code=lease.client.process.poll())
                ctx.publish(KIND,failure)

    def close(self):
        if self._pool is not None:self._pool.close()
        ida_closed = self.ida is None or self.ida.close()
        return ida_closed and all(c.process.poll() is not None for c in self.clients)
