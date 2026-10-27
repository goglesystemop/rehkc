"""Allowlisted static engine adapter for the phase-2 scheduler."""
import re
import threading
import time
from rea_analysis import StaticAnalysis, observation
from rea_analysis_session import AnalysisSessionPool
from rea_mcp import SelectedTargetTools

OPERATIONS = ('headers', 'strings', 'functions', 'ghidra_decompile', 'radare_disassemble',
              'radare_decompile', 'retdec_decompile')


def validate_action(action):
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
    def __init__(self, engine):
        self.engine = engine
        self.pool = AnalysisSessionPool()
        self.clients = []
        self.lock = threading.Lock()

    def execute(self, ctx, action):
        validate_action(action)
        ctx.check()
        operation, procedure = action['operation'], action['procedure']
        service = StaticAnalysis(ctx.path, ctx.check)
        if operation == 'headers': return service.preflight()
        if operation == 'strings': return service.strings(max_rows=128, max_text_bytes=32768)
        if operation == 'functions': return observation(service.quick_functions())
        if operation == 'radare_disassemble': return observation(service.assembly(procedure))
        if operation == 'radare_decompile': return observation(service.assembly(procedure, pseudo=True))
        if operation == 'retdec_decompile': return observation(service.retdec(procedure))
        # Lease enforces exclusivity even if a caller bypasses scheduler resource admission.
        m = ctx.master
        lease = self.pool.acquire(self.engine, ctx.path, m.digest, m.stop, m.deadline,
            time.monotonic(), check=ctx.check, expected_signature=m.before)
        healthy = False
        with self.lock: self.clients.append(lease.client)
        try:
            router = SelectedTargetTools(lease.client, ctx.path, lease.inventory,
                lambda event: None, digest=m.digest, expected_signature=m.before,
                read_cache=False, enable_cache=False)
            result = router.execute('procedure_pseudo_code', {'procedure':procedure}, requested_by=ctx.agent)
            ctx.check()
            data = observation(result)
            if result.get('isError') or data.get('ok') is False:
                raise ValueError('Ghidra returned failure: '+str(data)[:3000])
            healthy = True
            return {'engine':'ghidra', 'session_reused':lease.reused,
                    'pid':lease.client.process.pid, 'result':data}
        finally:
            lease.release(healthy=healthy)

    def close(self):
        self.pool.close()
        return all(c.process.poll() is not None for c in self.clients)
