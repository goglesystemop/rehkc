"""Import-safe W2b boundary. NO Windows APIs, ACL emulation, services or execution.

Test doubles belong in tests; this production backend deliberately fails closed.
"""
from rea_lab_platform import PlatformBackend,PlatformUnavailable

class Unimplemented:
    def __init__(self,platform,component):self.platform,self.component=platform,component
    def __getattr__(self,name):
        if name.startswith('_'):raise AttributeError(name)
        def unavailable(*args,**kwargs):
            raise PlatformUnavailable(self.platform+': '+self.component+'.'+name+' requires a W2b implementation')
        return unavailable

def unavailable_backend(name='win32'):
    return PlatformBackend(name,{k:False for k in ('private_storage','process_owner','native_process','mcp_stdio','local_ipc','service_lifecycle','secrets')},
        *[Unimplemented(name,k) for k in ('storage','processes','secrets','channel','lifecycle')])
