"""Lazy Windows backend. On other hosts the boundary remains fail-closed."""
from rea_lab_platform import PlatformBackend,PlatformUnavailable

class Unimplemented:
    def __init__(self,platform,component):self.platform,self.component=platform,component
    def __getattr__(self,name):
        if name.startswith('_'):raise AttributeError(name)
        def unavailable(*args,**kwargs):
            raise PlatformUnavailable(self.platform+': '+self.component+'.'+name+' requires a W2b implementation')
        return unavailable

def unavailable_backend(name='win32'):
    import sys
    if name=='win32' and sys.platform=='win32':
        from rea_lab_windows_storage import WindowsStorage,WindowsSecrets
        from rea_lab_windows_process import WindowsProcesses,WindowsForegroundLifecycle
        from rea_lab_windows_ipc import WindowsChannel
        storage=WindowsStorage();processes=WindowsProcesses()
        caps={k:True for k in ('private_storage','process_owner','native_process','local_ipc','service_lifecycle','secrets')}
        caps.update(mcp_stdio=False,posix_native_guard=False,static_native_tools=False,scm_service=False,directory_fsync=False)
        return PlatformBackend('windows-native-foreground',caps,storage,processes,WindowsSecrets(storage),WindowsChannel(processes),WindowsForegroundLifecycle(processes))
    return PlatformBackend(name,{k:False for k in ('private_storage','process_owner','native_process','mcp_stdio','local_ipc','service_lifecycle','secrets')},
        *[Unimplemented(name,k) for k in ('storage','processes','secrets','channel','lifecycle')])
