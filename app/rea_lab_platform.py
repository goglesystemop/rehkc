"""W2a OS boundaries. Importing contracts never probes or mutates the host.

Only the Linux/POSIX backend is implemented. Selection is trusted local code,
never an environment/RPC/model-provided backend or a silent permissive fallback.
"""
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import sys
from typing import Protocol,runtime_checkable

class PlatformUnavailable(RuntimeError):pass

@runtime_checkable
class ExecutionHost(Protocol):
    def ensure(self): ...
    def forward(self,request): ...
    def stop_owned(self,timeout=120): ...

@runtime_checkable
class ProcessOwner(Protocol):
    def identity(self,pid=None): ...
    def coordinator_identity(self): ...
    def owner_alive(self,owner): ...
    def spawn(self,command,**kwargs): ...
    def children(self,pid): ...
    def signal_children(self,children,sig): ...
    def signal_group(self,pid,force=False): ...
    def signal_identity(self,identity,force=False): ...
    def exited(self,identity): ...
    def is_current_user(self,identity): ...
    def available_memory(self): ...

@runtime_checkable
class PrivateStorage(Protocol):
    def private_directory(self,path): ...
    def open_file(self,path,flags,mode=0o600,*,private=True,single_link=True): ...
    def acquire_lock(self,path,blocking=True): ...
    def release_lock(self,handle): ...
    def lock(self,path,blocking=True): ...
    def flush_file(self,stream): ...
    def flush_directory(self,path): ...
    def publish_object(self,source,destination): ...
    def atomic_replace(self,source,destination): ...
    def temporary_file(self,directory,prefix='incoming-'): ...

@runtime_checkable
class SecretProvider(Protocol):
    def read_file(self,path,max_bytes): ...
    def hmac_key(self,path): ...

@runtime_checkable
class LocalExecutorChannel(Protocol):
    def request(self,endpoint,wire,timeout,max_bytes): ...
    def listen(self,endpoint,handler,mixin): ...
    def executor_endpoint(self,root): ...
    def control_endpoint(self,root,worker_id): ...

@runtime_checkable
class ServiceLifecycle(Protocol):
    def stop_handlers(self,event): ...
    def notify(self,state): ...

@dataclass(frozen=True)
class PlatformBackend:
    name: str
    capabilities: dict
    storage: PrivateStorage
    processes: ProcessOwner
    secrets: SecretProvider
    channel: LocalExecutorChannel
    lifecycle: ServiceLifecycle

    def require(self,feature):
        if self.capabilities.get(feature) is not True:
            raise PlatformUnavailable(self.name+': '+feature+' is not implemented; no OS fallback')

_override=ContextVar('rea_trusted_platform_backend',default=None)
_default=None

def backend_for(name):
    if name.startswith('linux'):
        from rea_lab_platform_posix import create_backend
        return create_backend()
    from rea_lab_platform_windows import unavailable_backend
    return unavailable_backend(name)

def get_platform():
    global _default
    explicit=_override.get()
    if explicit is not None:return explicit
    if _default is None:_default=backend_for(sys.platform)
    return _default

def configure_process_backend(backend):
    """Trusted bootstrap only, before serving requests; never selected by RPC/LLM.

    A service policy must apply to native/IPC worker threads too, not just the
    bootstrap ContextVar. SCM entry verifies sealed configuration before calling.
    """
    global _default
    if not isinstance(backend,PlatformBackend):raise TypeError('PlatformBackend required')
    _default=backend

@contextmanager
def using_backend(backend):
    """Trusted dependency injection for tests/embedding, never remote configuration."""
    token=_override.set(backend)
    try:yield backend
    finally:_override.reset(token)
