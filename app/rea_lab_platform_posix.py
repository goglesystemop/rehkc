"""Existing Linux guarantees behind W2a contracts; fcntl loaded only when needed."""
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import signal
import socket
import socketserver
import stat
import subprocess
import tempfile
import uuid

_BOOT_ID = Path('/proc/sys/kernel/random/boot_id')
# Linux sockaddr_un.sun_path is 108 bytes including the trailing NUL terminator
# (107 usable UTF-8 path bytes). PosixChannel.listen/request enforce this exact
# 107-byte bound before touching the filesystem; control_endpoint keeps its
# conservative 100-byte threshold for automatic short /tmp fallback.
MAX_UNIX_SOCKET_PATH_BYTES = 107
CONTROL_ENDPOINT_MAX_BYTES = 100


def _process_status(proc):
    return (proc / 'stat').read_text().rsplit(')', 1)[1].split()


class PosixStorage:
    def private_directory(self,path):
        path=Path(path).absolute();path.mkdir(mode=0o700,parents=True,exist_ok=True);info=path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077:
            raise ValueError('Private owned directory required; no symlinks')
        return path
    def open_file(self,path,flags,mode=0o600,*,private=True,single_link=True):
        fd=os.open(path,flags|os.O_NOFOLLOW,mode)
        try:
            info=os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or (private and (info.st_uid!=os.getuid() or info.st_mode&0o077))
                    or (single_link and info.st_nlink!=1)):raise ValueError('Private owned regular file required; no shared links')
            return fd
        except BaseException:os.close(fd);raise
    def acquire_lock(self,path,blocking=True):
        import fcntl
        fd=self.open_file(path,os.O_CREAT|os.O_RDWR)
        try:fcntl.flock(fd,fcntl.LOCK_EX|(0 if blocking else fcntl.LOCK_NB));return fd
        except BaseException:os.close(fd);raise
    def release_lock(self,handle):os.close(handle)
    @contextmanager
    def lock(self,path,blocking=True):
        handle=self.acquire_lock(path,blocking)
        try:yield handle
        finally:self.release_lock(handle)
    def flush_file(self,stream):stream.flush();os.fsync(stream.fileno())
    def flush_directory(self,path):
        fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(fd)
        finally:os.close(fd)
    def publish_object(self,source,destination):
        # Caller holds quota/publication lease. Never overwrite an existing object.
        os.link(source,destination,follow_symlinks=False);Path(source).unlink();self.flush_directory(Path(destination).parent)
    def atomic_replace(self,source,destination):os.replace(source,destination)
    def temporary_file(self,directory,prefix='incoming-'):
        stream=tempfile.NamedTemporaryFile(dir=directory,prefix=prefix,delete=False)
        return Path(stream.name),stream

class PosixSecrets:
    def __init__(self,storage):self.storage=storage
    def read_file(self,path,max_bytes):
        with os.fdopen(self.storage.open_file(path,os.O_RDONLY),'rb') as stream:data=stream.read(max_bytes+1)
        if len(data)>max_bytes:raise ValueError('Private secret file budget exceeded')
        return data
    def hmac_key(self,path):
        key=self.read_file(path,257).decode().strip()
        if len(key)!=64 or any(c not in '0123456789abcdef' for c in key):raise ValueError('Expected 32-byte hexadecimal Lab secret')
        return bytes.fromhex(key)

class PosixProcesses:
    def _process_identity(self, pid):
        proc = Path('/proc', str(pid))
        status = _process_status(proc)
        return dict(pid=pid, uid=proc.stat().st_uid, start_ticks=status[19],
                    command_sha256=hashlib.sha256((proc / 'cmdline').read_bytes()).hexdigest())

    def identity(self,pid=None):
        return dict(self._process_identity(pid or os.getpid()), boot_id=_BOOT_ID.read_text().strip())
    def coordinator_identity(self):
        here=self.identity()
        return dict(host=socket.gethostname(),boot=here['boot_id'],pid=here['pid'],start=here['start_ticks'],nonce=uuid.uuid4().hex)
    def owner_alive(self,owner):
        here=self.coordinator_identity()
        if owner['host']!=here['host']:return None
        if owner['boot']!=here['boot']:return False
        try:return self.identity(owner['pid'])['start_ticks']==owner['start']
        except FileNotFoundError:return False
        except (OSError,IndexError):return None
    def spawn(self,command,**kwargs):
        kwargs.setdefault('start_new_session',True);return subprocess.Popen(command,**kwargs)
    def children(self,root_pid):
        entries={}
        for path in Path('/proc').glob('[0-9]*/stat'):
            try:
                fields=path.read_text().rsplit(') ',1)[1].split();entries[int(path.parent.name)]=(int(fields[1]),fields[19])
            except (OSError,ValueError,IndexError):continue
        owned={root_pid};changed=True
        while changed:
            changed=False
            for pid,(parent,_) in entries.items():
                if parent in owned and pid not in owned:owned.add(pid);changed=True
        return {pid:entries[pid][1] for pid in owned if pid!=root_pid and pid in entries}
    def signal_children(self,children,sig):
        if sig=='terminate':sig=signal.SIGTERM
        elif sig=='kill':sig=signal.SIGKILL
        for pid,started in children.items():
            try:
                if self.identity(pid)['start_ticks']==started:os.kill(pid,sig)
            except (OSError,ValueError,IndexError):pass
    def signal_group(self,pid,force=False):
        try:os.killpg(pid,signal.SIGKILL if force else signal.SIGTERM)
        except ProcessLookupError:pass
    def signal_identity(self,identity,force=False):
        if self.identity(identity['pid'])!=identity or not self.is_current_user(identity):raise ValueError('Process birth/ownership changed; signal refused')
        os.kill(identity['pid'],signal.SIGKILL if force else signal.SIGTERM)
    def is_current_user(self,identity):return identity.get('uid')==os.getuid()
    def exited(self,identity):
        pid = identity['pid']
        boot_id = _BOOT_ID.read_text().strip()
        try:
            if dict(self._process_identity(pid), boot_id=boot_id) != identity:
                return True
            status = _process_status(Path('/proc', str(pid)))
        except (FileNotFoundError, ProcessLookupError):
            return True
        # The PID may have been recycled since the identity read.
        return status[19] != identity['start_ticks'] or status[0] == 'Z'
    def available_memory(self):
        available=2*1024**3
        try:
            fields=dict(line.split(':',1) for line in Path('/proc/meminfo').read_text().splitlines());available=int(fields['MemAvailable'].split()[0])*1024
            limit=Path('/sys/fs/cgroup/memory.max').read_text().strip()
            if limit!='max':available=min(available,max(0,int(limit)-int(Path('/sys/fs/cgroup/memory.current').read_text())))
        except (OSError,ValueError,KeyError):pass
        return available

class PosixChannel:
    def __init__(self,storage):self.storage=storage
    def _validate_unix_endpoint(self,endpoint):
        if not isinstance(endpoint,str) or not endpoint.startswith('unix:'):
            raise ValueError('Private Unix endpoint required')
        raw_path=endpoint[5:]
        if not raw_path or '\x00' in raw_path:
            raise ValueError('Invalid Unix socket path')
        encoded=raw_path.encode('utf-8')
        if len(encoded)>MAX_UNIX_SOCKET_PATH_BYTES:
            raise ValueError(
                f'Unix socket path exceeds {MAX_UNIX_SOCKET_PATH_BYTES}-byte limit '
                f'({len(encoded)} UTF-8 bytes; Linux AF_UNIX sun_path max is 107)'
            )
        return Path(raw_path)
    def request(self,endpoint,wire,timeout,max_bytes):
        path=self._validate_unix_endpoint(endpoint)
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as connection:
            connection.settimeout(timeout);connection.connect(str(path));connection.sendall(wire+b'\n')
            with connection.makefile('rb') as stream:return stream.readline(max_bytes+1)
    def listen(self,endpoint,handler,mixin):
        path=self._validate_unix_endpoint(endpoint)
        self.storage.private_directory(path.parent)
        if path.exists() or path.is_symlink():
            info=path.lstat()
            if not stat.S_ISSOCK(info.st_mode) or info.st_uid!=os.getuid():raise ValueError('Refusing unsafe socket replacement')
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as probe:
                try:probe.connect(str(path))
                except ConnectionRefusedError:path.unlink()
                else:raise ValueError('Lab endpoint already active')
        class Server(mixin,socketserver.ThreadingUnixStreamServer):pass
        server=None
        try:
            server=Server(str(path),handler)
            os.chmod(path,0o600)
        except BaseException:
            if server is not None:
                try:server.server_close()
                except OSError:pass
            try:
                if path.exists() and not path.is_symlink() and stat.S_ISSOCK(path.lstat().st_mode):
                    path.unlink(missing_ok=True)
            except OSError:pass
            raise
        return server,lambda:path.unlink(missing_ok=True)
    def executor_endpoint(self,root):
        key=hashlib.sha256(str(Path(root).absolute()).encode()).hexdigest()[:24]
        return 'unix:'+str(self.storage.private_directory(Path('/tmp')/('rea-executor-'+key))/'executor.sock')
    def control_endpoint(self,root,worker_id):
        endpoint='unix:'+str(Path(root)/'worker.sock')
        return endpoint if len(endpoint.encode('utf-8'))<=CONTROL_ENDPOINT_MAX_BYTES else 'unix:/tmp/rea-lab-'+worker_id+'/worker.sock'

class PosixLifecycle:
    @contextmanager
    def stop_handlers(self,event):
        previous={sig:signal.getsignal(sig) for sig in (signal.SIGTERM,signal.SIGINT)}
        try:
            for sig in previous:signal.signal(sig,lambda *args:event.set())
            yield
        finally:
            for sig,handler in previous.items():signal.signal(sig,handler)
    def notify(self,state):
        if state not in ('ready','draining','stopped'):raise ValueError('Invalid lifecycle state')

def create_backend():
    from rea_lab_platform import PlatformBackend
    storage=PosixStorage()
    return PlatformBackend('linux-posix',{k:True for k in ('private_storage','process_owner','native_process','mcp_stdio','local_ipc','service_lifecycle','secrets','posix_native_guard','static_native_tools')},
        storage,PosixProcesses(),PosixSecrets(storage),PosixChannel(storage),PosixLifecycle())
