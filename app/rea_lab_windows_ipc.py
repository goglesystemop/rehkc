"""Local Win32 named pipes. DACL + peer token SID; existing HMAC/fences unchanged."""
import hashlib
import io
from pathlib import Path
import re
import struct
import threading
import time
from rea_win32 import *
CreateNamedPipe=api(K,'CreateNamedPipeW',HANDLE,[w.LPCWSTR,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,P])
ConnectPipe=api(K,'ConnectNamedPipe',w.BOOL,[HANDLE,P]);DisconnectPipe=api(K,'DisconnectNamedPipe',w.BOOL,[HANDLE])
WaitPipe=api(K,'WaitNamedPipeW',w.BOOL,[w.LPCWSTR,DWORD])
ServerPid=api(K,'GetNamedPipeServerProcessId',w.BOOL,[HANDLE,c.POINTER(DWORD)])
ClientPid=api(K,'GetNamedPipeClientProcessId',w.BOOL,[HANDLE,c.POINTER(DWORD)])
Impersonate=api(A,'ImpersonateNamedPipeClient',w.BOOL,[HANDLE]);Revert=api(A,'RevertToSelf',w.BOOL,[])

def pipe_name(endpoint):
    if not re.fullmatch(r'pipe:rea-[a-f0-9]{32,64}(?:-(?:control|executor))?',endpoint):raise ValueError('Private local REA pipe endpoint required')
    return '\\\\.\\pipe\\'+endpoint[5:]
def receive(h,timeout,limit):
    start=time.monotonic();length=struct.unpack('<I',read_exact(h,4,timeout))[0]
    if not 0<length<=limit:raise ValueError('Named-pipe frame budget exceeded')
    return read_exact(h,length,max(.001,timeout-(time.monotonic()-start)))
def send(h,data,timeout,limit):
    if not 0<len(data)<=limit:raise ValueError('Named-pipe frame budget exceeded')
    write_all(h,struct.pack('<I',len(data))+data,timeout)
class PipeConnection:
    def __init__(self,h,wire,limit):self.handle,self.wire,self.limit=h,wire,limit;self.sent=False
    def makefile(self,mode,buffering=-1):
        if mode!='rb':raise ValueError('Only bounded pipe request input supported')
        return io.BytesIO(self.wire+b'\n')
    def sendall(self,data):send(self.handle,data.removesuffix(b'\n'),5,self.limit);self.sent=True
    def settimeout(self,timeout):pass  # Every overlapped operation has its own deadline.
class PipeServer:
    def __init__(self,channel,endpoint,handler):
        self.channel,self.endpoint,self.handler=channel,endpoint,handler;self.stop=threading.Event()
        self.lock=threading.RLock();self.clients={};self.threads=[];self.closed=False;self.pending=self._create(True)
    def _create(self,first=False):
        with security(self.channel.sid,peer_sids=self.channel.peer_sids) as sa:return handle(CreateNamedPipe(pipe_name(self.endpoint),3|0x40000000|(0x80000 if first else 0),8,16,65536,65536,5000,sa))
    def serve_forever(self):
        from rea_lab_protocol import MAX_MESSAGE
        while not self.stop.is_set():
            h=self.pending
            with overlapped() as ov:
                ok=ConnectPipe(h,c.byref(ov));error=c.get_last_error()
                if not ok and error not in (997,535):
                    if self.stop.is_set():return
                    if error in (109,232,233):
                        self.pending=self._create();DisconnectPipe(h);Close(h);continue
                    raise c.WinError(error)
                while not ok and error==997 and Wait(ov.event,50)!=0:
                    if self.stop.is_set():
                        CancelIo(h,c.byref(ov));n=DWORD();GetOverlapped(h,c.byref(ov),c.byref(n),True);return
                if not ok and error==997:
                    n=DWORD()
                    if not GetOverlapped(h,c.byref(ov),c.byref(n),False):
                        error=c.get_last_error()
                        if self.stop.is_set():return
                        if error not in (109,232,233):raise c.WinError(error)
                        # A client can close between connection and completion.
                        # Retain a name-owning instance before discarding it;
                        # a disconnect must not kill the accept loop.
                        self.pending=self._create();DisconnectPipe(h);Close(h);continue
            self.pending=self._create()  # Retain a name-owning instance before handoff.
            with self.lock:
                if len(self.clients)>=8:DisconnectPipe(h);Close(h);continue
                self.clients[h]=True
            self.threads=[t for t in self.threads if t.is_alive()]
            thread=threading.Thread(target=self._client,args=(h,MAX_MESSAGE),daemon=False);self.threads.append(thread);thread.start()
    def _client(self,h,limit):
        try:
            wire=receive(h,5,limit);checked(Impersonate(h))
            try:
                if impersonated_sid() not in self.channel.peer_sids:raise PermissionError('Named-pipe peer SID outside enrolled grant')
            finally:checked(Revert())
            pid=DWORD();checked(ClientPid(h,c.byref(pid)));connection=PipeConnection(h,wire,limit)
            self.handler(connection,('local',pid.value),self)
            # DisconnectNamedPipe discards unread data. Bounded acknowledgement
            # avoids unbounded server FlushFileBuffers and proves client consumed it.
            if connection.sent and read_exact(h,1,2)!=b'\x06':raise ValueError('Pipe acknowledgement invalid')
        except (OSError,ValueError,EOFError,TimeoutError):pass
        finally:
            with self.lock:self.clients.pop(h,None);DisconnectPipe(h);Close(h)
    def shutdown(self):self.stop.set()
    def server_close(self):
        if self.closed:return
        self.closed=True;self.stop.set()
        with self.lock:
            for h in self.clients:CancelIo(h,None)
        for thread in self.threads:thread.join(timeout=6)
        Close(self.pending)
class WindowsChannel:
    def __init__(self,processes,*,peer_sids=None,expected_servers=None):
        self.processes=processes;self.sid=processes.sid
        self.peer_sids=frozenset(peer_sids if peer_sids is not None else [self.sid]);self.expected_servers=expected_servers or {}
    def executor_endpoint(self,root):return 'pipe:rea-'+hashlib.sha256(str(Path(root)).casefold().encode()).hexdigest()+'-executor'
    def control_endpoint(self,root,worker_id):return 'pipe:rea-'+worker_id+'-control'
    def listen(self,endpoint,handler,mixin):
        server=PipeServer(self,endpoint,handler);return server,lambda:None
    def request(self,endpoint,wire,timeout,max_bytes,*,expected_server_sid=None):
        name=pipe_name(endpoint);deadline=time.monotonic()+timeout
        while True:
            # Identification-only SQOS: peer may inspect token, never act as client.
            h=CreateFile(name,0x12019b,0,None,3,0x40000000|0x00100000|0x00010000,None)
            if h not in (None,0,INVALID):break
            error=c.get_last_error()
            if error==2:raise FileNotFoundError('REA named pipe not listening')
            if error!=231:raise c.WinError(error)
            remaining=deadline-time.monotonic()
            if remaining<=0:raise TimeoutError('REA pipe connection deadline')
            WaitPipe(name,max(1,min(50,int(remaining*1000))))
        try:
            expected=expected_server_sid or self.expected_servers.get(endpoint)
            if expected:
                if not re.fullmatch(r'S-1-\d+(?:-\d+){1,15}',expected) or object_owner(h)!=expected:raise PermissionError('Named-pipe server owner SID mismatch')
            else:
                pid=DWORD();checked(ServerPid(h,c.byref(pid)));identity=self.processes.identity(pid.value)
                if not self.processes.is_current_user(identity):raise PermissionError('Named-pipe server SID mismatch')
            send(h,wire,max(.001,deadline-time.monotonic()),max_bytes)
            response=receive(h,max(.001,deadline-time.monotonic()),max_bytes)
            write_all(h,b'\x06',max(.001,deadline-time.monotonic()));return response
        finally:Close(h)
