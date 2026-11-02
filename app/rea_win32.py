"""Reviewed Win32 primitives, loaded ONLY by the native Windows backend.

No DLL load/probe on POSIX. ctypes signatures use pointer-sized HANDLEs on x64.
No shell, arbitrary library loading or model-provided code is exposed.
"""
import sys
if sys.platform!='win32':raise ImportError('Win32 primitives require Windows')
import ctypes as c
from ctypes import wintypes as w
from contextlib import contextmanager
import os

P=c.c_void_p;DWORD=w.DWORD;HANDLE=w.HANDLE;SIZE=c.c_size_t;ULONG_PTR=SIZE
INVALID=c.c_void_p(-1).value
K=c.WinDLL('kernel32',use_last_error=True);A=c.WinDLL('advapi32',use_last_error=True)
def api(dll,name,result,args):
    fn=getattr(dll,name);fn.restype=result;fn.argtypes=args;return fn
def checked(value):
    if not value:raise c.WinError(c.get_last_error())
    return value
def handle(value):
    if value in (None,0,INVALID):raise c.WinError(c.get_last_error())
    return value
Close=api(K,'CloseHandle',w.BOOL,[HANDLE]);LocalFree=api(K,'LocalFree',P,[P])
CurrentProcess=api(K,'GetCurrentProcess',HANDLE,[]);CurrentThread=api(K,'GetCurrentThread',HANDLE,[])
OpenProcess=api(K,'OpenProcess',HANDLE,[DWORD,w.BOOL,DWORD])
OpenToken=api(A,'OpenProcessToken',w.BOOL,[HANDLE,DWORD,c.POINTER(HANDLE)])
OpenThreadToken=api(A,'OpenThreadToken',w.BOOL,[HANDLE,DWORD,w.BOOL,c.POINTER(HANDLE)])
GetToken=api(A,'GetTokenInformation',w.BOOL,[HANDLE,c.c_int,P,DWORD,c.POINTER(DWORD)])
SidString=api(A,'ConvertSidToStringSidW',w.BOOL,[P,c.POINTER(P)])
SDDL=api(A,'ConvertStringSecurityDescriptorToSecurityDescriptorW',w.BOOL,[w.LPCWSTR,DWORD,c.POINTER(P),c.POINTER(DWORD)])
GetSecurity=api(A,'GetSecurityInfo',DWORD,[HANDLE,c.c_int,DWORD,c.POINTER(P),c.POINTER(P),c.POINTER(P),c.POINTER(P),c.POINTER(P)])
GetAclInfo=api(A,'GetAclInformation',w.BOOL,[P,P,DWORD,c.c_int])
GetAce=api(A,'GetAce',w.BOOL,[P,DWORD,c.POINTER(P)])
GetSDControl=api(A,'GetSecurityDescriptorControl',w.BOOL,[P,c.POINTER(w.WORD),c.POINTER(DWORD)])
CreateFile=api(K,'CreateFileW',HANDLE,[w.LPCWSTR,DWORD,DWORD,P,DWORD,DWORD,HANDLE])
CreateDirectory=api(K,'CreateDirectoryW',w.BOOL,[w.LPCWSTR,P])
GetFileInfo=api(K,'GetFileInformationByHandle',w.BOOL,[HANDLE,P])
Flush=api(K,'FlushFileBuffers',w.BOOL,[HANDLE])
MoveFile=api(K,'MoveFileExW',w.BOOL,[w.LPCWSTR,w.LPCWSTR,DWORD])
GetVolumePath=api(K,'GetVolumePathNameW',w.BOOL,[w.LPCWSTR,w.LPWSTR,DWORD])
GetVolumeInfo=api(K,'GetVolumeInformationW',w.BOOL,[w.LPCWSTR,w.LPWSTR,DWORD,P,P,P,w.LPWSTR,DWORD])
LockFile=api(K,'LockFileEx',w.BOOL,[HANDLE,DWORD,DWORD,DWORD,DWORD,P])
UnlockFile=api(K,'UnlockFileEx',w.BOOL,[HANDLE,DWORD,DWORD,DWORD,P])
Wait=api(K,'WaitForSingleObject',DWORD,[HANDLE,DWORD])
CreateEvent=api(K,'CreateEventW',HANDLE,[P,w.BOOL,w.BOOL,w.LPCWSTR])
OpenEvent=api(K,'OpenEventW',HANDLE,[DWORD,w.BOOL,w.LPCWSTR]);SetEvent=api(K,'SetEvent',w.BOOL,[HANDLE])
CancelIo=api(K,'CancelIoEx',w.BOOL,[HANDLE,P])
GetOverlapped=api(K,'GetOverlappedResult',w.BOOL,[HANDLE,P,c.POINTER(DWORD),w.BOOL])
ReadFile=api(K,'ReadFile',w.BOOL,[HANDLE,P,DWORD,c.POINTER(DWORD),P])
WriteFile=api(K,'WriteFile',w.BOOL,[HANDLE,P,DWORD,c.POINTER(DWORD),P])

class SA(c.Structure):_fields_=[('length',DWORD),('descriptor',P),('inherit',w.BOOL)]
class FILETIME(c.Structure):_fields_=[('low',DWORD),('high',DWORD)]
class FILEINFO(c.Structure):
    _fields_=[('attributes',DWORD),('created',FILETIME),('accessed',FILETIME),('written',FILETIME),
              ('volume',DWORD),('size_hi',DWORD),('size_lo',DWORD),('links',DWORD),('index_hi',DWORD),('index_lo',DWORD)]
class OVERLAPPED(c.Structure):
    _fields_=[('internal',ULONG_PTR),('internal_high',ULONG_PTR),('offset',DWORD),('offset_hi',DWORD),('event',HANDLE)]
class ACLINFO(c.Structure):_fields_=[('count',DWORD),('used',DWORD),('free',DWORD)]

def sid_text(pointer):
    text=P();checked(SidString(pointer,c.byref(text)))
    try:return c.wstring_at(text)
    finally:LocalFree(text)
def token_sid(token):
    needed=DWORD();GetToken(token,1,None,0,c.byref(needed))
    data=c.create_string_buffer(needed.value);checked(GetToken(token,1,data,len(data),c.byref(needed)))
    return sid_text(c.cast(data,c.POINTER(P))[0])
def process_sid(process=None):
    token=HANDLE();checked(OpenToken(process or CurrentProcess(),8,c.byref(token)))
    try:return token_sid(token)
    finally:Close(token)
def impersonated_sid():
    # Windows 8+ read-only current-thread-token pseudo handle: TOKEN_QUERY only.
    # Works at SecurityIdentification without acquiring another user's token
    # handle or granting the service SeImpersonatePrivilege. No CloseHandle.
    return token_sid(HANDLE(-5))

def object_owner(h):
    owner=P();descriptor=P();error=GetSecurity(h,1,1,c.byref(owner),None,None,None,c.byref(descriptor))
    if error:raise c.WinError(error)
    try:return sid_text(owner)
    finally:LocalFree(descriptor)

@contextmanager
def security(sid,*,directory=False,inherit=False,peer_sids=()):
    # Protected DACL, no Everyone/Users/Administrators grant. SYSTEM is explicit.
    flags='OICI' if directory else ''
    descriptor=P();text='O:'+sid+'D:P(A;'+flags+';FA;;;'+sid+')(A;'+flags+';FA;;;SY)'
    import re
    for peer in sorted(set(peer_sids)-{sid,'S-1-5-18'}):
        if not re.fullmatch(r'S-1-\d+(?:-\d+){1,15}',peer):raise ValueError('Invalid enrolled pipe SID')
        text+='(A;;0x12019b;;;'+peer+')'  # No FILE_CREATE_PIPE_INSTANCE/write-DACL/owner.
    checked(SDDL(text,1,c.byref(descriptor),None));sa=SA(c.sizeof(SA),descriptor,inherit)
    try:yield c.byref(sa)
    finally:LocalFree(descriptor)

def validate_acl(h,sid,*,object_type=1):
    owner=P();acl=P();descriptor=P()
    error=GetSecurity(h,object_type,5,c.byref(owner),None,c.byref(acl),None,c.byref(descriptor))
    if error:raise c.WinError(error)
    try:
        if sid_text(owner) not in (sid,'S-1-5-18') or not acl:raise PermissionError('Private owner and explicit DACL required')
        info=ACLINFO();checked(GetAclInfo(acl,c.byref(info),c.sizeof(info),2));own=False
        for index in range(info.count):
            ace=P();checked(GetAce(acl,index,c.byref(ace)));header=c.string_at(ace,8)
            kind,flags=header[0],header[1]
            # Only ordinary allow/deny ACEs are supported, fail closed on callbacks/object ACEs.
            if kind not in (0,1):raise PermissionError('Unsupported private ACL entry')
            allowed_sid=sid_text(P(ace.value+8))
            if kind==0:
                if allowed_sid not in (sid,'S-1-5-18'):raise PermissionError('Private DACL grants another principal')
                if allowed_sid==sid and not flags&8:own=True
        if not own:raise PermissionError('Private DACL lacks current user access')
        return dict(owner_sid=sid_text(owner),ace_count=info.count)
    finally:LocalFree(descriptor)

def file_info(h):
    info=FILEINFO();checked(GetFileInfo(h,c.byref(info)));return info

@contextmanager
def overlapped():
    event=handle(CreateEvent(None,True,False,None));ov=OVERLAPPED();ov.event=event
    try:yield ov
    finally:Close(event)

def finish_io(h,ov,success,timeout):
    error=c.get_last_error();count=DWORD()
    if not success and error!=997:raise c.WinError(error)
    if not success and Wait(ov.event,max(1,int(timeout*1000)))!=0:
        CancelIo(h,c.byref(ov));GetOverlapped(h,c.byref(ov),c.byref(count),True)
        raise TimeoutError('Windows private IPC deadline expired')
    checked(GetOverlapped(h,c.byref(ov),c.byref(count),False));return count.value

def read_exact(h,size,timeout):
    import time
    result=bytearray();deadline=time.monotonic()+timeout
    while len(result)<size:
        remaining=deadline-time.monotonic()
        if remaining<=0:raise TimeoutError('Windows pipe read deadline')
        data=c.create_string_buffer(min(65536,size-len(result)))
        with overlapped() as ov:n=finish_io(h,ov,ReadFile(h,data,len(data),None,c.byref(ov)),remaining)
        if not n:raise EOFError('Windows pipe closed')
        result.extend(data.raw[:n])
    return bytes(result)
def write_all(h,data,timeout):
    import time
    offset=0;deadline=time.monotonic()+timeout
    while offset<len(data):
        remaining=deadline-time.monotonic()
        if remaining<=0:raise TimeoutError('Windows pipe write deadline')
        block=data[offset:offset+65536];buffer=c.create_string_buffer(block)
        with overlapped() as ov:n=finish_io(h,ov,WriteFile(h,buffer,len(block),None,c.byref(ov)),remaining)
        if not n:raise EOFError('Windows pipe closed')
        offset+=n
