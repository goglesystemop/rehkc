"""Provision ONLY new REA objects. No existing profile ACL migration or LSA edits."""
import hashlib
import os
from pathlib import Path
import struct
from rea_win32 import *

SetSecurity=api(A,'SetNamedSecurityInfoW',DWORD,[w.LPWSTR,c.c_int,DWORD,P,P,P,P])
SDOwner=api(A,'GetSecurityDescriptorOwner',w.BOOL,[P,c.POINTER(P),c.POINTER(w.BOOL)])
SDDacl=api(A,'GetSecurityDescriptorDacl',w.BOOL,[P,c.POINTER(w.BOOL),c.POINTER(P),c.POINTER(w.BOOL)])
LookupPrivilege=api(A,'LookupPrivilegeValueW',w.BOOL,[w.LPCWSTR,w.LPCWSTR,P])
PrivilegeName=api(A,'LookupPrivilegeNameW',w.BOOL,[w.LPCWSTR,P,w.LPWSTR,c.POINTER(DWORD)])
Adjust=api(A,'AdjustTokenPrivileges',w.BOOL,[HANDLE,w.BOOL,P,DWORD,P,P])
class LUID(c.Structure):_fields_=[('low',DWORD),('high',w.LONG)]
class TOKENPRIV(c.Structure):_fields_=[('count',DWORD),('luid',LUID),('attributes',DWORD)]

@contextmanager
def privilege(name):
    """Temporarily enable an existing admin token privilege; never grant a right."""
    token=HANDLE();checked(OpenToken(CurrentProcess(),0x28,c.byref(token)));state=TOKENPRIV(1,LUID(),2);previous=TOKENPRIV();length=DWORD()
    try:
        checked(LookupPrivilege(None,name,c.byref(state.luid)));c.set_last_error(0)
        checked(Adjust(token,False,c.byref(state),c.sizeof(previous),c.byref(previous),c.byref(length)))
        if c.get_last_error()==1300:raise PermissionError('Existing token lacks '+name+'; no rights changed')
        try:yield
        finally:checked(Adjust(token,False,c.byref(previous),0,None,None))
    finally:Close(token)

def token_privileges():
    token=HANDLE();checked(OpenToken(CurrentProcess(),8,c.byref(token)))
    try:
        needed=DWORD();GetToken(token,3,None,0,c.byref(needed));data=c.create_string_buffer(needed.value);checked(GetToken(token,3,data,len(data),c.byref(needed)))
        count=DWORD.from_buffer(data).value;result=[]
        for index in range(count):
            offset=4+index*12;luid=LUID.from_buffer_copy(data.raw[offset:offset+8]);size=DWORD(256);text=c.create_unicode_buffer(256)
            checked(PrivilegeName(None,c.byref(luid),text,c.byref(size)))
            result.append(dict(name=text.value,enabled=bool(struct.unpack_from('<I',data.raw,offset+8)[0]&2)))
        return result
    finally:Close(token)

def descriptor(owner,readers=(),*,directory=False):
    flags='OICI' if directory else '';sddl='O:'+owner+'D:P(A;'+flags+';FA;;;'+owner+')(A;'+flags+';FA;;;SY)'
    return sddl+''.join('(A;'+flags+';0x1200a9;;;'+sid+')' for sid in sorted(set(readers)-{owner,'S-1-5-18'}))

def apply_new_acl(path,owner,readers=()):
    """Caller holds the new-install scope; paths must already be verified no-reparse."""
    path=Path(path);sd=P();checked(SDDL(descriptor(owner,readers,directory=path.is_dir()),1,c.byref(sd),None))
    try:
        own=P();acl=P();present=w.BOOL();defaulted=w.BOOL();checked(SDOwner(sd,c.byref(own),c.byref(defaulted)))
        checked(SDDacl(sd,c.byref(present),c.byref(acl),c.byref(defaulted)))
        result=SetSecurity(str(path),1,0x80000005,own,None,acl,None)
        if result:raise c.WinError(result)
    finally:LocalFree(sd)

def acl_snapshot(h,*,object_type=1):
    owner=P();acl=P();sd=P();error=GetSecurity(h,object_type,5,c.byref(owner),None,c.byref(acl),None,c.byref(sd))
    if error:raise c.WinError(error)
    try:
        if not acl:raise PermissionError('Null DACL refused')
        control=w.WORD();revision=DWORD();checked(GetSDControl(sd,c.byref(control),c.byref(revision)))
        info=ACLINFO();checked(GetAclInfo(acl,c.byref(info),c.sizeof(info),2));entries=[]
        for i in range(info.count):
            ace=P();checked(GetAce(acl,i,c.byref(ace)));raw=c.string_at(ace,8)
            if raw[0]!=0:raise PermissionError('Only explicitly provisioned allow ACEs accepted')
            mask=struct.unpack_from('<I',raw,4)[0]
            for generic,specific in ((0x10000000,0x1f01ff),(0x80000000,0x120089),(0x40000000,0x120116),(0x20000000,0x1200a0)):
                if mask&generic:mask=(mask&~generic)|specific
            entries.append(dict(sid=sid_text(P(ace.value+8)),mask=mask,flags=raw[1]))
        return dict(owner=sid_text(owner),protected=bool(control.value&0x1000),entries=entries)
    finally:LocalFree(sd)

def verify_acl(h,owner,readers=()):
    snapshot=acl_snapshot(h);allowed={owner:0x1f01ff,'S-1-5-18':0x1f01ff,**{sid:0x1200a9 for sid in readers if sid not in (owner,'S-1-5-18')}}
    if snapshot['owner']!=owner or not snapshot['protected']:raise PermissionError('Pinned owner/protected DACL mismatch')
    seen=set()
    for entry in snapshot['entries']:
        if entry['sid'] not in allowed or entry['mask']!=allowed[entry['sid']] or entry['flags']&8:raise PermissionError('Unexpected service/runtime ACL grant')
        seen.add(entry['sid'])
    if seen!=set(allowed):raise PermissionError('Missing explicit service/runtime ACL grant')
    return snapshot

def read_verified(path,owner,readers=(),*,max_bytes=64*1024**2,backup=False):
    from rea_lab_windows_storage import WindowsStorage
    storage=WindowsStorage();path=storage.path(path)
    with storage.parents(path):h=handle(CreateFile(str(path),0x80020000,3,None,3,0x00200000|(0x02000000 if backup else 0),None))
    try:
        info=file_info(h)
        if info.attributes&(0x400|0x10) or info.links!=1:raise PermissionError('Regular unlinked service/runtime file required')
        verify_acl(h,owner,readers)
        import msvcrt
        fd=msvcrt.open_osfhandle(h,os.O_RDONLY|os.O_BINARY);h=None
        with os.fdopen(fd,'rb') as stream:data=stream.read(max_bytes+1)
        if len(data)>max_bytes:raise ValueError('Service/runtime file budget exceeded')
        return data
    finally:
        if h:Close(h)


def token_has_sid(sid):
    from_text=api(A,'ConvertStringSidToSidW',w.BOOL,[w.LPCWSTR,c.POINTER(P)])
    member=api(A,'CheckTokenMembership',w.BOOL,[HANDLE,P,c.POINTER(w.BOOL)])
    value=P()
    checked(from_text(sid,c.byref(value)))
    try:
        present=w.BOOL()
        checked(member(None,value,c.byref(present)))
        return bool(present.value)
    finally:
        LocalFree(value)


def publish_readable(path, raw, *, owner, readers, replace=False):
    """Publish a protected witness/health record with read-only peer access."""
    import secrets
    from rea_lab_windows_storage import WindowsStorage
    storage = WindowsStorage()
    path = storage.path(path)
    temporary = path.with_name('pending-' + secrets.token_hex(16))
    try:
        with os.fdopen(storage.open_file(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, private=False), 'wb') as stream:
            stream.write(raw)
            storage.flush_file(stream)
        apply_new_acl(temporary, owner, readers)
        if read_verified(temporary, owner, readers, max_bytes=len(raw)) != raw:
            raise PermissionError('Shared observation changed during publication')
        with storage.parents(path):
            checked(MoveFile(str(temporary), str(path), 8 | int(replace)))
    finally:
        temporary.unlink(missing_ok=True)


@contextmanager
def observation_lock(path, *, owner, readers, timeout=10):
    """Lock one enrolled gate across privilege roles without granting file writes."""
    import msvcrt
    import time
    from rea_lab_windows_storage import WindowsStorage
    storage = WindowsStorage()
    path = storage.path(path)
    deadline = time.monotonic() + timeout
    while True:
        with storage.parents(path):
            h = handle(CreateFile(str(path), 0x80020000, 3, None, 3, 0x00200000, None))
        try:
            info = file_info(h)
            if info.attributes & (0x400 | 0x10) or info.links != 1:
                raise PermissionError('Protected management lock must be an unlinked regular file')
            verify_acl(h, owner, readers)
            fd = msvcrt.open_osfhandle(h, os.O_RDONLY | os.O_BINARY)
            h = None
        finally:
            if h:
                Close(h)
        try:
            storage._lock_handle(fd, blocking=False)
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise TimeoutError('Management lock deadline expired')
            time.sleep(.05)
        else:
            break
    try:
        yield
    finally:
        storage.release_lock(fd)
