"""NTFS private storage. ACL/handle checks are real, never POSIX emulation."""
from contextlib import contextmanager
import ctypes as c
import hashlib
import msvcrt
import os
from pathlib import Path,PureWindowsPath
import re
import uuid
from rea_win32 import *

class WindowsStorage:
    durability=dict(file_flush='FlushFileBuffers',publication='same-volume MoveFileExW WRITE_THROUGH',
        sqlite='DELETE journal + synchronous FULL',directory_fsync=False,power_loss_verified=False,
        scope='process-crash recovery tested; directory/volume/controller power-loss guarantee not claimed')
    def __init__(self):self.sid=process_sid()
    def path(self,value):
        raw=str(value);p=PureWindowsPath(raw)
        if (not p.is_absolute() or not re.fullmatch('[A-Za-z]:',p.drive) or '\x00' in raw
                or any(x in raw for x in ('\\\\','/../','\\..\\'))):raise ValueError('Absolute local NTFS path required')
        for part in p.parts[1:]:
            if (part in ('.','..') or part[-1:] in ('.',' ') or any(x in part for x in ':<>"|?*')
                or re.fullmatch(r'(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?',part)):
                raise ValueError('Unsafe Windows path component')
        path=Path(raw);volume=c.create_unicode_buffer(261);checked(GetVolumePath(str(path),volume,len(volume)))
        fs=c.create_unicode_buffer(32);checked(GetVolumeInfo(volume.value,None,0,None,None,None,fs,len(fs)))
        if fs.value!='NTFS':raise ValueError('Only local NTFS private storage is supported')
        return path
    @contextmanager
    def parents(self,path):
        # Deny delete sharing while opening the child: no ancestor reparse/rename race.
        handles=[]
        try:
            for parent in reversed(path.parents):
                h=handle(CreateFile(str(parent),0x20000,3,None,3,0x02200000,None));handles.append(h)
                info=file_info(h)
                if info.attributes&0x400 or not info.attributes&0x10:raise PermissionError('Reparse ancestor refused')
            yield
        finally:
            for h in reversed(handles):Close(h)
    def private_directory(self,value):
        path=self.path(value)
        if not path.exists():
            if not path.parent.exists():self.private_directory(path.parent)
            with self.parents(path),security(self.sid,directory=True) as sa:
                if not CreateDirectory(str(path),sa) and c.get_last_error()!=183:raise c.WinError(c.get_last_error())
        with self.parents(path):
            h=handle(CreateFile(str(path),0x20000,3,None,3,0x02200000,None))
            try:
                info=file_info(h)
                if info.attributes&0x400 or not info.attributes&0x10:raise PermissionError('Private directory cannot be a reparse point')
                validate_acl(h,self.sid)
            finally:Close(h)
        return path
    def open_file(self,value,flags,mode=0o600,*,private=True,single_link=True):
        path=self.path(value)
        if private:self.private_directory(path.parent)
        disposition=1 if flags&os.O_CREAT and flags&os.O_EXCL else 4 if flags&os.O_CREAT else 3
        writing=bool(flags&(os.O_WRONLY|os.O_RDWR));access=0x20000|(0x40000000 if writing else 0)
        if not flags&os.O_WRONLY:access|=0x80000000
        with self.parents(path),security(self.sid) as sa:
            h=handle(CreateFile(str(path),access,3,sa,disposition,0x00200080,None))
            try:
                info=file_info(h)
                if info.attributes&(0x400|0x10) or single_link and info.links!=1:raise PermissionError('Reparse/directory/shared hardlink refused')
                if private:validate_acl(h,self.sid)
                fd=msvcrt.open_osfhandle(h,flags&(os.O_APPEND|os.O_RDONLY|os.O_WRONLY|os.O_RDWR)|os.O_BINARY);h=None
                try:
                    if flags&os.O_TRUNC:os.ftruncate(fd,0)
                    return fd
                except BaseException:os.close(fd);raise
            finally:
                if h is not None:Close(h)
    def acquire_lock(self,path,blocking=True):
        fd=self.open_file(path,os.O_CREAT|os.O_RDWR);return self._lock_handle(fd,blocking)
    def _lock_handle(self,fd,blocking):
        ov=OVERLAPPED()
        try:
            if not LockFile(msvcrt.get_osfhandle(fd),2|(0 if blocking else 1),0,1,0,c.byref(ov)):
                error=c.get_last_error()
                if error in (32,33):raise BlockingIOError('Windows exclusive lock already held')
                raise c.WinError(error)
            return fd
        except BaseException:os.close(fd);raise
    def release_lock(self,fd):
        try:
            ov=OVERLAPPED();checked(UnlockFile(msvcrt.get_osfhandle(fd),0,1,0,c.byref(ov)))
        finally:os.close(fd)
    @contextmanager
    def lock(self,path,blocking=True):
        fd=self.acquire_lock(path,blocking)
        try:yield fd
        finally:self.release_lock(fd)
    def temporary_file(self,directory,prefix='incoming-'):
        path=self.private_directory(directory)/(prefix+uuid.uuid4().hex)
        fd=self.open_file(path,os.O_RDWR|os.O_CREAT|os.O_EXCL)
        return path,os.fdopen(fd,'w+b')
    def flush_file(self,stream):stream.flush();checked(Flush(msvcrt.get_osfhandle(stream.fileno())))
    def flush_directory(self,path):
        # Win32 has no portable fsync(directory) equivalent. Explicit limitation,
        # never silently flush the volume or claim a power-loss barrier.
        self.private_directory(path);return dict(self.durability)
    def _move(self,source,destination,replace):
        source=self.path(source);destination=self.path(destination)
        self.private_directory(source.parent);self.private_directory(destination.parent)
        if source.drive.lower()!=destination.drive.lower():raise ValueError('Cross-volume publication refused')
        fd=self.open_file(source,os.O_RDWR)
        try:checked(Flush(msvcrt.get_osfhandle(fd)))
        finally:os.close(fd)
        with self.parents(source),self.parents(destination):checked(MoveFile(str(source),str(destination),8|int(replace)))
    def publish_object(self,source,destination):return self._move(source,destination,False)
    def atomic_replace(self,source,destination):return self._move(source,destination,True)

    def _package_identity(self,h,*,directory,owner=None,readers=()):
        from rea_lab_windows_security import verify_acl
        info=file_info(h)
        if info.attributes&0x400 or bool(info.attributes&0x10)!=directory or (not directory and info.links!=1):
            raise PermissionError('Unexpected NTFS package object type or link count')
        return dict(volume=info.volume,file_id=(info.index_hi<<32)|info.index_lo,
                    created=(info.created.high<<32)|info.created.low,acl=verify_acl(h,owner or self.sid,readers))

    def package_file(self,value,budget):
        path=self.path(value)
        # Deny write and delete sharing while validating the same handle's data.
        with self.parents(path):
            h=handle(CreateFile(str(path),0x80020000,1,None,3,0x00200000,None))
            try:
                identity=self._package_identity(h,directory=False)
                fd=msvcrt.open_osfhandle(h,os.O_RDONLY|os.O_BINARY);h=None
                with os.fdopen(fd,'rb') as stream:data=stream.read(budget+1)
                if len(data)>budget:raise ValueError('NTFS package file budget exceeded')
                return data,identity
            finally:
                if h is not None:Close(h)

    def package_directory(self,value,*,owner=None,readers=()):
        path=self.path(value)
        with self.parents(path):
            h=handle(CreateFile(str(path),0x20000,3,None,3,0x02200000,None))
            try:return self._package_identity(h,directory=True,owner=owner,readers=readers)
            finally:Close(h)

    def create_package_directory(self,value):
        path=self.path(value);self.private_directory(path.parent)
        with self.parents(path),security(self.sid,directory=True) as sa:
            checked(CreateDirectory(str(path),sa))  # Existing directories never become owned.
            return self.package_directory(path)

    def quarantine_package_directory(self,value,destination,identity,*,owner=None,readers=()):
        source=self.path(value);target=self.path(destination)
        if source.parent!=target.parent or source.name!='active' or target.name!='quarantine':
            raise ValueError('Only a sibling private package quarantine is permitted')
        if owner is None:self.private_directory(source.parent)
        class Rename(c.Structure):
            _fields_=[('replace',c.c_ubyte),('root',HANDLE),('length',DWORD),('name',w.WCHAR*1)]
        name=str(target).encode('utf-16-le')
        size=max(c.sizeof(Rename),Rename.name.offset+len(name)+2)
        raw=c.create_string_buffer(size);info=Rename.from_buffer(raw);info.length=len(name)
        c.memmove(c.addressof(raw)+Rename.name.offset,name,len(name))
        rename=api(K,'SetFileInformationByHandle',w.BOOL,[HANDLE,c.c_int,P,DWORD])
        with self.parents(source):
            h=handle(CreateFile(str(source),0x30000,3,None,3,0x02200000,None))
            try:
                if self._package_identity(h,directory=True,owner=owner,readers=readers)!=identity:
                    raise PermissionError('Package directory changed before rollback')
                checked(rename(h,3,raw,size))  # FileRenameInfo, ReplaceIfExists remains false.
            finally:Close(h)

class WindowsSecrets:
    def __init__(self,storage):self.storage=storage
    def read_file(self,path,max_bytes):
        with os.fdopen(self.storage.open_file(path,os.O_RDONLY),'rb') as stream:data=stream.read(max_bytes+1)
        if len(data)>max_bytes:raise ValueError('Private secret byte budget exceeded')
        return data
    def hmac_key(self,path):
        key=self.read_file(path,257).decode('ascii').strip()
        if not re.fullmatch('[a-f0-9]{64}',key):raise ValueError('Expected 32-byte hexadecimal Lab secret')
        return bytes.fromhex(key)
