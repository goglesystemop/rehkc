"""Read-only x64 CONTEXT of an already debug-paused, independently owned TID.

No SuspendThread/SetThreadContext. This module is lazy Windows-only. Callers
must first receive the debugger pause and validate the expected owned RIP.
"""
from rea_win32 import *
from rea_lab_windows_debugger import Region, Query, Read

OpenThread=api(K,'OpenThread',HANDLE,[DWORD,w.BOOL,DWORD])
ThreadProcess=api(K,'GetProcessIdOfThread',DWORD,[HANDLE])
GetContext=api(K,'GetThreadContext',w.BOOL,[HANDLE,P])
ThreadTimes=api(K,'GetThreadTimes',w.BOOL,[HANDLE,P,P,P,P])


def paused_context(owner, child, expected_ip):
    if c.sizeof(P)!=8:raise ValueError('x64 CONTEXT layout required')
    owner.require_owned(child)
    thread=handle(OpenThread(0x48,False,child.initial_thread_id))
    try:
        if ThreadProcess(thread)!=child.pid:raise PermissionError('Creation TID belongs to another process')
        created=FILETIME();exit=FILETIME();kernel=FILETIME();user=FILETIME()
        checked(ThreadTimes(thread,c.byref(created),c.byref(exit),c.byref(kernel),c.byref(user)))
        raw=c.create_string_buffer(1232+15);address=(c.addressof(raw)+15)&~15
        c.c_uint32.from_address(address+48).value=0x100013
        checked(GetContext(thread,address))
        fields={name:c.c_uint64.from_address(address+offset).value for name,offset in
            [('dr0',72),('dr1',80),('dr2',88),('dr3',96),('dr6',104),('dr7',112),('rax',120),('rsp',152),('rip',248)]}
        if fields['rip']!=expected_ip:raise ValueError('Windows CONTEXT is not the expected debug pause')
        return dict(fields,schema='rea.windows-context-x64/1',eflags=c.c_uint32.from_address(address+68).value,
            tid=child.initial_thread_id,pid=child.pid,thread_created_filetime=(created.high<<32)|created.low,
            target=child.identity,source='GetThreadContext, no thread context mutation')
    finally:Close(thread)


def cell_value(owner, child, base, address):
    owner.require_owned(child);region=Region()
    if (address%4 or Query(child.handle,address,c.byref(region),c.sizeof(region))!=c.sizeof(region)
            or region.state!=0x1000 or region.kind!=0x1000000 or region.protect&0x101
            or region.allocation!=base or not region.base<=address<address+4<=region.base+region.size):
        raise ValueError('Cell outside owned committed image or unaligned')
    out=c.c_uint32();size=SIZE()
    checked(Read(child.handle,address,c.byref(out),4,c.byref(size)))
    if size.value!=4:raise ValueError('Incomplete owned cell read')
    return dict(address=address,rva=address-base,bytes=4,value=out.value,raw=out.value.to_bytes(4,'little').hex(),source='ReadProcessMemory',target=child.identity)


def snapshot(log, owner, child, expected_ip):
    fields=('rip','rsp','rax','eflags','tid()','dr0','dr1','dr2','dr3','dr6','dr7')
    values=log.values('REA_CONTEXT',fields)
    debug=dict(zip(('rip','rsp','rax','eflags','tid','dr0','dr1','dr2','dr3','dr6','dr7'),values))
    native=paused_context(owner,child,expected_ip)
    if any(debug[k]!=native[k] for k in debug):raise ValueError('Debugger and Windows thread/register context differ')
    return dict(debugger=debug,windows=native,paused=True)
