"""Small Win32 SCM binding. No installation or service mutation on import."""
from contextlib import contextmanager
import time
from rea_win32 import *

OpenManager=api(A,'OpenSCManagerW',HANDLE,[w.LPCWSTR,w.LPCWSTR,DWORD])
OpenService=api(A,'OpenServiceW',HANDLE,[HANDLE,w.LPCWSTR,DWORD])
CloseService=api(A,'CloseServiceHandle',w.BOOL,[HANDLE])
CreateService=api(A,'CreateServiceW',HANDLE,[HANDLE,w.LPCWSTR,w.LPCWSTR,DWORD,DWORD,DWORD,DWORD,w.LPCWSTR,w.LPCWSTR,P,w.LPCWSTR,w.LPCWSTR,w.LPCWSTR])
ChangeService=api(A,'ChangeServiceConfigW',w.BOOL,[HANDLE,DWORD,DWORD,DWORD,w.LPCWSTR,w.LPCWSTR,P,w.LPCWSTR,w.LPCWSTR,w.LPCWSTR,w.LPCWSTR])
Config2=api(A,'ChangeServiceConfig2W',w.BOOL,[HANDLE,DWORD,P])
QueryConfig=api(A,'QueryServiceConfigW',w.BOOL,[HANDLE,P,DWORD,c.POINTER(DWORD)])
QueryConfig2=api(A,'QueryServiceConfig2W',w.BOOL,[HANDLE,DWORD,P,DWORD,c.POINTER(DWORD)])
QueryStatus=api(A,'QueryServiceStatusEx',w.BOOL,[HANDLE,c.c_int,P,DWORD,c.POINTER(DWORD)])
StartService=api(A,'StartServiceW',w.BOOL,[HANDLE,DWORD,P]);ControlService=api(A,'ControlService',w.BOOL,[HANDLE,DWORD,P])
DeleteService=api(A,'DeleteService',w.BOOL,[HANDLE])
LookupAccount=api(A,'LookupAccountNameW',w.BOOL,[w.LPCWSTR,w.LPCWSTR,P,c.POINTER(DWORD),w.LPWSTR,c.POINTER(DWORD),c.POINTER(DWORD)])

class STATUS(c.Structure):
    _fields_=[(x,DWORD) for x in ('type','state','accepted','exit','specific','checkpoint','wait_hint','pid','flags')]
class CONFIG(c.Structure):
    _fields_=[('type',DWORD),('start',DWORD),('error',DWORD),('binary',w.LPWSTR),('group',w.LPWSTR),('tag',DWORD),
        ('dependencies',w.LPWSTR),('account',w.LPWSTR),('display',w.LPWSTR)]
class ACTION(c.Structure):_fields_=[('type',c.c_int),('delay',DWORD)]
class FAILURE(c.Structure):
    _fields_=[('reset',DWORD),('reboot',w.LPWSTR),('command',w.LPWSTR),('count',DWORD),('actions',c.POINTER(ACTION))]
class PRIVILEGES(c.Structure):_fields_=[('names',w.LPWSTR)]
class SIDTYPE(c.Structure):_fields_=[('type',DWORD)]
class FLAG(c.Structure):_fields_=[('enabled',w.BOOL)]
START_PENDING=2;STOP_PENDING=3;STOPPED=1;RUNNING=4

def service_sid(name):
    size=DWORD();domain_size=DWORD();kind=DWORD()
    LookupAccount(None,'NT SERVICE\\'+name,None,c.byref(size),None,c.byref(domain_size),c.byref(kind))
    sid=c.create_string_buffer(size.value);domain=c.create_unicode_buffer(domain_size.value)
    checked(LookupAccount(None,'NT SERVICE\\'+name,sid,c.byref(size),domain,c.byref(domain_size),c.byref(kind)))
    return sid_text(sid)

class SCM:
    def __init__(self,*,install=False):self.handle=handle(OpenManager(None,None,3 if install else 1))
    def close(self):CloseService(self.handle)
    def __enter__(self):return self
    def __exit__(self,*args):self.close()
    @contextmanager
    def service(self,name,access=4):
        h=OpenService(self.handle,name,access)
        if not h:
            if c.get_last_error()==1060:raise FileNotFoundError('REA service not registered: '+name)
            raise c.WinError(c.get_last_error())
        try:yield h
        finally:CloseService(h)
    def create(self,name,binary,*,system=False):
        h=handle(CreateService(self.handle,name,name,0xf01ff,0x10,3,1,binary,None,None,None,None if system else 'NT SERVICE\\'+name,None))
        CloseService(h)
    def configure(self,name,binary,*,automatic=False,control=False,recovery=True,driver_probe=False):
        required=('SeChangeNotifyPrivilege',)
        if driver_probe:
            from rea_procmon import probe_privileges
            required=probe_privileges(name,automatic=automatic,control=control)
        with self.service(name,0xf01ff) as h:
            checked(ChangeService(h,0xffffffff,2 if automatic else 3,0xffffffff,binary,None,None,'',None,None,None))
            sid=SIDTYPE(1);checked(Config2(h,5,c.byref(sid)))
            # Identification-only pipe SID query does not require impersonation,
            # debug, backup, restore, account or machine administration privileges.
            privileges=c.create_unicode_buffer('\0'.join(required)+'\0\0');p=PRIVILEGES(c.cast(privileges,w.LPWSTR));checked(Config2(h,6,c.byref(p)))
            if not recovery:return
            actions=(ACTION*3)(ACTION(1,1500),ACTION(1,3000),ACTION(0,0))
            failure=FAILURE(86400,None,None,3,actions);checked(Config2(h,2,c.byref(failure)))
            noncrash=FLAG(True);checked(Config2(h,4,c.byref(noncrash)))
            if automatic:
                delayed=FLAG(control);checked(Config2(h,3,c.byref(delayed)))
    def status(self,name):
        with self.service(name) as h:
            value=STATUS();needed=DWORD();checked(QueryStatus(h,0,c.byref(value),c.sizeof(value),c.byref(needed)))
            return {k:getattr(value,k) for k,_ in STATUS._fields_}
    def configuration(self,name,*,extended=False):
        with self.service(name,1|4) as h:
            size=DWORD();QueryConfig(h,None,0,c.byref(size));buf=c.create_string_buffer(size.value);checked(QueryConfig(h,buf,len(buf),c.byref(size)))
            cfg=c.cast(buf,c.POINTER(CONFIG)).contents
            result=dict(type=cfg.type,start=cfg.start,binary=cfg.binary,account=cfg.account,display=cfg.display)
            if extended:result.update(dependencies=cfg.dependencies or '',group=cfg.group or '',error=cfg.error)
            for label,level,cls in [('sid_type',5,SIDTYPE),('noncrash_recovery',4,FLAG)]:
                value=cls();checked(QueryConfig2(h,level,c.byref(value),c.sizeof(value),c.byref(size)));result[label]=int(c.cast(c.byref(value),c.POINTER(DWORD))[0])
            QueryConfig2(h,2,None,0,c.byref(size));data=c.create_string_buffer(size.value);checked(QueryConfig2(h,2,data,len(data),c.byref(size)))
            failure=c.cast(data,c.POINTER(FAILURE)).contents
            result['recovery']=dict(reset_seconds=failure.reset,actions=[dict(type=failure.actions[i].type,delay_ms=failure.actions[i].delay) for i in range(failure.count)])
            if extended:result['recovery'].update(command=failure.command or '',reboot=failure.reboot or '')
            QueryConfig2(h,6,None,0,c.byref(size));data=c.create_string_buffer(size.value);checked(QueryConfig2(h,6,data,len(data),c.byref(size)))
            required=c.cast(data,c.POINTER(PRIVILEGES)).contents
            result['required_privileges']=[required.names] if required.names else []
            if extended:
                result['required_privileges']=[]
                address=c.cast(data,c.POINTER(P)).contents.value
                if address:
                    size_w=c.sizeof(w.WCHAR)
                    end=c.addressof(data)+len(data)
                    if not c.addressof(data)<=address<end:
                        raise ValueError('SCM required privilege buffer pointer outside response')
                    text=c.wstring_at(address,(end-address)//size_w)
                    if '\0\0' not in text:
                        raise ValueError('SCM required privilege MULTI_SZ lacks terminator')
                    result['required_privileges']=[x for x in text.split('\0\0',1)[0].split('\0') if x]
            if cfg.start==2:
                delayed=FLAG();checked(QueryConfig2(h,3,c.byref(delayed),c.sizeof(delayed),c.byref(size)));result['delayed_auto']=bool(delayed.enabled)
            return result
    def start(self,name):
        with self.service(name,0x10|4) as h:
            if not StartService(h,0,None) and c.get_last_error()!=1056:raise c.WinError(c.get_last_error())
    def stop(self,name):
        with self.service(name,0x20|4) as h:
            value=STATUS()
            if not ControlService(h,1,c.byref(value)) and c.get_last_error()!=1062:raise c.WinError(c.get_last_error())
    def wait(self,name,state,timeout=45):
        deadline=time.monotonic()+timeout;seen=[]
        while True:
            status=self.status(name)
            if not seen or (seen[-1]['state'],seen[-1]['checkpoint'])!=(status['state'],status['checkpoint']):seen.append(status)
            if status['state']==state:return dict(status=status,transitions=seen)
            if time.monotonic()>deadline:raise TimeoutError('REA SCM state deadline: '+name+' -> '+str(state)+'; last '+str(status))
            time.sleep(.05)
    def delete(self,name):
        with self.service(name,0x10000|4) as h:checked(DeleteService(h))
