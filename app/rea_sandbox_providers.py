"""VM provider adapters. Inventory is read-only; mutation needs an explicit VM allowlist."""
import hashlib
import http.client
import json
from pathlib import Path
import re
import signal
import os
import ssl
import stat
import subprocess
import tempfile
import threading
import time
from urllib.parse import quote,urlsplit,urlencode


class SandboxRefused(RuntimeError):pass


def fingerprint(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()


def vmx_values(path):
    result={}
    for line in Path(path).read_text(errors='strict').splitlines():
        if line.strip().startswith('#'):continue
        found=re.fullmatch(r'\s*([^\s=]+)\s*=\s*"([^"\r\n]*)"\s*',line)
        if found:
            key,value=found.groups();key=key.lower()
            if key in result:raise SandboxRefused('Duplicate VMX property; isolation ambiguous')
            result[key]=value
        elif line.strip():raise SandboxRefused('Unsupported VMX syntax; isolation ambiguous')
    return result


def vmware_isolation(values):
    reasons=[]
    adapters={k.split('.')[0] for k in values if re.match(r'ethernet\d+\.',k)}
    for adapter in adapters:
        if values.get(adapter+'.present','').lower()!='false':reasons.append('NIC not explicitly absent: '+adapter)
    for key,value in values.items():
        if re.fullmatch(r'ethernet\d+\.present',key) and value.lower()!='false':reasons.append('NIC present: '+key)
        if re.fullmatch(r'(usb(?:_xhci)?|ehci|vmci\d+|serial\d+|parallel\d+|pcipassthru\d+|sound)\.present',key) and value.lower()!='false':
            reasons.append('Host/device channel enabled: '+key)
        if key in ('mks.enable3d','remotedisplay.vnc.enabled') and value.lower()!='false':reasons.append('Unnecessary console/graphics device enabled: '+key)
        if key.startswith('usb.autoconnect'):reasons.append('Automatic USB connection configured')
        if key.startswith('sharedfolder') and key!='sharedfolder.maxnum':reasons.append('Shared folder configured')
        if key.endswith('.filename') and value.startswith('/dev/'):reasons.append('Raw host device mapping')
    for key in ('isolation.tools.copy.disable','isolation.tools.paste.disable','isolation.tools.dnd.disable','isolation.tools.hgfs.disable'):
        if values.get(key,'').lower()!='true':reasons.append('Missing explicit isolation: '+key)
    if values.get('sharedfolder.maxnum')!='0':reasons.append('Shared folder count not explicitly zero')
    for key in ('usb.present','ehci.present','usb_xhci.present','vmci0.present'):
        if values.get(key,'').lower()!='false':reasons.append('Device not explicitly disabled: '+key)
    return {'verified':not reasons,'reasons':reasons,'policy':'no-nics-no-sharing-no-passthrough/1'}


def proxmox_isolation(config):
    reasons=[]
    for key,value in config.items():
        if re.fullmatch(r'net\d+',key):reasons.append('NIC configured: '+key)
        if re.fullmatch(r'(hostpci|usb|serial|parallel|virtiofs)\d+',key) or key in ('args','hookscript','ivshmem','audio0','spice_enhancements'):
            if value not in ('',None):reasons.append('Host/device channel configured: '+key)
        if re.fullmatch(r'(ide|sata|scsi|virtio)\d+',key) and (str(value).startswith('/') or 'shared=1' in str(value)):
            reasons.append('Unapproved host/shared disk: '+key)
    if config.get('vga') not in ('std','none'):reasons.append('Display/clipboard policy not explicitly std or none')
    if config.get('clipboard'):reasons.append('Clipboard configured')
    if config.get('lock'):reasons.append('VM has an active control-plane lock')
    return {'verified':not reasons,'reasons':reasons,'policy':'no-nics-no-sharing-no-passthrough/1'}


class VMwareProvider:
    name='vmware'
    def __init__(self,*,vmrun='vmrun',disposable_vms=()):
        self.uncertain=set()
        self.vmrun=vmrun;self.allowed=frozenset(str(Path(p).resolve()) for p in disposable_vms)

    def _command(self,args,check,timeout=30):
        check()
        with tempfile.TemporaryFile() as out:
            process=subprocess.Popen([self.vmrun,'-T','ws',*args],stdout=out,stderr=subprocess.STDOUT,start_new_session=True)
            started=time.monotonic()
            try:
                while process.poll() is None:
                    check()
                    if time.monotonic()-started>timeout:raise TimeoutError('VMware control operation deadline expired')
                    if os.fstat(out.fileno()).st_size>1024**2:raise ValueError('VMware output exceeds budget')
                    time.sleep(.03)
                out.seek(0);text=out.read(1024**2+1).decode(errors='replace')
                if len(text)>1024**2 or process.returncode:raise SandboxRefused('VMware operation failed: '+text[:1000])
                return text
            finally:
                if process.poll() is None:
                    try:os.killpg(process.pid,signal.SIGKILL)
                    except ProcessLookupError:pass
                process.wait()

    def inventory(self,check=lambda:None):
        text=self._command(['list'],check)
        return [line.strip() for line in text.splitlines() if line.strip().endswith('.vmx')]

    def inspect(self,vm,check=lambda:None):
        check();path=Path(vm).resolve(strict=True);values=vmx_values(path)
        running=str(path) in self.inventory(check)
        snapshots_text=self._command(['listSnapshots',str(path)],check)
        names=[x.strip() for x in snapshots_text.splitlines()
               if x.strip() and not x.startswith(('[AppLoader]','Total snapshots:','An up-to-date'))]
        metadata=path.with_suffix('.vmsd')
        data=metadata.read_bytes() if metadata.is_file() else b''
        if len(data)>1024**2:raise SandboxRefused('Snapshot metadata exceeds budget')
        return {'provider':self.name,'vm':str(path),'state':'running' if running else 'stopped',
                'config_fingerprint':fingerprint(values),'isolation':vmware_isolation(values),
                'snapshots':{name:fingerprint({'name':name,'vmsd_sha256':hashlib.sha256(data).hexdigest()}) for name in names},
                'guest_hint':values.get('guestos'),'memory_mib':values.get('memsize')}

    def _allow(self,vm):
        resolved=str(Path(vm).resolve())
        if resolved not in self.allowed:raise SandboxRefused('VM is not registered as disposable; no mutation allowed')
        return resolved

    def _mutate(self,vm,args,check,timeout):
        self._allow(vm);self.uncertain.add(vm)
        self._command(args,check,timeout)
        self.uncertain.discard(vm)

    def start(self,vm,check):self._mutate(vm,['start',self._allow(vm),'nogui'],check,120)
    def stop(self,vm,check):self._mutate(vm,['stop',self._allow(vm),'hard'],check,60)
    def restore(self,vm,snapshot,check):
        if not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}',snapshot):raise SandboxRefused('Snapshot name invalid')
        self._mutate(vm,['revertToSnapshot',self._allow(vm),snapshot],check,120)


def proxmox_token_from_environment():
    token=os.environ.get('REHKC_PROXMOX_TOKEN')
    secret=os.environ.get('REHKC_PROXMOX_TOKEN_FILE')
    if token and secret:raise ValueError('Choose either Proxmox token environment or secret file')
    if secret:
        fd=os.open(secret,os.O_RDONLY|os.O_NOFOLLOW)
        with os.fdopen(fd,'rb') as stream:
            info=os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077 or info.st_size>4096:
                raise ValueError('Proxmox secret must be a private owner-only regular file, at most 4096 bytes')
            token=stream.read(4097).decode().removesuffix('\n')
    if not token:raise SandboxRefused('Proxmox API credential not configured; no requests sent')
    return token


class ProxmoxProvider:
    name='proxmox'
    @classmethod
    def from_environment(cls,origin=None,*,ca_file=None,disposable_vms=()):
        origin=origin or os.environ.get('REHKC_PROXMOX_URL')
        if not origin:raise SandboxRefused('Proxmox API origin not configured')
        return cls(origin,proxmox_token_from_environment(),
                   ca_file=ca_file or os.environ.get('REHKC_PROXMOX_CA_FILE'),disposable_vms=disposable_vms)

    def __init__(self,origin,token,*,ca_file=None,disposable_vms=()):
        url=urlsplit(origin)
        if url.scheme!='https' or not url.hostname or url.username or url.password or url.path not in ('','/') or url.query or url.fragment:
            raise ValueError('Proxmox requires an HTTPS origin')
        if not token.startswith('PVEAPIToken=') or '\r' in token or '\n' in token:raise ValueError('Invalid Proxmox token header')
        self.host,self.port=url.hostname,url.port or 8006
        self.token=token;self.tls=ssl.create_default_context(cafile=ca_file)
        self.allowed=frozenset(disposable_vms);self.uncertain=set()

    def _request(self,method,path,check,data=None):
        check();connection=http.client.HTTPSConnection(self.host,self.port,context=self.tls,timeout=8)
        done=threading.Event();failures=[];sockets=[];started=time.monotonic()
        def watchdog():
            while not done.wait(.05):
                try:
                    check()
                    if time.monotonic()-started>=8:raise TimeoutError('Proxmox request deadline expired')
                except Exception as exc:
                    failures.append(exc)
                    if sockets:
                        try:sockets[0].shutdown(2)
                        except OSError:pass
                    return
        worker=threading.Thread(target=watchdog,name='rea-proxmox-request',daemon=True);worker.start()
        try:
            connection.connect();sockets.append(connection.sock)
            if failures:raise failures[0]
            connection.request(method,'/api2/json'+path,None if data is None else urlencode(data),
                {'Authorization':self.token,'Content-Type':'application/x-www-form-urlencoded'})
            response=connection.getresponse();raw=response.read(2*1024**2+1)
            if failures:raise failures[0]
            check()
            if len(raw)>2*1024**2:raise SandboxRefused('Proxmox response exceeds budget')
            if response.status!=200:raise SandboxRefused('Proxmox HTTP '+str(response.status))
            return json.loads(raw)['data']
        except SandboxRefused:raise
        except Exception as exc:
            if failures:raise failures[0] from None
            # Never include request headers, token values or untrusted error bodies.
            raise SandboxRefused('Proxmox transport/response failed: '+type(exc).__name__) from None
        finally:
            done.set();connection.close();worker.join(timeout=1)

    def inventory(self,check=lambda:None):return self._request('GET','/cluster/resources?type=vm',check)

    @staticmethod
    def _parts(vm):
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*/[1-9][0-9]{2,8}',vm):raise SandboxRefused('Expected node/VMID')
        node,vmid=vm.split('/')
        return '/nodes/'+node+'/qemu/'+vmid

    def inspect(self,vm,check=lambda:None):
        base=self._parts(vm)
        config=self._request('GET',base+'/config?current=1',check)
        state=self._request('GET',base+'/status/current',check)['status']
        snapshots=self._request('GET',base+'/snapshot',check)
        return {'provider':self.name,'vm':vm,'state':state,'config_fingerprint':fingerprint(config),
                'isolation':proxmox_isolation(config),
                'snapshots':{s['name']:fingerprint(s) for s in snapshots if s['name']!='current'},
                'guest_hint':config.get('ostype'),'memory_mib':config.get('memory')}

    def _task(self,vm,suffix,check):
        if vm not in self.allowed:raise SandboxRefused('VM is not registered as disposable; no mutation allowed')
        base=self._parts(vm);node=vm.split('/')[0]
        self.uncertain.add(vm)
        upid=self._request('POST',base+suffix,check,{})
        if not isinstance(upid,str) or not upid.startswith('UPID:'):raise SandboxRefused('Proxmox task receipt missing')
        started=time.monotonic()
        while True:
            check()
            status=self._request('GET','/nodes/'+node+'/tasks/'+quote(upid,safe='')+'/status',check)
            if status.get('status')=='stopped':
                self.uncertain.discard(vm)
                if status.get('exitstatus')!='OK':raise SandboxRefused('Proxmox control task failed')
                return
            if time.monotonic()-started>120:raise TimeoutError('Proxmox task completion unknown; quarantine required')
            time.sleep(.1)

    def start(self,vm,check):self._task(vm,'/status/start',check)
    def stop(self,vm,check):self._task(vm,'/status/stop',check)
    def restore(self,vm,snapshot,check):
        if not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}',snapshot):raise SandboxRefused('Snapshot name invalid')
        self._task(vm,'/snapshot/'+snapshot+'/rollback',check)
