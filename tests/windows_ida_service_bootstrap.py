"""Fixed source-verified W3 staging. Only new REA test runtime/services."""
import base64,hashlib,importlib.abc,importlib.util,json,os,re,subprocess,sys,uuid
from pathlib import Path,PurePosixPath
raw=sys.stdin.buffer.readline(112*1024**2+1);assert len(raw)<=112*1024**2
p=json.loads(raw);assert p['schema']=='rea.windows-w3-bundle/1';sources=p['sources']
frida=p['configuration'].get('engine')=='frida'
procmon=p['configuration'].get('engine')=='procmon_probe'
w5a=frida and p['configuration'].get('debugger') is True
assert w5a or len(raw)<=64*1024**2
package=p['configuration'].get('engine')=='package'
broker=p['configuration'].get('engine')=='broker'
management=p['configuration'].get('engine')=='management'
w4d=p['configuration'].get('engine')=='w4d'
assert frida or procmon and len(raw)<=16*1024**2 or len(raw)<=4*1024**2
for name,e in sources.items():
 parts=PurePosixPath(name).parts
 assert len(parts)==2 and parts[0] in ('app','tests') and re.fullmatch('[A-Za-z_][A-Za-z0-9_]*[.]py',parts[1])
 assert hashlib.sha256(base64.b64decode(e['data'],validate=True)).hexdigest()==e['sha256']
class Loader(importlib.abc.MetaPathFinder,importlib.abc.Loader):
 def find_spec(self,name,path=None,target=None):
  if name in ('rea_win32','rea_lab_windows_storage'):return importlib.util.spec_from_loader(name,self)
 def create_module(self,spec):return None
 def exec_module(self,m):exec(compile(base64.b64decode(sources['app/'+m.__name__+'.py']['data']),'<reviewed-staging>','exec'),m.__dict__)
loader=Loader();sys.meta_path.insert(0,loader)
from rea_lab_windows_storage import WindowsStorage
s=WindowsStorage()
tshark=p['configuration'].get('engine')=='tshark'
prefix='REA-W5A-' if w5a else 'REA-W4D-' if w4d else 'REA-W4C-' if management else 'REA-W4B-' if broker else 'REA-W4A-' if package else 'REA-W3C-' if frida else 'REA-W3B-' if tshark else 'REA-W3A-'
entry='windows_procmon_service_live.py' if procmon else 'windows_w4d_enrollment.py' if w4d else 'windows_management_live.py' if management else 'windows_broker_service_live.py' if broker else 'windows_package_service_live.py' if package else 'windows_frida_service_live.py' if frida else 'windows_tshark_service_live.py' if tshark else 'windows_ida_service_live.py'
root=s.private_directory(Path(os.environ['LOCALAPPDATA'])/(prefix+uuid.uuid4().hex));sys.meta_path.remove(loader)
def write(path,data):
 with os.fdopen(s.open_file(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY),'wb') as f:f.write(data);s.flush_file(f)
for name,e in sources.items():
 path=root/name;s.private_directory(path.parent);write(path,base64.b64decode(e['data']))
if procmon:
 sys.path.insert(0,str(root/'app'))
 from rea_procmon import EXECUTABLE_SHA256,DRIVER_SHA256
 tools=s.private_directory(root/'procmon')
 for name,sha in (('Procmon64.exe',EXECUTABLE_SHA256),('Procmon401.sys',DRIVER_SHA256)):
  data=base64.b64decode(p['procmon_files'][name],validate=True)
  assert len(data)<=3*1024**2 and hashlib.sha256(data).hexdigest()==sha
  write(tools/name,data)
if frida:
 sys.path.insert(0,str(root/'app'))
 from rea_lab_frida import FIXTURE_HASHES,WHEEL_NAME,WHEEL_SHA256
 fixture_sha=p['configuration']['target_sha256'];assert fixture_sha in FIXTURE_HASHES
 for name,raw,digest in (('fixture.exe',p['fixture'],fixture_sha),(WHEEL_NAME,p['wheel'],WHEEL_SHA256)):
  data=base64.b64decode(raw,validate=True);assert hashlib.sha256(data).hexdigest()==digest
  write(root/name,data)
if w5a:
 from rea_x64dbg import ARCHIVE_SHA256,ARCHIVE_SIZE,FIXTURE_SHA256
 from rea_x64dbg_advanced import SHA256 as ADVANCED_SHA256
 assert fixture_sha in (FIXTURE_SHA256,ADVANCED_SHA256)
 data=base64.b64decode(p['debugger_archive'],validate=True)
 assert len(data)==ARCHIVE_SIZE and hashlib.sha256(data).hexdigest()==ARCHIVE_SHA256
 write(root/'x64dbg.zip',data)
write(root/'config.json',json.dumps(p['configuration']).encode());write(root/'sources.json',json.dumps({k:v['sha256'] for k,v in sources.items()}).encode())
with os.fdopen(s.open_file(root/'runner.log',os.O_CREAT|os.O_EXCL|os.O_WRONLY),'wb') as log:
 run=subprocess.run([sys.executable,'-I','-S','-B',str(root/'tests'/entry),'--work',str(root/'proof'),'--config',str(root/'config.json')],stdout=log,stderr=log,timeout=900)
report=root/'proof/report.json'
print(json.dumps(dict(root=str(root),exit_code=run.returncode,report=json.loads(report.read_text(encoding='utf-8')) if report.exists() else None,log=(root/'runner.log').read_text(errors='replace')[-12000:])))
