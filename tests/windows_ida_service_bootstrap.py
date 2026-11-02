"""Fixed source-verified W3 staging. Only new REA test runtime/services."""
import base64,hashlib,importlib.abc,importlib.util,json,os,re,subprocess,sys,uuid
from pathlib import Path,PurePosixPath
p=json.loads(sys.stdin.buffer.readline(4*1024**2));assert p['schema']=='rea.windows-w3-bundle/1';sources=p['sources']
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
prefix='REA-W3B-' if tshark else 'REA-W3A-'
entry='windows_tshark_service_live.py' if tshark else 'windows_ida_service_live.py'
root=s.private_directory(Path(os.environ['LOCALAPPDATA'])/(prefix+uuid.uuid4().hex));sys.meta_path.remove(loader)
def write(path,data):
 with os.fdopen(s.open_file(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY),'wb') as f:f.write(data);s.flush_file(f)
for name,e in sources.items():
 path=root/name;s.private_directory(path.parent);write(path,base64.b64decode(e['data']))
write(root/'config.json',json.dumps(p['configuration']).encode());write(root/'sources.json',json.dumps({k:v['sha256'] for k,v in sources.items()}).encode())
with os.fdopen(s.open_file(root/'runner.log',os.O_CREAT|os.O_EXCL|os.O_WRONLY),'wb') as log:
 run=subprocess.run([sys.executable,'-I','-S','-B',str(root/'tests'/entry),'--work',str(root/'proof'),'--config',str(root/'config.json')],stdout=log,stderr=log,timeout=900)
report=root/'proof/report.json'
print(json.dumps(dict(root=str(root),exit_code=run.returncode,report=json.loads(report.read_text(encoding='utf-8')) if report.exists() else None,log=(root/'runner.log').read_text(errors='replace')[-12000:])))
