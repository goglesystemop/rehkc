"""Fixed operator SSH staging entry; services get their OWN separate runtime."""
import base64,hashlib,importlib.abc,importlib.util,json,os,re
from pathlib import Path,PurePosixPath
import subprocess,sys,uuid
payload=json.loads(sys.stdin.buffer.readline(4*1024**2));assert payload['schema']=='rea.windows-w2bb-bundle/1';sources=payload['sources']
mode=payload.get('mode','test');assert mode in ('test','deploy')
for name,entry in sources.items():
    p=PurePosixPath(name);assert len(p.parts)==2 and p.parts[0] in ('app','tests') and re.fullmatch('[A-Za-z_][A-Za-z0-9_]*[.]py',p.name)
    assert hashlib.sha256(base64.b64decode(entry['data'],validate=True)).hexdigest()==entry['sha256']
class Loader(importlib.abc.MetaPathFinder,importlib.abc.Loader):
    def find_spec(self,name,path=None,target=None):
        if name in ('rea_win32','rea_lab_windows_storage'):return importlib.util.spec_from_loader(name,self)
    def create_module(self,spec):return None
    def exec_module(self,module):exec(compile(base64.b64decode(sources['app/'+module.__name__+'.py']['data']),'<reviewed-staging>','exec'),module.__dict__)
loader=Loader();sys.meta_path.insert(0,loader)
from rea_lab_windows_storage import WindowsStorage
storage=WindowsStorage();root=storage.private_directory(Path(os.environ['LOCALAPPDATA'])/('REA-W2BB-'+uuid.uuid4().hex));sys.meta_path.remove(loader)
def write(path,data):
    with os.fdopen(storage.open_file(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY),'wb') as f:f.write(data);storage.flush_file(f)
for name,entry in sources.items():
    path=root/name;storage.private_directory(path.parent);write(path,base64.b64decode(entry['data']))
write(root/'sources.json',json.dumps({k:v['sha256'] for k,v in sources.items()}).encode())
with os.fdopen(storage.open_file(root/'runner.log',os.O_CREAT|os.O_EXCL|os.O_WRONLY),'wb') as log:
    entry='windows_services_live.py' if mode=='test' else 'windows_services_deploy.py'
    result=subprocess.run([sys.executable,'-I','-S','-B',str(root/'tests'/entry),'--work',str(root/'proof')],stdout=log,stderr=log,timeout=900)
p=root/'proof/report.json'
print(json.dumps(dict(schema='rea.windows-services-bootstrap/1',root=str(root),exit_code=result.returncode,
    report=json.loads(p.read_text(encoding='utf-8')) if p.exists() else None,log=(root/'runner.log').read_text(errors='replace')[-16000:])))
