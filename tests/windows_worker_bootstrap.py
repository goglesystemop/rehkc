"""Fixed, reviewed SSH bootstrap. New private project directory only; no install.

stdin contains trusted project sources and SHA256s. No arbitrary destination,
command or module selection; the fixed Windows test runner is the only entry.
"""
import base64,hashlib,importlib.abc,importlib.util,json,os
from pathlib import Path,PurePosixPath
import re,subprocess,sys,uuid
payload=json.loads(sys.stdin.buffer.readline(4*1024**2))
assert payload['schema']=='rea.windows-w2ba-bundle/1'
sources=payload['sources']
allowed_tests={'windows_benign_child.py','windows_worker_fixture.py','windows_backend_live.py'}
for name,entry in sources.items():
    p=PurePosixPath(name);assert len(p.parts)==2 and (p.parts[0]=='app' or p.parts[0]=='tests' and p.name in allowed_tests)
    assert re.fullmatch('[A-Za-z_][A-Za-z0-9_]*[.]py',p.name) and '..' not in name
    raw=base64.b64decode(entry['data'],validate=True);assert hashlib.sha256(raw).hexdigest()==entry['sha256']
class MemorySource(importlib.abc.MetaPathFinder,importlib.abc.Loader):
    def find_spec(self,name,path=None,target=None):
        if name in ('rea_win32','rea_lab_windows_storage'):return importlib.util.spec_from_loader(name,self)
    def create_module(self,spec):return None
    def exec_module(self,module):exec(compile(base64.b64decode(sources['app/'+module.__name__+'.py']['data']),'<reviewed-bootstrap:'+module.__name__+'>','exec'),module.__dict__)
loader=MemorySource();sys.meta_path.insert(0,loader)
from rea_lab_windows_storage import WindowsStorage
storage=WindowsStorage();root=storage.private_directory(Path(os.environ['LOCALAPPDATA'])/('REA-W2BA-'+uuid.uuid4().hex))
sys.meta_path.remove(loader)
for name,entry in sources.items():
    destination=root/name;storage.private_directory(destination.parent)
    with os.fdopen(storage.open_file(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL),'wb') as stream:
        stream.write(base64.b64decode(entry['data']));storage.flush_file(stream)
with os.fdopen(storage.open_file(root/'sources.json',os.O_CREAT|os.O_EXCL|os.O_WRONLY),'w') as f:
    json.dump({k:v['sha256'] for k,v in sources.items()},f);storage.flush_file(f)
exit_code=2
try:
    with os.fdopen(storage.open_file(root/'runner.log',os.O_CREAT|os.O_EXCL|os.O_WRONLY),'wb') as log:
        result=subprocess.run([sys.executable,'-I','-S','-B',str(root/'tests/windows_backend_live.py'),'--work',str(root/'proof')],stdout=log,stderr=log,timeout=180)
        exit_code=result.returncode
except subprocess.TimeoutExpired:pass
report=root/'proof/report.json'
logs={str(p.relative_to(root)):p.read_text(errors='replace')[-12000:] for p in (root/'proof').rglob('*.log')}
print(json.dumps(dict(schema='rea.windows-w2ba-bootstrap/1',root=str(root),exit_code=exit_code,logs=logs,
    report=json.loads(report.read_text(encoding='utf-8')) if report.exists() else None,log=(root/'runner.log').read_text(errors='replace')[-16000:])))
