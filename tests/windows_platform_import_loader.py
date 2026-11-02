"""Fixed in-memory Windows import smoke loader, invoked only by live test harness."""
import sys,json,base64,hashlib,importlib,importlib.abc,importlib.util
request=json.loads(sys.stdin.buffer.readline().decode('utf-8-sig'))
assert request['schema']=='rea.windows-import/1'
assert sys.platform=='win32'
sys.dont_write_bytecode=True
sources={}
for name,item in request['sources'].items():
    data=base64.b64decode(item['source'],validate=True)
    assert hashlib.sha256(data).hexdigest()==item['sha256']
    sources[name]=data
class MemoryImports(importlib.abc.MetaPathFinder,importlib.abc.Loader):
    def find_spec(self,name,path=None,target=None):
        if name in ('fcntl','resource'):
            # CPython subprocess itself optionally imports fcntl under try/except
            # ImportError. Preserve real Windows absence rather than break stdlib.
            raise ModuleNotFoundError('POSIX module unavailable on Windows: '+name)
        if name=='rea_lab_platform_posix':raise AssertionError('POSIX backend selected on Windows')
        if name in sources:return importlib.util.spec_from_loader(name,self)
    def create_module(self,spec):return None
    def exec_module(self,module):
        module.__file__='C:/REA_IMPORT_ONLY/'+module.__name__+'.py'
        exec(compile(sources[module.__name__],module.__file__,'exec'),module.__dict__)
sys.meta_path.insert(0,MemoryImports())
for name in request['targets']:importlib.import_module(name)
from rea_lab_platform import get_platform,PlatformUnavailable
backend=get_platform()
assert backend.name=='win32' and not any(backend.capabilities.values())
assert 'rea_analysis_session' not in sys.modules
try:backend.require('private_storage')
except PlatformUnavailable:pass
else:raise AssertionError('Unimplemented Windows storage advertised as available')
print(json.dumps({'schema':'rea.windows-import-result/1','platform':sys.platform,'python_version':sys.version,
 'modules':request['targets'],'capabilities':backend.capabilities,'posix_backend_loaded':'rea_lab_platform_posix' in sys.modules,
 'files_written':False,'windows_native_operations_tested':False,'source_sha256':{k:hashlib.sha256(v).hexdigest() for k,v in sources.items()}}))
