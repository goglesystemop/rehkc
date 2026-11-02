"""Reviewed SSH collector for OUR new W2b-A directory, never an arbitrary host path.

Optional cleanup is restricted to zero-operation fixture executors whose entire
source bundle and logged kernel identity still match. Existing labs are excluded.
"""
import base64,hashlib,json,os,re,sqlite3,sys,time
from pathlib import Path
p=json.loads(sys.stdin.buffer.readline(2*1024**2));root=Path(p['root'])
assert root.parent==Path(os.environ['LOCALAPPDATA']) and re.fullmatch('REA-W2BA-[a-f0-9]{32}',root.name)
for name,sha in p['source_sha256'].items():
    path=root/name;assert path.is_relative_to(root) and '..' not in Path(name).parts
    assert hashlib.sha256(path.read_bytes()).hexdigest()==sha
sys.path.insert(0,str(root/'app'))
from rea_lab_platform import get_platform
from rea_win32 import *
backend=get_platform();backend.storage.private_directory(root);stopped=[]
if p.get('stop_idle'):
    for log in (root/'proof').rglob('executor.log'):
        db=log.parent/'worker.sqlite'
        with sqlite3.connect('file:'+str(db)+'?mode=ro',uri=True) as connection:
            assert connection.execute('SELECT count(*) FROM lab_operations').fetchone()[0]==0
        for line in log.read_text(errors='replace').splitlines():
            try:value=json.loads(line);identity=value['execution']['process']
            except (ValueError,KeyError):continue
            try:actual=backend.processes.identity(identity['pid'])
            except FileNotFoundError:continue
            assert actual==identity and backend.processes.is_current_user(identity)
            h=handle(OpenProcess(0x101000,False,identity['pid']))
            try:backend.processes.signal_identity(identity);assert Wait(h,10000)==0
            finally:Close(h)
            stopped.append(identity)
artifacts={};total=0
for path in (root/'proof').rglob('*'):
    if not path.is_file():continue
    if path.suffix not in ('.log','.sqlite') and path.name!='report.json' and not re.fullmatch('[a-f0-9]{64}',path.name):continue
    raw=path.read_bytes();total+=len(raw);assert total<=5*1024**2
    artifacts[str(path.relative_to(root))]=dict(sha256=hashlib.sha256(raw).hexdigest(),data=base64.b64encode(raw).decode())
print(json.dumps(dict(schema='rea.windows-w2ba-collected/1',stopped_idle_fixture_executors=stopped,artifacts=artifacts)))
