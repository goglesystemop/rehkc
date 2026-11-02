"""Second SSH session: verify previously started test-owned control/executor.

All paths and birth identities come from the private first-session test journal.
Existing source bundle must match before importing any remote project code.
"""
import hashlib,json,os,re,sys,time
from pathlib import Path
p=json.loads(sys.stdin.buffer.readline(2*1024**2));root=Path(p['root'])
assert root.parent==Path(os.environ['LOCALAPPDATA']) and re.fullmatch('REA-W2BA-[a-f0-9]{32}',root.name)
for name,sha in p['source_sha256'].items():
    path=root/name;assert path.is_relative_to(root) and '..' not in Path(name).parts
    assert hashlib.sha256(path.read_bytes()).hexdigest()==sha
sys.path[:0]=[str(root/'app'),str(root/'tests')]
from windows_backend_live import Harness,write,wait,PROC,STORAGE
from rea_lab_execution import WindowsExecutionHost
from rea_lab_protocol import LabTransport
state=json.loads((root/'proof/persistence.json').read_text());h=Harness.__new__(Harness)
h.root=Path(state['root']);h.path=Path(state['config_path']);h.config=json.loads(h.path.read_text());h.profile=state['profile'];h.controls=[]
h.target=h.root/'inert.txt';h.sha=hashlib.sha256(h.target.read_bytes()).hexdigest();h.run=state['run'];h.holder=state['holder']
h.transport=LabTransport(**h.profile);h.host=WindowsExecutionHost(h.path,command=[sys.executable,'-I','-S','-B',str(root/'tests/windows_worker_fixture.py'),'executor','--config',str(h.path)])
report=dict(schema='rea.windows-ssh-lifetime/1',classification='real_second_ssh_session',control_breakaway=state['control_breakaway'])
try:
    h.identity=h.transport.call('capabilities',{},timeout=2)
    assert h.identity['execution']==state['identity']['execution']
    assert PROC.identity(state['control']['pid'])==state['control'] and not PROC.exited(state['child'])
    h.claim();packet=h.finish(state['doc']);h.call('submit',document=state['doc'])
    assert h.call('fetch',operation_id=state['doc']['operation_id'])==packet
    assert sum(e['event']=='native_dispatch' for e in h.rows('lab_events'))==1
    report.update(status='passed',same_executor=True,same_control=True,child_survived=True,run_id=h.run,
        packet=packet,native_dispatches=1,events=h.rows('lab_events'),operations=h.rows('lab_operations'))
except Exception as exc:report.update(status='blocked',reason=type(exc).__name__+': '+str(exc),production_scm_guarantee=False)
finally:
    for identity in (state['control'],state['identity']['execution']['process']):
        try:
            if PROC.identity(identity['pid'])==identity:
                PROC.signal_identity(identity);wait(lambda:PROC.exited(identity),timeout=10)
        except FileNotFoundError:pass
    report['own_process_cleanup_verified']=all(PROC.exited(x) for x in (state['control'],state['identity']['execution']['process'],state['child']))
write(root/'proof/ssh-persistence-report.json',json.dumps(report,ensure_ascii=False,indent=2).encode('utf-8'))
print(json.dumps(report))
