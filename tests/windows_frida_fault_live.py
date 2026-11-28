"""Fixed SSH-only native fault probe. Operates on its own isolated W3-C staging."""
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from types import SimpleNamespace

request=json.load(sys.stdin)
root=Path(request['root'])
assert root.parent==Path(os.environ['LOCALAPPDATA']) and re.fullmatch('REA-W3C-[a-f0-9]{32}',root.name)
for relative,digest in request['source_sha256'].items():
    path=root/relative
    assert path.is_relative_to(root) and '..' not in Path(relative).parts
    assert hashlib.sha256(path.read_bytes()).hexdigest()==digest
sys.path[:0]=[str(root/'app'),str(root/'tests')]
from rea_lab_frida import FIXTURE_SHA256, FRIDA_VERSION
from rea_lab_frida_child import instrument
import rea_lab_frida_child
from rea_lab_platform import get_platform
from rea_lab_windows_service_install import OwnedServices
from windows_services_live import write

state=json.loads((root/'proof/state.json').read_text())
owned=OwnedServices(state['installed']['root'])
assert owned.manifest['analysis_profile']=='frida-owned-v1' and owned.state['manifest_sha256']==request['manifest_sha256']
site=owned.root/'runtime/frida-site'
for name,digest in owned.manifest['files'].items():
    path=owned.root/name
    if path.is_relative_to(site):
        with path.open('rb') as stream:
            assert hashlib.file_digest(stream,'sha256').hexdigest()==digest
sys.path.insert(0,str(site))
import frida
assert frida.__version__==FRIDA_VERSION
platform=get_platform()
assert platform.processes.identity()['session_id']==0
work=platform.storage.private_directory(root/'fault-proof')
fixture=root/'fixture.exe'
data=fixture.read_bytes()
assert hashlib.sha256(data).hexdigest()==FIXTURE_SHA256
target=work/'input.exe'
write(target,data)
original=rea_lab_frida_child.SCRIPT
digest=rea_lab_frida_child.SCRIPT_SHA256
fault_script='throw new Error("W3-C controlled script fault");'
rea_lab_frida_child.SCRIPT=fault_script
rea_lab_frida_child.SCRIPT_SHA256=hashlib.sha256(fault_script.encode()).hexdigest()
script_events=[]
try:
    script_result=instrument(frida,target,'e'*64,lambda **r:script_events.append(r))
finally:
    rea_lab_frida_child.SCRIPT=original
    rea_lab_frida_child.SCRIPT_SHA256=digest
assert 'controlled script fault' in script_result['failure']
assert script_result['process_exit_verified'] and script_result['attach_outcome_known']
assert script_result['detached_reason']=='application-requested' and 'trace' not in script_result

sessions=[]
def attach(pid):
    session=frida.get_local_device().attach(pid)
    sessions.append(session)
    return session
proxy=SimpleNamespace(__version__=frida.__version__,
                      get_local_device=lambda:SimpleNamespace(attach=attach))
detach_events=[]
def premature_detach(**record):
    detach_events.append(record)
    if record['audit']=='frida_attached':
        sessions[-1].detach()
early_result=instrument(proxy,target,'f'*64,premature_detach)
assert early_result['process_exit_verified'] and early_result['attach_outcome_known']
assert early_result['detached_reason']=='application-requested' and 'trace' not in early_result
print(json.dumps(dict(status='passed',classification='actual Windows Frida API; separate SSH-owned fixture',
    script_error=script_result,script_events=script_events,early_detach=early_result,detach_events=detach_events)))
