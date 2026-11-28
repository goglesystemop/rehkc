"""Import real project sources in existing Windows Python, entirely in memory.

Uses existing pinned SSH and an operator-approved existing Python path. No install,
agent/service deployment or remote source files. A failed smoke is reported blocked.
"""
import argparse
import ast
import base64
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(Path(__file__).parent)]
from rea_lab_registry import load_json,validate_profile,windows_path
from rea_lab_ssh import SSHObserver,bounded_process,decode_output
from rea_operations import canonical
from rea_run_coordinator import code_identity
from test_platform_imports import TARGETS

def bundle():
    sources={};pending=list(TARGETS)
    while pending:
        name=pending.pop();path=ROOT/'app'/(name+'.py')
        if name in sources or not path.is_file():continue
        raw=path.read_bytes();sources[name]=dict(source=base64.b64encode(raw).decode(),sha256=hashlib.sha256(raw).hexdigest())
        for n in ast.walk(ast.parse(raw)):
            names=[n.module] if isinstance(n,ast.ImportFrom) else [a.name for a in n.names] if isinstance(n,ast.Import) else []
            pending.extend(x.split('.')[0] for x in names if x)
    return sources

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--profile',type=Path,required=True);p.add_argument('--python',required=True)
    p.add_argument('--work',type=Path,required=True);a=p.parse_args();a.work.mkdir(mode=0o700,parents=True,exist_ok=False)
    profile=validate_profile(load_json(a.profile,True));t=profile['transport'];windows_path(a.python)
    if t['mode']!='endpoint' or not a.python.lower().endswith('python.exe'):raise ValueError('Explicit existing endpoint and operator-approved Python path required')
    report=dict(schema='rea.windows-import-live/1',classification='real_windows_python_import_only',runtime_code_identity=code_identity())
    try:
        keytype,key=SSHObserver(profile)._pin(lambda:None)
        sources=bundle();payload=dict(schema='rea.windows-import/1',python=a.python,targets=TARGETS,sources=sources)
        script=Path(__file__).with_name('windows_platform_import_loader.py').read_text()
        encoded=base64.b64encode(script.encode('utf-8')).decode()
        if len(encoded)>7600 or any(c in a.python for c in '\"\r\n'):raise ValueError('Import launcher/path rejected')
        with tempfile.TemporaryDirectory(prefix='rea-import-ssh-') as directory:
            known=Path(directory)/'known';known.write_text('rea-w2a-pin '+keytype+' '+key+'\n');known.chmod(0o600)
            algo='rsa-sha2-512,rsa-sha2-256' if keytype=='ssh-rsa' else keytype
            command=['ssh','-F','/dev/null','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile='+str(known),
                '-o','GlobalKnownHostsFile=/dev/null','-o','HostKeyAlias=rea-w2a-pin','-o','CheckHostIP=no','-o','UpdateHostKeys=no','-o','ClearAllForwardings=yes',
                '-o','ForwardAgent=no','-o','ForwardX11=no','-o','PermitLocalCommand=no','-o','ConnectTimeout=5','-o','HostKeyAlgorithms='+algo]
            if t.get('identity_file'):command+=['-i',t['identity_file'],'-o','IdentitiesOnly=yes']
            bootstrap="import base64;exec(base64.b64decode('"+encoded+"'))"
            remote='"'+a.python+'" -I -S -B -c "'+bootstrap+'"'
            command+=['-p',str(t['port']),'-l',t['user'],t['host'],remote]
            code,out,err=bounded_process(command,canonical(payload).encode(),2*1024**2,65536,30)
        (a.work/'stdout.json').write_bytes(out);(a.work/'stderr.log').write_bytes(err)
        if code:raise RuntimeError('Windows import process failed (exit '+str(code)+'); inspect local private stderr')
        result=decode_output(out)
        if result['platform']!='win32' or result['posix_backend_loaded'] or result['capabilities'].get('mcp_stdio') is not False or result['modules']!=TARGETS:
            raise ValueError('Import result identity/capability mismatch')
        assert result['source_sha256']=={k:v['sha256'] for k,v in sources.items()}
        report.update(status='passed',result=result,script_sha256=hashlib.sha256(script.encode()).hexdigest())
    except Exception as exc:report.update(status='blocked',reason=type(exc).__name__+': '+str(exc))
    (a.work/'report.json').write_text(json.dumps(report,indent=2))
    print(json.dumps({k:report[k] for k in ('status','reason') if k in report}));return 0 if report['status']=='passed' else 2

if __name__=='__main__':raise SystemExit(main())
