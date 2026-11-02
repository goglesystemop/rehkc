"""Opt-in REAL Windows W2b-A deployment into a new private test directory only.

Existing enrolled SSH and existing Python; no package/service/system installation.
Trusted project source bundle only, fixed reviewed bootstrap; no model command API.
"""
import argparse,base64,hashlib,json,os
from pathlib import Path
import sys,tempfile
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'app'))
from rea_lab_registry import load_json,validate_profile,windows_path
from rea_lab_ssh import SSHObserver,bounded_process
from rea_operations import canonical
from rea_run_coordinator import code_identity

def ssh(profile,python,script,payload,timeout=240):
    t=profile['transport'];windows_path(python)
    if t['mode']!='endpoint' or any(x in python for x in '\"\r\n') or not python.lower().endswith('python.exe'):raise ValueError('Existing direct endpoint and Python path required')
    kind,key=SSHObserver(profile)._pin(lambda:None);encoded=base64.b64encode(script.encode('utf-8')).decode()
    if len(encoded)>7600:raise ValueError('Reviewed bootstrap exceeds Windows command budget')
    with tempfile.TemporaryDirectory(prefix='rea-w2ba-ssh-') as directory:
        known=Path(directory)/'known';known.write_text('rea-w2ba-pin '+kind+' '+key+'\n');known.chmod(0o600)
        algo='rsa-sha2-512,rsa-sha2-256' if kind=='ssh-rsa' else kind
        command=['ssh','-F','/dev/null','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile='+str(known),
            '-o','GlobalKnownHostsFile=/dev/null','-o','HostKeyAlias=rea-w2ba-pin','-o','CheckHostIP=no','-o','UpdateHostKeys=no',
            '-o','ClearAllForwardings=yes','-o','ForwardAgent=no','-o','ForwardX11=no','-o','PermitLocalCommand=no','-o','ConnectTimeout=5','-o','HostKeyAlgorithms='+algo]
        if t.get('identity_file'):command+=['-i',t['identity_file'],'-o','IdentitiesOnly=yes']
        remote='"'+python+'" -I -S -B -c "import base64;exec(base64.b64decode(\''+encoded+'\'))"'
        command+=['-p',str(t['port']),'-l',t['user'],t['host'],remote]
        return bounded_process(command,canonical(payload).encode(),8*1024**2,65536,timeout)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--profile',type=Path,required=True);p.add_argument('--python',required=True);p.add_argument('--work',type=Path,required=True);a=p.parse_args()
    a.work.mkdir(mode=0o700,parents=True,exist_ok=False);profile=validate_profile(load_json(a.profile,True));sources={}
    paths=list((ROOT/'app').glob('*.py'))+[ROOT/'tests'/name for name in ('windows_backend_live.py','windows_worker_fixture.py','windows_benign_child.py')]
    for path in paths:
        raw=path.read_bytes();sources[str(path.relative_to(ROOT))]=dict(data=base64.b64encode(raw).decode(),sha256=hashlib.sha256(raw).hexdigest())
    report=dict(schema='rea.windows-w2ba-driver/1',runtime_code_identity=code_identity(),source_sha256={k:v['sha256'] for k,v in sources.items()},
        host_key_sha256=profile['transport']['host_key_sha256'])
    try:
        code,out,err=ssh(profile,a.python,Path(__file__).with_name('windows_worker_bootstrap.py').read_text(),dict(schema='rea.windows-w2ba-bundle/1',sources=sources))
        (a.work/'stdout.json').write_bytes(out);(a.work/'stderr.log').write_bytes(err)
        if code:raise RuntimeError('SSH bootstrap exit '+str(code)+'; inspect private stderr')
        value=json.loads(out.decode('utf-8-sig'));report['remote']=value
        if value['exit_code'] or not value['report'] or value['report']['status']!='passed':raise RuntimeError('Real Windows tests failed; inspect preserved report/log')
        if value['report']['runtime_code_identity']!=report['runtime_code_identity'] or value['report']['source_manifest']!=report['source_sha256']:raise ValueError('Remote source identity mismatch')
        code,out,err=ssh(profile,a.python,Path(__file__).with_name('windows_worker_persistence.py').read_text(),dict(root=value['root'],source_sha256=report['source_sha256']),timeout=40)
        (a.work/'ssh-persistence.json').write_bytes(out);(a.work/'ssh-persistence-stderr.log').write_bytes(err)
        if code:raise RuntimeError('Second SSH lifetime test failed; inspect preserved stderr')
        report['ssh_persistence']=json.loads(out.decode('utf-8-sig'))
        if report['ssh_persistence'].get('status')!='passed' or not report['ssh_persistence'].get('own_process_cleanup_verified'):
            raise RuntimeError('SSH lifetime or cleanup not verified; see separate real-session result')
        report['status']='passed'
    except Exception as exc:report.update(status='blocked',reason=type(exc).__name__+': '+str(exc))
    (a.work/'report.json').write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n')
    print(json.dumps({k:report[k] for k in ('status','reason') if k in report}));return 0 if report['status']=='passed' else 2
if __name__=='__main__':raise SystemExit(main())
