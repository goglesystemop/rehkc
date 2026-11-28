"""Operator-only fresh compatibility staging; no latest-download installation."""
import argparse,base64,hashlib,json,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
from rea_lab_registry import load_json
from rea_procmon import verify_runtime_files
from rea_run_coordinator import code_identity
from windows_worker_live import ssh


def main():
    p=argparse.ArgumentParser();p.add_argument('--profile',type=Path,required=True);p.add_argument('--python',required=True)
    p.add_argument('--tools',type=Path,required=True);p.add_argument('--work',type=Path,required=True);a=p.parse_args()
    a.work.mkdir(mode=0o700,parents=True,exist_ok=False)
    files={n:(a.tools/n).read_bytes() for n in ('Procmon64.exe','Procmon401.sys')}
    verify_runtime_files(files['Procmon64.exe'],files['Procmon401.sys'])
    names=('windows_procmon_service_live.py','windows_ida_service_live.py','windows_services_live.py','windows_service_fixture.py','windows_service_child.py')
    sources={}
    for path in [*(ROOT/'app').glob('*.py'),*(ROOT/'tests'/n for n in names)]:
        data=path.read_bytes();sources[path.relative_to(ROOT).as_posix()]=dict(data=base64.b64encode(data).decode(),sha256=hashlib.sha256(data).hexdigest())
    payload=dict(schema='rea.windows-w3-bundle/1',sources=sources,configuration=dict(engine='procmon_probe'),
        procmon_files={k:base64.b64encode(v).decode() for k,v in files.items()})
    report=dict(runtime_code_identity=code_identity(),source_sha256={k:v['sha256'] for k,v in sources.items()},analysis_verified=False)
    try:
        rc,out,err=ssh(load_json(a.profile,True),a.python,(ROOT/'tests/windows_ida_service_bootstrap.py').read_text(),payload,timeout=300)
        (a.work/'stdout.json').write_bytes(out);(a.work/'stderr.log').write_bytes(err)
        if rc:raise RuntimeError('Compatibility bootstrap failed')
        remote=json.loads(out.decode('utf-8-sig'));report['remote']=remote
        report['status']=remote.get('report',{}).get('status','blocked')
        if remote.get('exit_code') and report['status']=='passed':raise RuntimeError('Conflicting compatibility exit/result')
    except Exception as exc:report.update(status='blocked',error=type(exc).__name__+': '+str(exc))
    (a.work/'report.json').write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n')
    print(json.dumps(dict(status=report['status'],analysis_verified=False,error=report.get('error'))))
    return 0 if report['status']=='passed' else 2


if __name__=='__main__':raise SystemExit(main())
