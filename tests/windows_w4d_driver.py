"""Bootstrap a dedicated W4-D proof enrollment from the pinned Kubuntu operator."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
from rea_lab_registry import load_json,validate_profile
from windows_worker_live import ssh


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--profile',type=Path,required=True)
    p.add_argument('--python',required=True)
    p.add_argument('--work',type=Path,required=True)
    p.add_argument('--mode',choices=('portable','activation','activation-cut'),required=True)
    p.add_argument('--fixture',type=Path)
    args=p.parse_args()
    args.work.mkdir(mode=0o700,parents=True,exist_ok=False)
    profile=validate_profile(load_json(args.profile,True))
    names=('windows_w4d_enrollment.py','windows_services_live.py','windows_ida_service_live.py',
           'windows_service_fixture.py','windows_service_child.py')
    sources={}
    for path in [*(ROOT/'app').glob('*.py'),*(ROOT/'tests'/name for name in names)]:
        raw=path.read_bytes()
        sources[path.relative_to(ROOT).as_posix()]=dict(data=base64.b64encode(raw).decode(),sha256=hashlib.sha256(raw).hexdigest())
    config=dict(engine='w4d',mode=args.mode,machine_id=profile['machine_id'])
    if args.fixture:
        config['fixture']=base64.b64encode(args.fixture.read_bytes()).decode('ascii')
    rc,out,err=ssh(profile,args.python,(ROOT/'tests/windows_ida_service_bootstrap.py').read_text(),
        dict(schema='rea.windows-w3-bundle/1',sources=sources,configuration=config),timeout=930)
    (args.work/'stdout.json').write_bytes(out)
    (args.work/'stderr.log').write_bytes(err)
    if rc:
        print('Pinned SSH enrollment failed:',rc)
        return 2
    remote=json.loads(out)
    report=remote['report']
    print(json.dumps(dict(status=report['status'],error=report.get('error'),root=remote['root'])))
    if remote['exit_code'] or report['status']!='passed':
        return 2
    for role, row in report['clients'].items():
        configuration=row.pop('configuration_sha256')
        path=args.work/(role+'.json')
        path.write_text(json.dumps(dict(schema='rea.lab-ssh-client/1',
                                        registry_profile=str(args.profile.resolve()),**row),indent=2))
        path.chmod(0o600)
        (args.work/(role+'.sha256')).write_text(configuration+'\n')
    return 0


if __name__=='__main__':
    raise SystemExit(main())
