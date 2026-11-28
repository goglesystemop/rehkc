"""Stage the pinned W4-A test Worker using existing Windows SSH enrollment."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'app'),str(ROOT/'tests')]
from rea_lab_registry import load_json,validate_profile
from rea_lab_windows_admin import ARTIFACT
from rea_run_coordinator import code_identity
from windows_worker_live import ssh


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile',type=Path,required=True)
    parser.add_argument('--python',required=True)
    parser.add_argument('--work',type=Path,required=True)
    args=parser.parse_args()
    args.work.mkdir(mode=0o700,parents=True,exist_ok=False)
    profile=validate_profile(load_json(args.profile,True))
    fixtures={name:uuid.uuid4().hex for name in ('control_cut','executor_cut','partial','wrong_postcondition','disk',
              'denied','timeout','reboot','rollback_error')}
    faults={run:'cut' if name.endswith('_cut') else name for name,run in fixtures.items()}
    sources={}
    names=('windows_package_service_live.py','windows_ida_service_live.py','windows_services_live.py',
           'windows_service_fixture.py','windows_service_child.py')
    for path in [*(ROOT/'app').glob('*.py'),*(ROOT/'tests'/name for name in names)]:
        data=path.read_bytes()
        sources[path.relative_to(ROOT).as_posix()]=dict(data=base64.b64encode(data).decode(),sha256=hashlib.sha256(data).hexdigest())
    report=dict(schema='rea.w4a-scm-enrollment/1',runtime_code_identity=code_identity(),fixtures=fixtures,
                source_sha256={k:v['sha256'] for k,v in sources.items()})
    try:
        rc,out,err=ssh(profile,args.python,(ROOT/'tests/windows_ida_service_bootstrap.py').read_text(),
            dict(schema='rea.windows-w3-bundle/1',sources=sources,configuration=dict(engine='package',faults=faults)),timeout=930)
        (args.work/'stdout.json').write_bytes(out);(args.work/'stderr.log').write_bytes(err)
        if rc:
            raise RuntimeError('W4-A SSH staging failed')
        remote=json.loads(out.decode('utf-8-sig'))
        report['remote']=remote
        value=remote['report']
        if remote['exit_code'] or value['status']!='passed':
            raise RuntimeError(value.get('error','W4-A Windows service proof incomplete'))
        caps=value['identity']
        enrollment=dict(schema='rea.lab-ssh-client/1',registry_profile=str(args.profile.resolve()),
            root=value['installed']['root'],manifest_sha256=value['installed']['manifest_sha256'],
            relay_sha256=value['relay_sha256'],client_profile_sha256=value['client_profile_sha256'],
            expected_worker_id=caps['worker_id'],expected_machine_id=caps['machine_id'],
            expected_worker_manifest=caps['manifest_sha256'])
        client=args.work/'client.json'
        client.write_text(json.dumps(enrollment,indent=2)+'\n')
        client.chmod(0o600)
        (args.work/'package.dat').write_bytes(ARTIFACT)
        report.update(status='passed',client_profile=str(client.resolve()))
    except Exception as exc:
        report.update(status='blocked',error=type(exc).__name__+': '+str(exc))
    (args.work/'report.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ('status','error') if k in report}))
    return 0 if report['status']=='passed' else 2


if __name__=='__main__':
    raise SystemExit(main())
