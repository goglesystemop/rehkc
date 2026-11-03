"""Run only the approved W4-C live tests through the existing pinned SSH profile."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'app'), str(ROOT/'tests')]
from rea_lab_registry import load_json, validate_profile
from windows_worker_live import ssh


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', type=Path, required=True)
    parser.add_argument('--python', required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--cases', nargs='+', choices=('workflow','delegation','cut_create','cut_partial','rollback','collision'), default=['workflow'])
    args = parser.parse_args()
    args.work.mkdir(mode=0o700, parents=True, exist_ok=False)
    profile = validate_profile(load_json(args.profile, True))
    sources = {}
    dependencies = ('windows_management_live.py', 'windows_services_live.py', 'windows_ida_service_live.py',
                    'windows_service_fixture.py', 'windows_service_child.py')
    for path in [*(ROOT/'app').glob('*.py'), *(ROOT/'tests'/name for name in dependencies)]:
        raw = path.read_bytes()
        sources[path.relative_to(ROOT).as_posix()] = dict(data=base64.b64encode(raw).decode(),
                                                          sha256=hashlib.sha256(raw).hexdigest())
    rc, output, error = ssh(profile, args.python, (ROOT/'tests/windows_ida_service_bootstrap.py').read_text(),
        dict(schema='rea.windows-w3-bundle/1', sources=sources, configuration=dict(engine='management',
            machine_id=profile['machine_id'], cases=args.cases)), timeout=930)
    (args.work/'stdout.json').write_bytes(output)
    (args.work/'stderr.log').write_bytes(error)
    if rc:
        print('Pinned SSH bootstrap failed:', rc)
        return 2
    remote = json.loads(output.decode('utf-8-sig'))
    value = remote['report']
    print(json.dumps(dict(status=value['status'], remote_root=remote['root'],
        cases={name: dict(status=row['status'], error=row.get('error')) for name,row in value['cases'].items()})))
    return 0 if remote['exit_code'] == 0 and value['status'] == 'passed' else 2


if __name__ == '__main__':
    raise SystemExit(main())
