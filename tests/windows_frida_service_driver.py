"""Stage an isolated W3-C Frida SCM proof over an existing pinned SSH enrollment."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'app'), str(ROOT/'tests')]
from rea_lab_registry import load_json, validate_profile
from rea_lab_frida import FIXTURE_HASHES, WHEEL_SHA256
from rea_run_coordinator import code_identity
from windows_worker_live import ssh


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', type=Path, required=True)
    parser.add_argument('--python', required=True)
    parser.add_argument('--wheel', type=Path, required=True)
    parser.add_argument('--fixture', type=Path, required=True)
    parser.add_argument('--debugger-archive', type=Path)
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    args.work.mkdir(mode=0o700, parents=True, exist_ok=False)
    profile = validate_profile(load_json(args.profile, True))
    fixture=args.fixture.read_bytes()
    wheel=args.wheel.read_bytes()
    target_sha256=hashlib.sha256(fixture).hexdigest()
    assert target_sha256 in FIXTURE_HASHES and hashlib.sha256(wheel).hexdigest()==WHEEL_SHA256
    (args.work/'approved.exe').write_bytes(fixture)
    names=('windows_frida_service_live.py','windows_ida_service_live.py','windows_services_live.py',
           'windows_service_fixture.py','windows_service_child.py')
    sources = {}
    for path in [*(ROOT/'app').glob('*.py'), *(ROOT/'tests'/name for name in names)]:
        raw = path.read_bytes()
        sources[path.relative_to(ROOT).as_posix()] = dict(data=base64.b64encode(raw).decode(), sha256=hashlib.sha256(raw).hexdigest())
    config = dict(engine='frida',wheel_sha256=WHEEL_SHA256,target_sha256=target_sha256)
    payload = dict(schema='rea.windows-w3-bundle/1',sources=sources,configuration=config,
                   fixture=base64.b64encode(fixture).decode(),wheel=base64.b64encode(wheel).decode())
    if args.debugger_archive:
        from rea_x64dbg import ARCHIVE_SHA256, FIXTURE_SHA256
        raw = args.debugger_archive.read_bytes()
        from rea_x64dbg_advanced import SHA256 as ADVANCED_SHA256
        assert target_sha256 in (FIXTURE_SHA256,ADVANCED_SHA256) and hashlib.sha256(raw).hexdigest()==ARCHIVE_SHA256
        config['debugger']=True
        payload['debugger_archive']=base64.b64encode(raw).decode()
    report = dict(schema='rea.windows-frida-service-proof/1', runtime_code_identity=code_identity(),
                  configuration=config, source_sha256={k: v['sha256'] for k, v in sources.items()})
    try:
        script = (ROOT/'tests/windows_ida_service_bootstrap.py').read_text()
        rc, out, err = ssh(profile, args.python, script, payload, timeout=930)
        (args.work/'stdout.json').write_bytes(out)
        (args.work/'stderr.log').write_bytes(err)
        if rc:
            raise RuntimeError('W3-C SSH staging failed')
        remote = json.loads(out.decode('utf-8-sig'))
        report['remote'] = remote
        value = remote['report']
        if remote['exit_code'] or value['status'] != 'passed':
            raise RuntimeError('Windows Frida service proof incomplete')
        caps = value['identity']
        enrollment = dict(schema='rea.lab-ssh-client/1', registry_profile=str(args.profile.resolve()),
            root=value['installed']['root'], manifest_sha256=value['installed']['manifest_sha256'],
            relay_sha256=value['relay_sha256'], client_profile_sha256=value['client_profile_sha256'],
            expected_worker_id=caps['worker_id'], expected_machine_id=caps['machine_id'],
            expected_worker_manifest=caps['manifest_sha256'])
        path = args.work/'client.json'
        path.write_text(json.dumps(enrollment, indent=2)+'\n')
        path.chmod(0o600)
        report.update(status='passed', client_profile=str(path.resolve()))
    except Exception as exc:
        report.update(status='blocked', error=type(exc).__name__+': '+str(exc))
    (args.work/'report.json').write_text(json.dumps(report, ensure_ascii=False, indent=2)+'\n')
    print(json.dumps({k: report[k] for k in ('status', 'error') if k in report}))
    return 0 if report['status'] == 'passed' else 2


if __name__ == '__main__':
    raise SystemExit(main())
