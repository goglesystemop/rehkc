"""Opt-in live W4-B scenarios for a disposable Windows service proof."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import sys
import zlib

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
from rea_lab_registry import load_json,validate_profile
from windows_worker_live import ssh


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--proof',type=Path,required=True)
    parser.add_argument('--python',required=True)
    parser.add_argument('--work',type=Path,required=True)
    parser.add_argument('action',choices=('prove','cleanup'))
    args=parser.parse_args()
    args.work.mkdir(mode=0o700,parents=True,exist_ok=False)
    proof=json.loads(args.proof.read_text())
    assert proof['status']=='passed'
    client=load_json(proof['client_profile'],True)
    profile=validate_profile(load_json(client['registry_profile'],True))
    source=(ROOT/'tests/windows_broker_proof_remote.py').read_bytes()
    packed=base64.b64encode(zlib.compress(source)).decode()
    script='import base64,zlib;exec(zlib.decompress(base64.b64decode('+repr(packed)+')))'
    report=dict(schema='rea.w4b-scm-proof/1',harness_sha256=hashlib.sha256(source).hexdigest(),cases=[])
    cases=[args.action]
    for case in cases:
        payload=dict(root=proof['remote']['root'],manifest_sha256=client['manifest_sha256'],
                     sources=proof['source_sha256'],action=case)
        rc,out,err=ssh(profile,args.python,script,payload,timeout=240)
        (args.work/(case+'-stdout.json')).write_bytes(out)
        (args.work/(case+'-stderr.log')).write_bytes(err)
        result=dict(status='blocked',error='SSH scenario failed with exit '+str(rc)) if rc else json.loads(out.decode('utf-8-sig'))
        report['cases'].append(dict(case=case,**{k:v for k,v in result.items() if k!='case'}))
        print(json.dumps({k:report['cases'][-1][k] for k in ('case','status','error') if k in report['cases'][-1]}),flush=True)
    report['status']='passed' if all(c['status']=='passed' for c in report['cases']) else 'blocked'
    (args.work/'report.json').write_text(json.dumps(report,indent=2)+'\n')
    return 0 if report['status']=='passed' else 2


if __name__=='__main__':
    raise SystemExit(main())
