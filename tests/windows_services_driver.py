"""Opt-in existing pinned SSH → isolated real SCM test. Never controls other services."""
import argparse,base64,hashlib,json
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
from windows_worker_live import ssh
from rea_lab_registry import validate_profile,load_json
from rea_run_coordinator import code_identity
def main():
    p=argparse.ArgumentParser();p.add_argument('--profile',type=Path,required=True);p.add_argument('--python',required=True);p.add_argument('--work',type=Path,required=True)
    p.add_argument('--deploy-after-proof',type=Path);a=p.parse_args();mode='deploy' if a.deploy_after_proof else 'test'
    if a.deploy_after_proof:
        proof=json.loads(a.deploy_after_proof.read_text())
        if proof.get('status')!='passed' or proof.get('runtime_code_identity')!=code_identity() or proof.get('ssh_persistence',{}).get('status')!='passed':
            raise ValueError('Permanent activation requires successful isolated proof of this exact app source')
    a.work.mkdir(mode=0o700,parents=True,exist_ok=False);profile=validate_profile(load_json(a.profile,True));sources={}
    for path in list((ROOT/'app').glob('*.py'))+[ROOT/'tests'/n for n in ('windows_services_live.py','windows_services_deploy.py','windows_service_fixture.py','windows_service_child.py')]:
        data=path.read_bytes();sources[str(path.relative_to(ROOT))]=dict(data=base64.b64encode(data).decode(),sha256=hashlib.sha256(data).hexdigest())
    report=dict(schema='rea.windows-services-driver/1',mode=mode,runtime_code_identity=code_identity(),source_sha256={k:v['sha256'] for k,v in sources.items()},host_key_sha256=profile['transport']['host_key_sha256'])
    try:
        code,out,err=ssh(profile,a.python,(ROOT/'tests/windows_services_bootstrap.py').read_text(),dict(schema='rea.windows-w2bb-bundle/1',mode=mode,sources=sources),timeout=930)
        (a.work/'stdout.json').write_bytes(out);(a.work/'stderr.log').write_bytes(err)
        if code:raise RuntimeError('SCM test SSH exit '+str(code)+'; inspect private stderr')
        result=json.loads(out.decode('utf-8-sig'));report['remote']=result
        if result['exit_code'] or not result['report'] or result['report']['status']!='passed':raise RuntimeError('Real SCM proof failed; inspect preserved report')
        # First SSH exits before this independent second SSH is opened.
        code,out,err=ssh(profile,a.python,(ROOT/'tests/windows_services_persistence.py').read_text(),dict(root=result['root'],source_sha256=report['source_sha256'],permanent=mode=='deploy'),timeout=180)
        (a.work/'ssh-persistence.json').write_bytes(out);(a.work/'ssh-persistence-stderr.log').write_bytes(err)
        if code:raise RuntimeError('SCM second SSH proof failed; inspect private stderr')
        report['ssh_persistence']=json.loads(out.decode('utf-8-sig'))
        if report['ssh_persistence'].get('status')!='passed':raise RuntimeError('SCM persistence/cleanup not verified')
        report['status']='passed'
    except Exception as exc:report.update(status='blocked',error=type(exc).__name__+': '+str(exc))
    (a.work/'report.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','error') if k in report}))
    return 0 if report['status']=='passed' else 2
if __name__=='__main__':raise SystemExit(main())
