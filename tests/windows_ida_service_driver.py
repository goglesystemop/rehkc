"""Opt-in existing SSH -> versioned test SCM -> real IDA; permanent pair untouched."""
import argparse,base64,hashlib,json,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
from windows_worker_live import ssh
from rea_lab_registry import validate_profile,load_json
from rea_run_coordinator import code_identity
def main():
 p=argparse.ArgumentParser();p.add_argument('--profile',type=Path,required=True);p.add_argument('--python',required=True);p.add_argument('--work',type=Path,required=True)
 p.add_argument('--instance',required=True);p.add_argument('--target',required=True);p.add_argument('--sha256',required=True);p.add_argument('--procedure',required=True);p.add_argument('--endpoint',required=True);a=p.parse_args()
 a.work.mkdir(mode=0o700,parents=True,exist_ok=False);profile=validate_profile(load_json(a.profile,True));sources={}
 for path in list((ROOT/'app').glob('*.py'))+[ROOT/'tests'/n for n in ('windows_ida_service_live.py','windows_services_live.py','windows_service_fixture.py','windows_service_child.py')]:
  raw=path.read_bytes();sources[str(path.relative_to(ROOT))]=dict(data=base64.b64encode(raw).decode(),sha256=hashlib.sha256(raw).hexdigest())
 config=dict(instance=a.instance,target=a.target,target_sha256=a.sha256,procedure=a.procedure,endpoint=a.endpoint)
 report=dict(schema='rea.windows-ida-service-proof/1',runtime_code_identity=code_identity(),configuration=config,source_sha256={k:v['sha256'] for k,v in sources.items()})
 try:
  rc,out,err=ssh(profile,a.python,(ROOT/'tests/windows_ida_service_bootstrap.py').read_text(),dict(schema='rea.windows-w3-bundle/1',sources=sources,configuration=config),timeout=930)
  (a.work/'stdout.json').write_bytes(out);(a.work/'stderr.log').write_bytes(err)
  if rc:raise RuntimeError('W3 SSH staging failed; inspect private stderr')
  result=json.loads(out.decode('utf-8-sig'));report['remote']=result
  if result['exit_code'] or result.get('report',{}).get('status')!='passed':raise RuntimeError('Windows SCM/IDA proof incomplete; inspect report')
  value=result['report'];caps=value['identity']
  enrollment=dict(schema='rea.lab-ssh-client/1',registry_profile=str(a.profile.resolve()),root=value['installed']['root'],manifest_sha256=value['installed']['manifest_sha256'],
   relay_sha256=value['relay_sha256'],client_profile_sha256=value['client_profile_sha256'],expected_worker_id=caps['worker_id'],expected_machine_id=caps['machine_id'],expected_worker_manifest=caps['manifest_sha256'])
  path=a.work/'client.json';path.write_text(json.dumps(enrollment,indent=2)+'\n');path.chmod(0o600)
  report.update(status='passed',client_profile=str(path.resolve()))
 except BaseException as exc:report.update(status='blocked',error=type(exc).__name__+': '+str(exc))
 (a.work/'report.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','error') if k in report}));return 0 if report['status']=='passed' else 2
if __name__=='__main__':raise SystemExit(main())
