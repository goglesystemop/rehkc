"""Own W3 SCM cuts + real durable client resume. No shared service is controlled."""
import argparse,base64,hashlib,json,os,subprocess,sys,time,uuid,zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
from windows_worker_live import ssh
from rea_lab_registry import load_json,validate_profile
from rea_run_coordinator import code_identity
from lab_native_live_probe import rows

def main():
 p=argparse.ArgumentParser();p.add_argument('--proof',type=Path,required=True);p.add_argument('--python',required=True)
 p.add_argument('--repeat-resumes',type=int,choices=(0,2),default=0);p.add_argument('--hybrid-engine');p.add_argument('--hybrid-provider',choices=('ollama','lmstudio'),default='lmstudio');p.add_argument('--worker-source',type=Path);p.add_argument('--model-recovery',nargs=2,metavar=('BASE','MODEL'));p.add_argument('--target',type=Path);p.add_argument('--work',type=Path,required=True);p.add_argument('--run');p.add_argument('action',choices=('control','executor','negative','cleanup','diagnostics','target-exit'));a=p.parse_args()
 base=json.loads(a.proof.read_text());assert base['status']=='passed'
 if a.worker_source:
  assert a.hybrid_engine
  source={name:digest for name,digest in base['source_sha256'].items() if name.startswith('app/')}
  assert all(hashlib.sha256((a.worker_source/name).read_bytes()).hexdigest()==sha for name,sha in source.items())
  changed={name for name,sha in source.items() if hashlib.sha256((ROOT/name).read_bytes()).hexdigest()!=sha}
  assert changed<={'app/rea_llm_orchestration.py','app/rea_hybrid_analysis.py'},changed
 elif a.action!='cleanup':
  assert base['runtime_code_identity']==code_identity()
 profile=validate_profile(load_json(load_json(base['client_profile'],True)['registry_profile'],True));remote=base['remote'];installed=remote['report']['installed']
 a.work.mkdir(mode=0o700,parents=True,exist_ok=False);script=(ROOT/'tests/windows_ida_recovery_remote.py').read_text()
 capture=base['configuration'].get('engine')=='tshark'
 frida=base['configuration'].get('engine')=='frida'
 if a.hybrid_engine and (not frida or a.action not in ('control','cleanup','diagnostics')):p.error('--hybrid-engine requires a Frida Control cut')
 if a.repeat_resumes and (not a.hybrid_engine or a.model_recovery or a.action!='control'):p.error('--repeat-resumes requires deterministic hybrid Control recovery')
 if a.model_recovery and (not frida or a.action!='control'):p.error('Model recovery requires a Frida Control cut')
 harness_sha=hashlib.sha256(script.encode()).hexdigest()
 packed=base64.b64encode(zlib.compress(script.encode())).decode()
 script='import base64,zlib;exec(zlib.decompress(base64.b64decode('+repr(packed)+')))'
 def call(action,*,log_label=None,**kw):
  payload=dict(root=remote['root'],source_sha256=base['source_sha256'],manifest_sha256=installed['manifest_sha256'],action=action,**kw)
  rc,out,err=ssh(profile,a.python,script,payload,timeout=200)
  label=log_label or action
  (a.work/(label+'-stdout.json')).write_bytes(out);(a.work/(label+'-stderr.log')).write_bytes(err)
  if rc:raise RuntimeError('Fixed W3 operator SSH exit '+str(rc))
  return json.loads(out.decode('utf-8-sig'))
 def marker(name,child):
  end=time.monotonic()+(430 if a.hybrid_engine and name=='intent.json' else 120 if a.model_recovery and name=='intent.json' else 35);path=a.work/name
  while time.monotonic()<end:
   if path.exists():
    try:return json.loads(path.read_text())
    except ValueError:pass
   if child.poll() is not None:return None
   time.sleep(.03)
  raise TimeoutError('Own client marker deadline: '+name)
 report=dict(status='blocked',scenario=a.action,runtime_code_identity=code_identity(),worker_code_identity=base['runtime_code_identity'],harness_sha256=harness_sha,target_executed=frida and a.action in ('control','executor','target-exit'));child=None
 try:
  if a.action in ('negative','cleanup','diagnostics','target-exit'):
   report.update(call(a.action,**({'run':a.run,'holder':uuid.uuid4().hex*2} if a.action=='diagnostics' else {})))
  else:
   assert a.target is not None;report['cold']=call('cold');assert report['cold']['status']=='passed'
   command=[sys.executable,'-B',str(ROOT/'tests/windows_ida_client_live.py'),'--target',str(a.target.resolve()),'--client',base['client_profile'],
    '--work',str(a.work.resolve()),*(['--frida'] if frida else ['--filter','all'] if capture else ['--procedure',base['configuration']['procedure']])]
   if a.hybrid_engine and not a.model_recovery:
    command=[sys.executable,'-B',str(ROOT/'tests/windows_hybrid_deterministic_live.py'),
             '--target',str(a.target.resolve()),'--client',base['client_profile'],
             '--work',str(a.work.resolve()),'--engine',a.hybrid_engine]
   if a.model_recovery:
    model_base,model=a.model_recovery
    command=[sys.executable,'-B',str(ROOT/'tests/windows_frida_model_resume_live.py'),'--target',str(a.target.resolve()),
             '--client',base['client_profile'],'--work',str(a.work.resolve()),'--base',model_base,'--model',model]
    if a.hybrid_engine:command+=['--engine',a.hybrid_engine,'--provider',a.hybrid_provider]
   with (a.work/'initial.stdout').open('wb') as out,(a.work/'initial.stderr').open('wb') as err:
    child=subprocess.Popen(command+['--cut'],stdout=out,stderr=err,env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1'))
   intent=marker('intent.json',child);assert intent is not None;doc=intent['document'];report['run_id']=doc['run_id'];report['operation_id']=doc['operation_id']
   with ThreadPoolExecutor(max_workers=1) as pool:
    monitor=pool.submit(call,a.action,**intent)
    time.sleep(1.5);(a.work/'armed').touch(exist_ok=False)
    submitted=marker('submitted.json',child)
    if submitted is not None:
     assert submitted==doc;child.kill();child.wait(timeout=10)
    elif child.poll() is None:raise RuntimeError('Own client did not finish submission')
    report['client_exit']=child.returncode;report['remote_cut']=monitor.result(timeout=200)
   assert report['remote_cut']['status']=='passed',report['remote_cut'].get('error') or report['remote_cut'].get('reason')
   before=rows(a.work/'evidence.sqlite','evidence');report['before_evidence_ids']=[v['id'] for v in before]
   if a.model_recovery:
    report['preserved_agent_decisions']={row['agent']:row['id'] for row in before if row['kind']=='agent_decision'}
    assert {'planner','analyst'}<=set(report['preserved_agent_decisions'])
   if a.hybrid_engine:
     report['preserved_static_evidence']=[row['id'] for row in before if row['kind']=='tool_result'
         and json.loads(row['payload'])['action']['operation']=='ghidra_fixture']
     assert len(report['preserved_static_evidence'])==1
   with (a.work/'resume.stdout').open('wb') as out,(a.work/'resume.stderr').open('wb') as err:
    resumed=subprocess.run(command+['--resume',doc['run_id']],stdout=out,stderr=err,timeout=430 if a.hybrid_engine else 180)
   result=json.loads((a.work/'resume-report.json').read_text());report['resume']=result
   after=rows(a.work/'evidence.sqlite','evidence');by_id={v['id']:v for v in after}
   assert all(by_id[v['id']]==v for v in before);report['prior_evidence_preserved']=True
   if a.action=='control':
    assert resumed.returncode==0 and result['status']=='passed' and result['document']==doc
    assert report['remote_cut']['completed_after_control_exit']
    receipt=next(e for e in result['evidence'] if e['kind']=='lab_completion_receipt' and e['payload']['receipt']['operation_id']==doc['operation_id'])
    assert receipt['payload']['receipt_sha256']==report['remote_cut']['packet']['receipt_sha256']
    if a.repeat_resumes:
     from hybrid_resume_proof import snapshot,native_snapshot
     baseline=snapshot(a.work/'evidence.sqlite',doc['run_id'])
     native_before=call('diagnostics',log_label='diagnostics-before',run=doc['run_id'],holder=uuid.uuid4().hex*2)
     native=native_snapshot(native_before['diagnostics'])
     report['repeated_resume']=dict(before=baseline,native_before=native,resumes=[])
     for index in range(2,2+a.repeat_resumes):
      with (a.work/f'resume-{index}.stdout').open('wb') as out,(a.work/f'resume-{index}.stderr').open('wb') as err:
       again=subprocess.run(command+['--resume',doc['run_id'],'--repeat','--repeat-index',str(index)],stdout=out,stderr=err,timeout=180)
      assert again.returncode==0,'Repeated resume failed'
      repeated=json.loads((a.work/f'repeat-{index}-report.json').read_text())
      (a.work/f'resume-{index}-report.json').write_text(json.dumps(repeated,indent=2))
      assert repeated['run_id']==doc['run_id'] and repeated['document']==doc
      assert repeated['semantic']==result['semantic'] and repeated['evidence']==result['evidence']
      current=snapshot(a.work/'evidence.sqlite',doc['run_id'])
      assert current==baseline,'Completed tasks, evidence, imports or budgets changed'
      checked=native_snapshot(call('diagnostics',log_label=f'diagnostics-after-{index}',run=doc['run_id'],holder=uuid.uuid4().hex*2)['diagnostics'])
      assert checked==native,'Native operation or observation changed'
      report['repeated_resume']['resumes'].append(dict(resume=index,local=current,native=checked,status='passed'))
     report['repeated_resume']['status']='passed'
    report['status']='passed'
   else:
    assert resumed.returncode==2 and result['status']=='blocked' and 'unknown' in result['error']
    assert report['remote_cut']['unknown_no_receipt'];report['status']='passed'
 except BaseException as exc:report.update(status='blocked',error=type(exc).__name__+': '+str(exc))
 finally:
  if child and child.poll() is None:child.kill();child.wait(timeout=10)
  (a.work/'report.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
 print(json.dumps({k:report[k] for k in ('status','scenario','run_id','operation_id','error') if k in report}));return 0 if report['status']=='passed' else 2
if __name__=='__main__':raise SystemExit(main())
