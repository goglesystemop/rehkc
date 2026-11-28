"""Opt-in Linux Java ownership race; only self-expiring test children change dumpability."""
import argparse,json,os,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'app'))
from rea_cleanup_runtime import patch_bundle, environment_patch
from rea_runtime import _verified

ADDON=r'''
init_OwnedCommand();
const cryptoProbe=await import('node:crypto');
for(let i=0;i<3;i++){
 try {
  const result=await runOwnedCommand({command:JAVA,arguments:['-XX:-UsePerfData','-XshowSettings:properties','-version'],runId:cryptoProbe.randomUUID(),expectedCommand:null,hostEnvironment:process.env,sweepTokenOwnedProcesses:true},
   {timeoutMs:5000,diagnosticBytes:1048576,acceptNonZeroExit:true,observeCompleted:()=>{
     const child=Bun.spawnSync([PYTHON,'-c',"import subprocess,sys,time; p=subprocess.Popen([sys.executable,'-c','import ctypes,time; assert ctypes.CDLL(None).prctl(4,0)==0; time.sleep(SECONDS)'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True);time.sleep(.1);print(p.pid)"]);
     console.error('self-expiring diagnostic child '+child.stdout.toString().trim());
   }});
  console.log(JSON.stringify({i,ok:true,exit:result.exitCode}));
 }catch(e){
  console.log(JSON.stringify({i,ok:false,reason:e.cleanupFailure,exit:e.snapshot?.exitCode,cleanup:e.cleanupResult}));
  if(e.cleanupOwner){await new Promise(r=>setTimeout(r,6000));const recovered=await e.cleanupOwner.stop();console.log(JSON.stringify({recovered}));if(recovered.status!=='verified-cleanup')throw Error('Fixture cleanup unverified');}
 }
}
'''

def main():
 p=argparse.ArgumentParser();p.add_argument('--package',type=Path,required=True);p.add_argument('--java',type=Path,required=True);p.add_argument('--work',type=Path,required=True);a=p.parse_args()
 a.work.mkdir(mode=0o700,parents=True,exist_ok=False)
 app=a.package.resolve()/'app';raw=Path(_verified(app/'rea.bin',app)).read_bytes();fixed=patch_bundle(raw)
 summary={}
 kernel=r'''init_OwnedCommand();init_ProcessOwnershipObservation();
 const fsProbe=await import('node:fs/promises');const cryptoProbe=await import('node:crypto');
 const kernelStatus=await fsProbe.readFile('/proc/2/status','utf8');
 if(!/^Kthread:\s+1$/m.test(kernelStatus))throw Error('Live host kernel-thread fixture unavailable');
 const baseline=systemProcessOwnershipHost.captureBaseline;
 systemProcessOwnershipHost.captureBaseline=async(...args)=>(await baseline(...args)).filter(x=>x.pid!==2);
 const fixedEnvironment=new Function('pid','signal','readFile','parseProcessEnvironment','platform','return (async()=>{'+FIX_BODY+'})()');
 for(let i=0;i<3;i++){
  try{
   const value=await runOwnedCommand({command:JAVA,arguments:['-XX:-UsePerfData','-XshowSettings:properties','-version'],runId:cryptoProbe.randomUUID(),expectedCommand:null,hostEnvironment:process.env,sweepTokenOwnedProcesses:true},{timeoutMs:5000,diagnosticBytes:1048576,acceptNonZeroExit:true});
   console.log(JSON.stringify({i,ok:true,exit:value.exitCode,kernel:kernelStatus}));
  }catch(e){
   console.log(JSON.stringify({i,ok:false,exit:e.snapshot?.exitCode,reason:e.cleanupFailure,cleanup:e.cleanupResult}));
   if(e.cleanupOwner){
    const environment=systemProcessOwnershipHost.environment;
    systemProcessOwnershipHost.environment=(pid,signal)=>fixedEnvironment(pid,signal,fsProbe.readFile,parseProcessEnvironment,'linux');
    const recovered=await e.cleanupOwner.stop();console.log(JSON.stringify({recovered}));
    if(recovered.status!=='verified-cleanup')throw Error('Same-owner cleanup reconciliation failed');
    systemProcessOwnershipHost.environment=environment;
   }
  }
 }'''
 for name,source,expect in [('before',raw,False),('after',fixed,True),('negative',fixed,False)]:
  addon=ADDON.replace('SECONDS','5') if name=='negative' else kernel.replace('FIX_BODY',json.dumps(environment_patch('readFile','parseProcessEnvironment')[1]))
  addon=addon.replace('JAVA',json.dumps(str(a.java.resolve()))).replace('PYTHON',json.dumps(sys.executable))
  script=a.work/(name+'.mjs');script.write_text(source.decode().split('var args = process.argv.slice(2);')[0]+addon)
  run=subprocess.run([str(app/'rea.bin'),str(script.resolve())],env=dict(os.environ,BUN_BE_BUN='1'),capture_output=True,timeout=120)
  (a.work/(name+'.jsonl')).write_bytes(run.stdout);(a.work/(name+'.stderr')).write_bytes(run.stderr)
  assert run.returncode==0,(name,run.stderr[-1500:])
  rows=[json.loads(x) for x in run.stdout.splitlines()];outcomes=[x for x in rows if 'ok' in x]
  assert len(outcomes)==3 and all(x['ok']==expect and x['exit']==0 for x in outcomes),outcomes
  summary[name]=dict(expected_success=expect,observed=outcomes,owners_reconciled=[x['recovered'] for x in rows if 'recovered' in x])
 (a.work/'proof.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(dict(status='passed',scenarios=3,java_queries=9)))
if __name__=='__main__':main()
