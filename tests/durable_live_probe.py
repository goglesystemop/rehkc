"""Reproducible real SIGKILL/resume evidence. Compiles but NEVER executes the known ELF.

No LLM, native decompiler, remote host or hypervisor connection is made.
The persistent-side-effect scenario is a local fixture simulation, not a lab install.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_orchestrator import EvidenceStore
from rea_task_store import TaskStore


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--work',type=Path,required=True);a=parser.parse_args()
    a.work.mkdir(mode=0o700,parents=True,exist_ok=True)
    worker=Path(__file__).with_name('durable_crash_worker.py');scenarios=[]
    compiler=shutil.which('cc')
    if not compiler:raise RuntimeError('Known-source compiler required')
    for name,flags in [('before-claim',['--before-claim']),('before-receipt',[]),('after-receipt',['--after-receipt']),('uncertain-fixture-effect',['--side-effect'])]:
        root=a.work/name;root.mkdir(mode=0o700)
        source=root/'known.c';source.write_text('/* Benign known source; not executed. */\nint affine(int x){return x*3+7;}\nint main(void){return affine(2)!=13;}\n')
        target=root/'known.elf'
        subprocess.run([compiler,'-O0','-g',str(source),'-o',str(target)],check=True,capture_output=True)
        digest=hashlib.sha256(target.read_bytes()).hexdigest()
        process=subprocess.Popen([sys.executable,str(worker),str(root),*flags],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            limit=time.monotonic()+10
            while not (root/'ready').exists():
                if process.poll() is not None:raise RuntimeError(process.communicate()[1].decode())
                if time.monotonic()>limit:raise TimeoutError('Controlled crash point not reached')
                time.sleep(.02)
            run=(root/'run-id').read_text()
            store=EvidenceStore(root/'state.sqlite')
            try:before=store.read(run,digest)
            finally:store.close()
            process.kill();process.wait(timeout=5)
            exit_before=process.returncode
        finally:
            if process.poll() is None:process.kill();process.wait(timeout=5)
            process.stdout.close();process.stderr.close()
        resumed=subprocess.run([sys.executable,str(worker),str(root),'--resume',run,*flags],capture_output=True,text=True,timeout=10,check=True)
        (root/'resume.stdout').write_text(resumed.stdout);(root/'resume.stderr').write_text(resumed.stderr)
        store=EvidenceStore(root/'state.sqlite')
        try:
            journal=TaskStore(store);after=store.read(run,digest);index={e['id']:e for e in after}
            tasks=journal.tasks(run);state=journal.run(run)['state'];preserved=all(index[e['id']]==e for e in before)
            static_once=all(t['attempts']==1 and t['state']=='completed' for key,t in tasks.items() if key.startswith('stage-000/'))
            assert preserved and static_once and hashlib.sha256(target.read_bytes()).hexdigest()==digest
            if name=='uncertain-fixture-effect':
                assert state=='approval_required' and (root/'effect-count').read_text()=='attempt\n'
            else:assert state=='completed'
            scenarios.append(dict(scenario=name,run_id=run,target_sha256=digest,source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
                killed_exit=exit_before,final_state=state,old_evidence_preserved=preserved,completed_static_steps_not_repeated=static_once,
                before_evidence_count=len(before),after_evidence_count=len(after),
                evidence_refs=[e['id'] for e in after],receipts={k:t['receipt'] for k,t in tasks.items()},
                attempts={k:t['attempts'] for k,t in tasks.items()},
                fixture_side_effect_count=1 if name=='uncertain-fixture-effect' else None,
                sqlite=str(root/'state.sqlite'),target_executed=False,remote_services_used=False))
        finally:store.close()
    report=dict(schema='rea.durable-recovery-probe/1',scenarios=scenarios,all_checks_passed=True,
                limits=['No real OS reboot, host OOM, remote lab crash or live LLM/native analysis recovery tested.',
                        'Side effect fixture is a temporary local file, not a real VM/install operation.'])
    (a.work/'report.json').write_text(json.dumps(report,indent=2))
    print(json.dumps(report,indent=2))


if __name__=='__main__':main()
