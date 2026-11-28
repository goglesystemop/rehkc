"""Real VMware inspection and refusal; no VM mutation or target execution."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_sandbox import SandboxManager,SandboxProfile
from rea_sandbox_providers import VMwareProvider
from rea_orchestrator import MasterOrchestrator,EvidenceStore,Task


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--vmware',type=Path,required=True);p.add_argument('--work',type=Path,required=True)
    a=p.parse_args();a.work.mkdir(parents=True,exist_ok=False,mode=0o700)
    provider=VMwareProvider();before=a.vmware.read_bytes();running=provider.inventory()
    inspected=provider.inspect(str(a.vmware))
    source=Path(__file__).parent/'fixtures/orchestration_sample.c';target=a.work/'known.elf'
    subprocess.run(['cc','-g','-O0','-o',str(target),str(source)],check=True)
    store=EvidenceStore(a.work/'evidence.sqlite')
    try:
        master=MasterOrchestrator(target,store)
        profile=SandboxProfile('existing-audit-only','vmware',str(a.vmware.resolve()),'unapproved',
            'unattested',inspected['config_fingerprint'],'windows','none',False)
        manager=SandboxManager({'vmware':provider},[profile],{},a.work/'artifacts',
            known_samples=[(master.digest,hashlib.sha256(source.read_bytes()).hexdigest())])
        result=master.run([Task('guarded-sandbox-request',lambda ctx:manager.run(ctx,profile.name),resource='sandbox/audit')])
        assert result['status']=='partial'
        assert not any(e['kind']=='dynamic_observation' for e in result['evidence'])
        assert any(e['kind']=='sandbox_failure' and 'not an operator-owned disposable' in e['payload']['reason'] for e in result['evidence'])
        report={'inspection':inspected,'guarded_request':result,
                'vmx_unchanged':before==a.vmware.read_bytes(),'running_inventory_unchanged':running==provider.inventory(),
                'target_executed':False,'vm_mutation_attempted':False,'llm_called':False}
        assert report['vmx_unchanged'] and report['running_inventory_unchanged']
        (a.work/'report.json').write_text(json.dumps(report,indent=2));print('Real VMware read-only refusal and preserved VM configuration: PASS')
    finally:store.close()


if __name__=='__main__':main()
