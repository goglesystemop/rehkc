"""Policy/state-machine contracts with simulated providers; NOT real VM execution.

Real read-only inventory and refusal reports are generated separately.
"""
import copy
from dataclasses import replace
import hashlib
import io
import json
import os
import fcntl
from pathlib import Path
import ssl
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_orchestrator import MasterOrchestrator,Context,EvidenceStore,Task
from rea_sandbox import SandboxManager,SandboxProfile
from rea_sandbox_providers import (SandboxRefused,VMwareProvider,ProxmoxProvider,
    vmware_isolation,proxmox_isolation,vmx_values,proxmox_token_from_environment,fingerprint)
from rea_trace import VERSION,CATEGORIES,validate_trace,ArtifactStore
from rea_llm_orchestration import decision_schema,LlmAnalysis
from rea_model_adapter import validate
from rea_agent_tools import AgentTools,validate_action


def trace(job):
    return {'version':VERSION,'job_id':job.id,'target_sha256':job.target_sha256,'guest_os':job.guest_os,
        'collector':job.collector_id,
        'coverage':{k:{'status':'collected' if k in ('process','termination') else 'unavailable',
            'reason':'Simulated contract fixture; not a guest observation'} for k in CATEGORIES},
        'events':[{'id':'e1','time_ns':0,'pid':7,'kind':'process','data':{'parent_pid':1}},
                  {'id':'e2','time_ns':10,'pid':7,'kind':'termination','data':{'exit_code':0}}]}


class SimulatedProvider:
    name='test-provider'
    def __init__(self):
        self.allowed=frozenset(['test-vm']);self.uncertain=set();self.calls=[]
        self.state={'provider':self.name,'vm':'test-vm','state':'stopped','config_fingerprint':'config',
                    'isolation':{'verified':True,'reasons':[]},'snapshots':{'clean':'snapshot'}}
        self.fail_stop=False;self.drift_on_start=False
    def inspect(self,vm,check):check();return copy.deepcopy(self.state)
    def restore(self,vm,snapshot,check):check();self.calls.append('restore');self.state['state']='stopped'
    def start(self,vm,check):
        check();self.calls.append('start');self.state['state']='running'
        if self.drift_on_start:self.state['isolation']={'verified':False,'reasons':['NIC enabled']}
    def stop(self,vm,check):
        check();self.calls.append('stop')
        if self.fail_stop:raise RuntimeError('Simulated power-off failure')
        self.state['state']='stopped'


class SimulatedChannel:
    collector_id='contract-test-only'
    def __init__(self):self.calls=[];self.wrong_network=False;self.wrong_receipt=False;self.on_capture=None
    def attest(self,job,check):
        check();self.calls.append('attest')
        return {'job_id':job.id,'vm':job.vm,'collector_id':self.collector_id,
                'external_interfaces':['eth0'] if self.wrong_network else []}
    def stage(self,job,data,check):
        check();self.calls.append('stage')
        return {'job_id':job.id,'sha256':'bad' if self.wrong_receipt else hashlib.sha256(data).hexdigest(),'bytes':len(data)}
    def capture(self,job,check):
        check();self.calls.append('capture')
        if self.on_capture:self.on_capture(job,check)
        return {'trace':trace(job),'artifacts':[io.BytesIO(b'contract binary evidence')]}


class SandboxTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        self.target=self.root/'known.elf';self.target.write_bytes(b'\x7fELF'+b'known-source contract fixture')
        self.store=EvidenceStore(self.root/'evidence.sqlite');self.master=MasterOrchestrator(self.target,self.store)
        self.ctx=Context(self.master,'analysis');self.provider=SimulatedProvider();self.channel=SimulatedChannel()
        self.profile=SandboxProfile('test','test-provider','test-vm','clean','snapshot','config','linux','trusted-build',True)
        self.manager=self.make_manager()
    def tearDown(self):self.store.close();self.temp.cleanup()
    def make_manager(self,**changes):
        fields={'providers':{'test-provider':self.provider},'profiles':[self.profile],
                'channels':{'test':self.channel},'artifact_root':self.root/'artifacts',
                'known_samples':[(self.master.digest,'a'*64)],'baseline_receipts':['trusted-build']}
        fields.update(changes);return SandboxManager(**fields)

    def test_contract_lifecycle_persists_trace_and_restores(self):
        result=self.manager.run(self.ctx,'test')
        self.assertEqual(self.provider.calls,['restore','start','stop','restore'])
        self.assertEqual(self.provider.state['state'],'stopped')
        self.assertEqual(self.channel.calls,['attest','stage','capture'])
        self.assertFalse(result['summary']['semantic_equivalence_verified'])
        self.assertTrue(self.manager.artifacts.verify(result['trace']))
        self.assertTrue(self.store.read(self.master.run_id,self.master.digest,'dynamic_observation'))

    def test_dirty_lease_is_durable_before_guest_capture(self):
        def check_marker(job,check):
            markers=list((self.root/'artifacts').glob('quarantine-*'))
            self.assertEqual(len(markers),1)
            self.assertEqual(json.loads(markers[0].read_text())['status'],'active-or-unclean')
        self.channel.on_capture=check_marker
        self.manager.run(self.ctx,'test')
        self.assertFalse(list((self.root/'artifacts').glob('quarantine-*')))

    def test_unapproved_sample_never_mutates_vm(self):
        m=self.make_manager(known_samples=[])
        with self.assertRaises(SandboxRefused):m.run(self.ctx,'test')
        self.assertEqual(self.provider.calls,[]);self.assertEqual(self.channel.calls,[])

    def test_existing_vm_not_disposable_refused(self):
        m=self.make_manager(profiles=[replace(self.profile,disposable=False)])
        with self.assertRaises(SandboxRefused):m.run(self.ctx,'test')
        self.assertEqual(self.provider.calls,[])

    def test_missing_provider_allowlist_refused(self):
        self.provider.allowed=frozenset()
        with self.assertRaises(SandboxRefused):self.manager.run(self.ctx,'test')
        self.assertEqual(self.provider.calls,[])

    def test_baseline_receipt_snapshot_and_config_are_independent_gates(self):
        for field,value in [('baseline_receipt','unknown'),('snapshot_fingerprint','wrong'),('config_fingerprint','wrong')]:
            m=self.make_manager(profiles=[replace(self.profile,**{field:value})])
            with self.assertRaises(SandboxRefused):m.run(self.ctx,'test')
        self.assertEqual(self.provider.calls,[])

    def test_unsafe_network_refused_before_restore(self):
        self.provider.state['isolation']={'verified':False,'reasons':['NAT connected']}
        with self.assertRaises(SandboxRefused):self.manager.run(self.ctx,'test')
        self.assertEqual(self.provider.calls,[])

    def test_no_channel_refused_before_mutation(self):
        m=self.make_manager(channels={})
        with self.assertRaises(SandboxRefused):m.run(self.ctx,'test')
        self.assertEqual(self.provider.calls,[])

    def test_running_vm_is_left_untouched(self):
        self.provider.state['state']='running'
        with self.assertRaises(SandboxRefused):self.manager.run(self.ctx,'test')
        self.assertEqual(self.provider.calls,[])

    def test_postboot_drift_prevents_transfer(self):
        self.provider.drift_on_start=True
        with self.assertRaises(SandboxRefused):self.manager.run(self.ctx,'test')
        self.assertEqual(self.channel.calls,[]);self.assertIn('stop',self.provider.calls)
        self.assertTrue(list((self.root/'artifacts').glob('quarantine-*')))

    def test_guest_network_attestation_prevents_transfer(self):
        self.channel.wrong_network=True
        with self.assertRaises(SandboxRefused):self.manager.run(self.ctx,'test')
        self.assertEqual(self.channel.calls,['attest'])
        self.assertEqual(self.provider.calls[-2:],['stop','restore'])

    def test_mismatched_transfer_never_captures(self):
        self.channel.wrong_receipt=True
        with self.assertRaises(SandboxRefused):self.manager.run(self.ctx,'test')
        self.assertNotIn('capture',self.channel.calls)
        self.assertEqual(self.provider.state['state'],'stopped')

    def test_cancelled_capture_still_stops_and_restores(self):
        def cancel(job,check):self.master.stop.set();check()
        self.channel.on_capture=cancel
        with self.assertRaises(Exception):self.manager.run(self.ctx,'test')
        self.assertEqual(self.provider.calls[-2:],['stop','restore'])
        self.assertTrue(self.store.read(self.master.run_id,self.master.digest,'sandbox_cleanup')[-1]['payload']['restored'])

    def test_cleanup_failure_quarantines_and_blocks_next_run(self):
        self.provider.fail_stop=True
        with self.assertRaises(SandboxRefused):self.manager.run(self.ctx,'test')
        self.assertTrue(list((self.root/'artifacts').glob('quarantine-*')))
        calls=self.provider.calls[:]
        with self.assertRaises(SandboxRefused):self.manager.run(self.ctx,'test')
        self.assertEqual(self.provider.calls,calls)

    def test_unknown_control_completion_quarantined_even_after_poweroff(self):
        def unknown(job,check):self.provider.uncertain.add('test-vm');raise TimeoutError('unknown control completion')
        self.channel.on_capture=unknown
        with self.assertRaises(SandboxRefused):self.manager.run(self.ctx,'test')
        self.assertTrue(list((self.root/'artifacts').glob('quarantine-*')))

    def test_evidence_failure_does_not_skip_cleanup(self):
        original=self.master.record
        def limited(agent,kind,payload,parents=()):
            if kind=='dynamic_observation':raise ValueError('Simulated DB budget failure')
            return original(agent,kind,payload,parents)
        with patch.object(self.master,'record',side_effect=limited):
            with self.assertRaises(SandboxRefused):self.manager.run(self.ctx,'test')
        self.assertEqual(self.provider.calls[-2:],['stop','restore']);self.assertFalse(self.manager.active)

    def test_invalid_trace_identity_rejected_and_vm_cleaned(self):
        original=self.channel.capture
        def wrong(job,check):
            result=original(job,check);result['trace']['job_id']='another-run';return result
        self.channel.capture=wrong
        with self.assertRaises(ValueError):self.manager.run(self.ctx,'test')
        self.assertEqual(self.provider.calls[-2:],['stop','restore'])

    def test_guest_labels_never_become_host_paths(self):
        store=ArtifactStore(self.root/'objects',per_object=100,total=200)
        ref=store.put(io.BytesIO(b'../../outside;$(id)'))
        self.assertEqual(len(ref['sha256']),64)
        with self.assertRaises(ValueError):store.verify({'sha256':'../../outside','bytes':0})
        self.assertFalse((self.root/'outside').exists())

    def test_artifact_limits_and_corruption(self):
        store=ArtifactStore(self.root/'objects',per_object=10,total=20)
        with self.assertRaises(ValueError):store.put(io.BytesIO(b'x'*11))
        self.assertFalse(list(store.root.glob('incoming-*')))
        ref=store.put(io.BytesIO(b'valid'));(store.root/ref['sha256']).write_bytes(b'wrong')
        with self.assertRaises(ValueError):store.verify(ref)

    def test_trace_order_coverage_and_version(self):
        from rea_sandbox import CaptureJob
        job=CaptureJob('job','run',self.master.digest,'linux','vm','collector');base=trace(job)
        for mutate in [lambda d:d.update(version='rea.trace/99'),lambda d:d['events'][0].update(time_ns=-1),
                       lambda d:d['events'][1].update(id='e1'),lambda d:d['coverage'].pop('registry'),
                       lambda d:d['events'][0].update(kind='registry')]:
            d=copy.deepcopy(base);mutate(d)
            with self.assertRaises(ValueError):validate_trace(d,job_id=job.id,target_sha256=job.target_sha256,guest_os='linux')

    def test_llm_schema_default_static_and_profile_bound_optin(self):
        action={'operation':'sandbox_capture','profile':'test'}
        base={'rationale':'inspect','evidence_refs':[1],'hypotheses':[],'assessment':'insufficient','actions':[action]}
        with self.assertRaises(ValueError):validate(base,decision_schema())
        validate(base,decision_schema(['test']))
        with self.assertRaises(ValueError):validate(base,decision_schema(['other']))
        with self.assertRaises(ValueError):validate_action({'operation':'sandbox_capture','profile':'../host'})
        with self.assertRaises(ValueError):validate_action({'operation':'sandbox_capture','profile':'test','command':'sh'})

    def test_agent_execution_routes_through_manager(self):
        tools=AgentTools('unused',sandbox_manager=self.manager)
        try:
            self.ctx.decision_evidence=self.ctx.publish('agent_decision',{'fixture':'unit contract only'})
            tools.execute(self.ctx,{'operation':'sandbox_capture','profile':'test'})
            request=self.store.read(self.master.run_id,self.master.digest,'sandbox_request')[0]
            self.assertIn(self.ctx.decision_evidence,request['parents'])
        finally:tools.close()

    def test_capture_summary_visible_to_critic(self):
        self.manager.run(self.ctx,'test')
        loop=LlmAnalysis(self.master,None,None,'compare evidence')
        self.assertTrue(any(e['kind']=='dynamic_observation' for e in loop.snapshot()))

    def test_provider_mutation_defaults_refuse(self):
        path=self.root/'machine.vmx';path.write_text('guestOS = "linux"\n')
        vmware=VMwareProvider()
        with patch.object(vmware,'_command') as command:
            with self.assertRaises(SandboxRefused):vmware.start(str(path),lambda:None)
            command.assert_not_called()
        pve=ProxmoxProvider('https://pve.test:8006','PVEAPIToken=unit@pve!test=never-real')
        self.assertEqual(pve.tls.verify_mode,ssl.CERT_REQUIRED)
        with patch.object(pve,'_request') as request:
            with self.assertRaises(SandboxRefused):pve.start('node/100',lambda:None)
            request.assert_not_called()

    def test_vmware_missing_defaults_and_devices_fail_closed(self):
        values={'isolation.tools.'+k+'.disable':'TRUE' for k in ('copy','paste','dnd','hgfs')}
        values.update({'sharedfolder.maxnum':'0',**{k+'.present':'FALSE' for k in ('usb','ehci','usb_xhci','vmci0')}})
        self.assertTrue(vmware_isolation(values)['verified'])
        for key,value in [('ethernet0.connectiontype','nat'),('usb.present','TRUE'),('sharedfolder0.hostpath','/host'),('pcipassthru0.present','TRUE')]:
            changed=dict(values);changed[key]=value;self.assertFalse(vmware_isolation(changed)['verified'])
        with self.assertRaises(SandboxRefused):
            p=self.root/'duplicate.vmx';p.write_text('usb.present = "FALSE"\nUSB.present = "TRUE"\n');vmx_values(p)

    def test_proxmox_rejects_nic_even_link_down(self):
        self.assertTrue(proxmox_isolation({'vga':'std'})['verified'])
        for extra in ({'net0':'virtio,link_down=1'},{'virtiofs0':'dirid=host'},{'vga':'qxl'}, {'args':'-net user'}, {'serial0':'socket'}):
            values={'vga':'std',**extra};self.assertFalse(proxmox_isolation(values)['verified'])

    def test_secret_file_is_private_and_never_echoed(self):
        secret=self.root/'api.secret';secret.write_text('PVEAPIToken=test@pve!test=unit-only\n');secret.chmod(0o600)
        with patch.dict(os.environ,{'REHKC_PROXMOX_TOKEN_FILE':str(secret)},clear=True):
            self.assertEqual(proxmox_token_from_environment(),'PVEAPIToken=test@pve!test=unit-only')
            secret.chmod(0o644)
            with self.assertRaises(ValueError):proxmox_token_from_environment()
        link=self.root/'secret-link';link.symlink_to(secret)
        with patch.dict(os.environ,{'REHKC_PROXMOX_TOKEN_FILE':str(link)},clear=True):
            with self.assertRaises(OSError):proxmox_token_from_environment()
        with patch.dict(os.environ,{'REHKC_PROXMOX_TOKEN_FILE':str(secret),'REHKC_PROXMOX_TOKEN':'also-set'},clear=True):
            with self.assertRaises(ValueError):proxmox_token_from_environment()

    def test_missing_api_credential_causes_no_network(self):
        with patch.dict(os.environ,{},clear=True),patch('http.client.HTTPSConnection') as connection:
            with self.assertRaises(SandboxRefused):ProxmoxProvider.from_environment('https://192.168.1.171:8006')
            connection.assert_not_called()

    def test_inspection_identity_must_match_profile(self):
        self.provider.state['vm']='another-vm'
        with self.assertRaises(SandboxRefused):self.manager.run(self.ctx,'test')
        self.assertEqual(self.provider.calls,[])

    def test_vm_lease_conflict_refuses_without_mutation(self):
        key=fingerprint({'provider':self.profile.provider,'vm':self.profile.vm})
        fd=os.open(self.root/'artifacts'/('lease-'+key),os.O_CREAT|os.O_RDWR,0o600)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises(SandboxRefused):self.manager.run(self.ctx,'test')
            self.assertEqual(self.provider.calls,[])
        finally:os.close(fd)

    def test_provider_task_receipt_waits_for_success(self):
        pve=ProxmoxProvider('https://pve.test:8006','PVEAPIToken=unit@pve!test=never-real',disposable_vms=['node/100'])
        with patch.object(pve,'_request',side_effect=['UPID:unit-task',{'status':'stopped','exitstatus':'OK'}]) as request:
            pve.start('node/100',lambda:None)
        self.assertEqual(request.call_count,2);self.assertNotIn('node/100',pve.uncertain)


if __name__=='__main__':unittest.main()
