"""Portable/remote admission and evidence contracts without a Windows guest."""
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
import io
import json
import signal
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch
import zipfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))

from rea_lab_portable_manager import plan
from rea_lab_portable_policy import (
    CATEGORIES, CHUNK, MANALYZE, ANALYSIS, STAGE, admit, members, parameters, request_for, verified_archive,
)
from rea_lab_remote_management import RemoteProvisioner, document, permits_call, verify_document
from rea_lab_service_broker_policy import CREATE
from rea_lab_ssh_transport import SshLabTransport
from rea_operations import fingerprint
from rea_task_store import RecoveryRequired
from rea_agent_tools import validate_action
from windows_w4d_ssh_cut_live import cut_submit

MACHINE='1'*32
TARGET='2'*64
WORKER='3'*32
MANIFEST='4'*64
RUN='5'*32


class PortableTest(unittest.TestCase):
    def setUp(self):
        self.grant=dict(schema='rea.lab-management-grant/1',id='6'*32,version=1,principal='operator',
            machines={MACHINE:dict(categories=list(CATEGORIES),service_prefix='REA-Test-'+'a'*8,
                                   catalog={'manalyze':fingerprint(MANALYZE)})},
            isolation='research_lab',rollback='owned_reversible',not_before=100,expires=500,
            budget=dict(max_staged_bytes=128*1024**2,min_free_bytes=1,max_seconds=90))
        self.request=request_for(MACHINE,self.grant,'manalyze',TARGET)

    def test_wrong_machine_source_or_budget_fails(self):
        for machine,grant in (
                ('0'*32,self.grant),
                (MACHINE,dict(self.grant,budget=dict(self.grant['budget'],max_staged_bytes=4096)))):
            with self.assertRaises(PermissionError):
                request_for(machine,grant,'manalyze',TARGET)
        changed=deepcopy(self.grant)
        changed['machines'][MACHINE]['catalog']['manalyze']='a'*64
        with self.assertRaises(PermissionError):
            request_for(MACHINE,changed,'manalyze',TARGET)

    def test_wrong_chunk_partial_and_stale_grant_fail(self):
        for raw in (b'partial',b'\0'*CHUNK):
            with self.assertRaisesRegex(ValueError,'SHA256'):
                admit(self.request,STAGE,STAGE+'/0',parameters(self.request,0,raw),now=200)
        with self.assertRaises(PermissionError):
            admit(self.request,STAGE,STAGE+'/0',parameters(self.request,0,b''),now=500)
        with self.assertRaises(ValueError):
            verified_archive(MANALYZE,b'wrong release')

    def test_zip_rejects_escape_and_case_collisions(self):
        for extra in (('../x.exe',),('C:/x',),('MANALYZE.EXE',),('CON.txt',),('foo', 'foo/bar')):
            stream=io.BytesIO()
            with zipfile.ZipFile(stream,'w') as out:
                for name in ('manalyze.exe',*extra):
                    out.writestr(MANALYZE['prefix']+name,b'test')
            with zipfile.ZipFile(stream) as archive,self.assertRaises(ValueError):
                members(archive,MANALYZE)

    def test_plan_requires_scoped_current_absence(self):
        snapshot=dict(section='tools',machine_id=MACHINE,received_utc=180,
                      data={'items':[{'id':'manalyze','state':'unavailable'}]})
        self.assertEqual(plan(self.request,'manalyze',snapshot,now=200)['state'],'approved')
        for bad in (dict(snapshot,machine_id='0'*32),dict(snapshot,received_utc=-900),
                    dict(snapshot,data={'items':[{'id':'manalyze','state':'metadata_observed'}]})):
            with self.assertRaises(RecoveryRequired):
                plan(self.request,'manalyze',bad,now=200)

    def test_model_receives_only_argument_free_static_action(self):
        validate_action({'operation':ANALYSIS.removeprefix('analysis.')})
        for action in ({'operation':ANALYSIS.removeprefix('analysis.'),'arguments':['--plugins=virustotal']},
                       {'operation':STAGE,'chunk_b64':'AA=='}):
            with self.assertRaises(ValueError):
                validate_action(action)


class ActivationTest(unittest.TestCase):
    def setUp(self):
        self.profile=dict(expected_machine_id=MACHINE,expected_worker_id=WORKER,expected_worker_manifest=MANIFEST)
        self.params=dict(generation='a'*32,grant_sha256='b'*64)
        self.doc=document(self.profile,RUN,CREATE,CREATE,TARGET,self.params)
        self.record=dict(phase='active',document=self.doc)

    def test_activation_identity_is_target_bound(self):
        request={'machine_id':MACHINE}
        valid=document(self.profile,RUN,CREATE,CREATE,fingerprint(request),self.params)
        verify_document(valid,request,WORKER)
        for key,value in (('worker_id','0'*32),('operation_id','0'*64),('machine_id','0'*32),('target_sha256','0'*64)):
            with self.assertRaises(PermissionError):
                verify_document(dict(valid,**{key:value}),request,WORKER)

    def test_activation_only_permits_exact_durable_submit(self):
        fields=('run_id','task_id','operation','operation_id','target_sha256','parameters','machine_id')
        wire=dict({k:self.doc[k] for k in fields},manifest_sha256=MANIFEST)
        args=dict(run=RUN,holder='0'*64,fence=1,document=wire)
        permits_call(self.record,dict(method='submit',arguments=args))
        for changed in (dict(args,document=dict(wire,operation='command')),dict(args,run='0'*32)):
            with self.assertRaises(PermissionError):
                permits_call(self.record,dict(method='submit',arguments=changed))
        with self.assertRaises(PermissionError):
            permits_call(dict(self.record,document=dict(self.doc,mode='recover')),dict(method='submit',arguments=args))
        with self.assertRaises(PermissionError):
            permits_call(dict(self.record,phase='closed'),dict(method='submit',arguments=args))

    def test_invalid_scm_closure_is_persisted_as_unknown(self):
        transport=SshLabTransport.__new__(SshLabTransport)
        transport.profile=self.profile
        stopped=dict(state=1,pid=0)
        running=dict(state=4,pid=10)
        reply=dict(activation_id=fingerprint(self.doc),machine_id=MACHINE,
                   operation_id=self.doc['operation_id'],phase='active',
                   stopped=False,scm=dict(control=running,executor=running))
        transport._run=Mock(side_effect=[
            reply, dict(reply,phase='closed',stopped=True,scm=dict(control=running,executor=stopped))])
        provisioner=RemoteProvisioner.__new__(RemoteProvisioner)
        provisioner.profile=self.profile
        provisioner.transport=transport
        provisioner.events=[]
        master=SimpleNamespace(run_id=RUN,digest=TARGET,record=Mock())
        invocation=SimpleNamespace(operation=CREATE,parameters=self.params,evidence_refs=[])
        with patch('rea_lab_client.LabTools'),self.assertRaisesRegex(RecoveryRequired,'closure unconfirmed'):
            with provisioner.for_operation(master,CREATE,invocation,False):
                pass
        self.assertEqual(master.record.call_args.args[1],'provisioner_closure')
        self.assertEqual(master.record.call_args.args[2]['state'],'unknown')

    def test_malformed_ssh_reply_is_an_unconfirmed_outcome(self):
        transport=SshLabTransport.__new__(SshLabTransport)
        transport.registry={'transport':dict(mode='endpoint',port=22,user='operator',host='lab.invalid')}
        transport.observer=Mock()
        transport.observer._pin.return_value=('ssh-ed25519','pin')
        transport.profile=dict(root=r'C:\ProgramData\rea-lab-'+'0'*32, manifest_sha256=MANIFEST,
                               relay_sha256=MANIFEST,client_profile_sha256=MANIFEST)
        for raw in (b'{invalid', b'[]'):
            with patch('rea_lab_ssh_transport.bounded_process',return_value=(0,raw,b'')):
                with self.assertRaisesRegex(RecoveryRequired,'Invalid SSH relay reply'):
                    transport._run({},10)

    def test_ssh_cut_records_only_a_running_native_witness(self):
        scope=dict(run=RUN,holder='0'*64,fence=1)
        native=dict(operation_id='7'*64)
        launch=subprocess.Popen
        for state in ('running','completed'):
            with self.subTest(state=state):
                witness=dict(scope_sha=native['operation_id'],status=dict(state=state),scm_call='CreateServiceW')
                fixture=('import sys,time; sys.stdin.buffer.readline(); '
                         f'print({json.dumps(witness)!r},flush=True); time.sleep(30)')
                transport=SshLabTransport.__new__(SshLabTransport)
                transport.registry={'transport':dict(mode='endpoint',port=22,user='operator',host='lab.invalid')}
                transport.observer=Mock()
                transport.observer._pin.return_value=('ssh-ed25519','pin')
                transport.profile=dict(root=r'C:\ProgramData\rea-lab-'+'0'*32,manifest_sha256=MANIFEST,
                                       relay_sha256=MANIFEST,client_profile_sha256=MANIFEST)
                lab=SimpleNamespace(bound=scope, _call=lambda method, **args: transport._run(
                    dict(method=method,arguments=dict(scope,**args)),5))
                proof={}
                expected=RecoveryRequired if state=='running' else AssertionError
                with patch.object(subprocess,'Popen',side_effect=lambda *args,**kwargs: launch(
                    [sys.executable,'-B','-c',fixture],**kwargs)), self.assertRaises(expected):
                    cut_submit(lab,native,proof)
                if state=='running':
                    self.assertEqual(proof['local_ssh_exit'],-signal.SIGKILL)
                    self.assertFalse(proof['reply_received'])
                else:
                    self.assertEqual(proof,{})


if __name__=='__main__':
    unittest.main()
