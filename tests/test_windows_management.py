"""Platform-neutral management policy and controller admission regression tests."""
from copy import deepcopy
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_lab_management_manager import PLAN, ManagementWorkflow, plan_preparation
from rea_lab_management_policy import (
    BACKEND, DELEGATED, PROVISIONER, QUERY, SCOPE, SERVICE_MASK, SUPPORTED,
    admit, capabilities, parameters, request_for, validate_grant, validate_receipt,
)
from rea_lab_service_broker_policy import CREATE, DELETE, INSPECT, START, STOP, FIXTURE, FIXTURE_EXE
from rea_lab_store import LabStore
from rea_operations import Invocation, fingerprint
from rea_run_coordinator import code_identity
from rea_task_store import RecoveryRequired

MACHINE = '1'*32
PAIR = 'REA-Test-' + 'a'*32
DELEGATE = 'REA-Test-' + 'b'*32
ROOT = r'C:\ProgramData\REA-Lab-' + 'c'*32
FILES = {'runtime\\'+FIXTURE_EXE:'d'*64, 'runtime\\app\\'+FIXTURE:'e'*64}


def recipe(ident):
    return dict(schema='rea.lab-management-package/1', id=ident, version='1.0.1',
                source='operator-reviewed-local-runtime', backend=BACKEND,
                runtime_sha256=fingerprint(FILES), rollback='owned_service_quarantine')


class ManagementTests(unittest.TestCase):
    def setUp(self):
        self.recipe = recipe('tool-a')
        self.second = recipe('tool-b')
        self.grant = dict(schema='rea.lab-management-grant/1', id='3'*32, version=4,
            principal='operator', isolation='research_lab', rollback='owned_reversible',
            not_before=100, expires=200,
            budget=dict(max_staged_bytes=1024, min_free_bytes=4096, max_seconds=25),
            machines={MACHINE:dict(categories=list(SUPPORTED), catalog={
                pkg['id']:fingerprint(pkg) for pkg in (self.recipe,self.second)},service_prefix='REA-Test-'+'a'*8)})
        self.request = self.make()

    def make(self, **overrides):
        args = dict(machine=MACHINE,pair=PAIR,root=ROOT,files=FILES,grant=self.grant,
                    recipe=self.recipe,delegated_pair=DELEGATE)
        return request_for(**dict(args, **overrides))

    def test_multi_catalog_grant_and_generation(self):
        other = self.make(pair=PAIR[:-1]+'b', recipe=self.second)
        self.assertEqual(parameters(self.request)['grant_sha256'],parameters(other)['grant_sha256'])
        self.assertNotEqual(fingerprint(self.request),fingerprint(other))
        self.assertNotEqual(self.request['catalog']['service_name'],other['catalog']['service_name'])
        self.assertNotEqual(parameters(self.request)['generation'],parameters(other)['generation'])

    def test_wrong_machine_namespace_and_package(self):
        for args in (dict(machine='0'*32),dict(pair='REA-Test-'+'c'*32),
                     dict(recipe=dict(self.recipe,version='1.0.2')),dict(delegated_pair=PAIR)):
            with self.subTest(args=args),self.assertRaises(PermissionError):
                self.make(**args)

    def test_invalid_grant_budget_category_and_lifetime(self):
        for field,value in (('isolation','disposable'),('rollback','irreversible'),('expires',100),
                            ('budget',dict(max_seconds=999)),('version',False)):
            with self.subTest(field=field),self.assertRaises(ValueError):
                validate_grant(dict(self.grant,**{field:value}))
        removed=deepcopy(self.grant)
        removed['machines'][MACHINE]['categories'].remove('tool.health')
        with self.assertRaises(PermissionError):
            self.make(grant=removed)

    def test_native_roles_and_windows_masks(self):
        params=parameters(self.request)
        for role,allowed,denied in ((PROVISIONER,(CREATE,INSPECT,DELETE),(QUERY,START,STOP)),
                                     (DELEGATED,(QUERY,START,STOP),(CREATE,INSPECT,DELETE))):
            for op in allowed:
                admit(self.request,role,op,op,params,now=150)
            for op in denied:
                with self.assertRaises(PermissionError):
                    admit(self.request,role,op,op,params,now=150)
        self.assertEqual(SERVICE_MASK,0x20035)
        self.assertEqual(SERVICE_MASK & (2|0x10000|0x40000|0x80000),0)
        for op in ('registry.write','driver.install','installer.run','configuration.write'):
            self.assertIsNone(capabilities(DELEGATED)['backends'][op])

    def test_stale_grant_generation_expiration_and_task(self):
        params=parameters(self.request)
        for case in ((START,dict(params,generation='0'*32),150),(START,dict(params,grant_sha256='0'*64),150),
                     (START,params,200),(START,params,99),(START+'/1',params,150)):
            with self.assertRaises(PermissionError):
                admit(self.request,DELEGATED,START,case[0],case[1],now=case[2])

    def test_plan_requires_scoped_absence_and_current_grant(self):
        from unittest.mock import patch
        with patch('rea_lab_management_policy.time.time', return_value=150):
            value = plan_preparation(self.request,'tool-a',dict(state='unavailable',scm={'winerror':1060},evidence_ref=9))
            self.assertEqual(value['discovery_ref'],9)
            self.assertEqual(value['steps'],[CREATE,QUERY,START])
            with self.assertRaises(PermissionError):
                plan_preparation(self.request,'tool-b',{})
            with self.assertRaises(RecoveryRequired):
                plan_preparation(self.request,'tool-a',dict(state='inspected',scm={'winerror':0}))

    def test_workflow_authorizes_the_local_plan_without_activating_provisioner(self):
        from types import SimpleNamespace
        caps = dict(machine_id=MACHINE, providers=dict(request=self.request, input_scope=SCOPE,
            request_sha256=fingerprint(self.request), management=capabilities(DELEGATED)),
            operations={op:{} for op in (QUERY, START, STOP)},
            execution=dict(code_identity=code_identity(), service=dict(sid=self.request['catalog']['manager_sid'])))
        def activate():
            self.fail('Planning must not activate the privileged provisioner')
        workflow = ManagementWorkflow(SimpleNamespace(capabilities=caps), activate, {})
        invocation = Invocation(PLAN, parameters(self.request), machine=MACHINE)
        self.assertTrue(workflow.authority.permits(invocation, workflow.registry.resolve(invocation)))

    def test_receipt_requires_real_health_provenance_and_correct_token(self):
        sid=self.request['catalog']['manager_sid']
        service=dict(name=self.request['catalog']['manager_name'],sid=sid,role='executor',session_id=0)
        execution=dict(service=service,code_identity='a',configuration_sha256='b')
        caps=dict(execution=execution,providers=dict(management=capabilities(DELEGATED),request=self.request))
        digest=fingerprint(self.request)
        doc=dict(operation=START,task_id=START,run_id='run',operation_id='op',machine_id=MACHINE,
                 target_sha256=digest,parameters=parameters(self.request))
        receipt=dict(execution=execution,worker_id='worker',worker_session='session')
        def body(**override):
            value=dict(schema='rea.windows-management-state/1', input_scope=SCOPE, service=service,
                service_name=self.request['catalog']['service_name'],service_sid=self.request['catalog']['sid'],
                generation=self.request['catalog']['generation'],management_profile=DELEGATED,recipe=self.recipe,
                package_sha256=self.recipe['runtime_sha256'],state='ready',ready=True,evidence_level='operation_verified',
                tool_version=self.recipe['version'],process=dict(sid=self.request['catalog']['sid'],session_id=0),
                provenance=dict(target_sha256=digest,machine_id=MACHINE,worker_id='worker',
                    grant_sha256=parameters(self.request)['grant_sha256'],
                    operation_identity=dict(run='run',task=START,operation_id='op',worker_session='session')))
            value.update(override)
            return dict(result=dict(value,evidence_ref=1),observations=[dict(id=1,payload=value)])
        validate_receipt(caps,doc,receipt,body())
        for change in (dict(evidence_level='metadata_observed'),dict(tool_version='9.0.0'),
                       dict(service=dict(service,sid='S-1-5-18')),dict(provenance={})):
            with self.subTest(change=change), self.assertRaises(RecoveryRequired):
                validate_receipt(caps,doc,receipt,body(**change))

    def test_machine_seed_shared_across_workers_is_immutable(self):
        with tempfile.TemporaryDirectory() as directory:
            first, second = Path(directory)/'first',Path(directory)/'second'
            a, b = LabStore(first,machine_id=MACHINE),LabStore(second,machine_id=MACHINE)
            try:
                self.assertEqual(a.machine_id,b.machine_id)
                self.assertNotEqual(a.worker_id,b.worker_id)
            finally:
                a.close()
                b.close()
            with self.assertRaises(PermissionError):
                LabStore(first,machine_id='2'*32)
            a = LabStore(first)
            self.assertEqual(a.machine_id,MACHINE)
            a.close()


if __name__=='__main__':
    unittest.main()
