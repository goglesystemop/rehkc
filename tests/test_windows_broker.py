"""Platform-neutral broker grant/namespace tests. Live SCM proofs are separate."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_lab_broker_manager import assess_service_preparation
from rea_lab_service_broker_policy import CREATE, INSPECT, OPERATIONS, SCOPE, admit, delete_pending, parameters, request_for, schema
from rea_lab_service_policy import service_names
from rea_model_adapter import validate
from rea_operations import fingerprint


class BrokerContractTests(unittest.TestCase):
    def setUp(self):
        self.pair='REA-Test-'+'c'*32
        self.machine='b'*32
        self.request=request_for(self.machine,self.pair,r'C:\ProgramData\REA-Lab-'+('d'*32),{
            'runtime\\fixture-python.exe':'e'*64,
            'runtime\\app\\rea_lab_service_fixture_native.py':'f'*64},200)

    def test_single_catalog_target_and_manual_distinct_broker(self):
        self.assertEqual(self.request['catalog']['service_name'],self.pair+'-Fixture')
        self.assertEqual(service_names(self.pair,broker=True)['executor'],self.pair+'-Broker')
        with self.assertRaises(ValueError):
            service_names('REA-Lab',broker=True)
        self.assertIn('fixture-python.exe',self.request['catalog']['image_path'])
        self.assertNotEqual(fingerprint(self.request),fingerprint(self.request['catalog']['files']))

    def test_typed_scope_refuses_arbitrary_service_arguments(self):
        value=parameters(self.request)
        validate(value,schema(self.request))
        admit(self.request,CREATE,CREATE,value,now=100)
        admit(self.request,INSPECT,INSPECT+'/8',value,now=100)
        for field in ('service_name','image_path','account','command'):
            with self.subTest(field=field),self.assertRaises(ValueError):
                validate(dict(value,**{field:'forbidden'}),schema(self.request))
        for operation,task in ((CREATE,CREATE+'/2'),(INSPECT,INSPECT+'/9'),('lab.service.configure','lab.service.configure')):
            with self.assertRaises(PermissionError):
                admit(self.request,operation,task,value,now=100)

    def test_expiry_and_generation_are_immutable(self):
        for value,now in ((parameters(self.request),200),(parameters(self.request,expired=True),100),
                          (dict(parameters(self.request),generation='0'*32),100)):
            with self.assertRaises(PermissionError):
                admit(self.request,CREATE,CREATE,value,now=now)

    def test_preparation_not_runtime_health(self):
        caps=dict(machine_id=self.machine,operations={op:{} for op in OPERATIONS},
                  providers=dict(input_scope=SCOPE,request=self.request,request_sha256=fingerprint(self.request)))
        self.assertEqual(assess_service_preparation(caps,authorized=False,package_verified=True)['state'],'authorization_required')
        self.assertEqual(assess_service_preparation(caps,authorized=True,package_verified=False)['state'],'package_verification_required')
        result=assess_service_preparation(caps,authorized=True,package_verified=True)
        self.assertEqual(result['state'],'scoped_service_available')
        self.assertFalse(result['runtime_verified'])
        self.assertEqual(assess_service_preparation(dict(caps,machine_id='0'*32),authorized=True,
                                                    package_verified=True)['state'],'blocked')

    def test_delete_success_with_held_handle_is_not_absence(self):
        config=dict(start=3,binary='fixture',account='fixture')
        before=dict(config=config)
        visible=dict(state='present',config=dict(config,start=4),status=dict(state=1))
        self.assertTrue(delete_pending(before,visible))
        self.assertTrue(delete_pending(before,dict(state='marked_for_delete',winerror=1072)))
        self.assertFalse(delete_pending(before,dict(state='absent',winerror=1060)))
        self.assertFalse(delete_pending(before,dict(visible,config=dict(config,start=4,binary='foreign'))))


if __name__=='__main__':
    unittest.main()
