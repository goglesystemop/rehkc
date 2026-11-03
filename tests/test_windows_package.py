"""Platform-neutral W4-A contract tests. NTFS and SCM are exercised separately."""
import hashlib
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_lab_registry import assess_tool_preparation
from rea_lab_windows_admin import ARTIFACT, CATALOG, OPERATIONS, SCOPE, parameters, request_for, validate_submission
from rea_operations import canonical, fingerprint

MACHINE='a'*32


class PackageContractTests(unittest.TestCase):
    def test_artifact_and_request_are_distinct_pins(self):
        request=request_for(MACHINE)
        self.assertEqual(request['input_scope'],SCOPE)
        self.assertEqual(CATALOG['artifact_sha256'],hashlib.sha256(ARTIFACT).hexdigest())
        self.assertNotEqual(fingerprint(request),CATALOG['artifact_sha256'])
        self.assertNotEqual(fingerprint(request),fingerprint(request_for('b'*32)))
        self.assertEqual(fingerprint(request),hashlib.sha256(canonical(request).encode()).hexdigest())
        self.assertEqual(validate_submission(OPERATIONS[0],parameters(request,ARTIFACT)),ARTIFACT)

    def test_partial_changed_overbudget_or_malformed_artifact_refused(self):
        request=request_for(MACHINE)
        for artifact in (ARTIFACT[:-1],ARTIFACT+b' ',b'x'*4097):
            with self.subTest(size=len(artifact)), self.assertRaises(ValueError):
                validate_submission(OPERATIONS[0],parameters(request,artifact))
        with self.assertRaises(ValueError):
            validate_submission(OPERATIONS[0],dict(parameters(request),artifact_b64='@'))

    def test_preparation_requires_missing_observation_exact_catalog_and_grant(self):
        request=request_for(MACHINE)
        worker=dict(machine_id=MACHINE,providers=dict(input_scope=SCOPE,request=request,
            request_sha256=fingerprint(request)),operations={op:{} for op in OPERATIONS})
        tool=CATALOG['id']
        observation=dict(tool_id=tool,received_utc=100,state='unavailable')
        def assess(**kw):
            return assess_tool_preparation(tool,observation,ttl=20,now=105,**kw)
        self.assertEqual(assess(package_worker=worker)['preparation'],'authorization_required')
        self.assertEqual(assess(package_worker=worker,authorized=True)['preparation'],'available')
        self.assertEqual(assess(package_worker=dict(worker,machine_id='b'*32),authorized=True)['preparation'],'blocked')
        observation['state']='metadata_observed'
        self.assertFalse(assess(package_worker=worker)['runtime_verified'])
        self.assertEqual(assess(package_worker=worker)['preparation'],'blocked')

    def test_package_evidence_cannot_promote_tool_runtime_and_runtime_expires(self):
        tool=CATALOG['id']
        row=dict(tool_id=tool,received_utc=100,state='operation_verified',evidence_type='package',evidence_ref=9)
        self.assertEqual(assess_tool_preparation(tool,row,ttl=20,now=105)['status'],'unknown')
        row['evidence_type']='runtime'
        self.assertEqual(assess_tool_preparation(tool,row,ttl=20,now=105)['status'],'ready_verified')
        self.assertEqual(assess_tool_preparation(tool,row,ttl=20,now=120)['status'],'unknown')
        row['state']='blocked'
        self.assertEqual(assess_tool_preparation(tool,row,ttl=20,now=105)['status'],'blocked')


if __name__=='__main__':
    unittest.main()
