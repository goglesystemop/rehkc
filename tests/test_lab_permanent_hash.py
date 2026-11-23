"""Offline transport scope and Windows hash receipt integrity checks."""
from copy import deepcopy
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
from rea_lab_client import LabTools
from rea_lab_relay_policy import HASH_OPERATION, validate_hash_call
from rea_lab_ssh_transport import SshLabTransport
from rea_operations import canonical, fingerprint
from rea_task_store import RecoveryRequired


TARGET = 'a' * 64
MACHINE = 'b' * 32
WORKER = 'c' * 32
MANIFEST = 'd' * 64
INSTALLATION = 'e' * 64
HELPER = 'f' * 64
RUN = '1' * 32


class PermanentHashTests(unittest.TestCase):
    def setUp(self):
        self.document = dict(operation_id='2' * 64, run_id=RUN, task_id='hash',
                             target_sha256=TARGET, operation=HASH_OPERATION, parameters={},
                             machine_id=MACHINE, manifest_sha256=MANIFEST)
        service = dict(sid='fixture-service', role='executor', installation_manifest_sha256=INSTALLATION)
        execution = dict(service=service, configuration_sha256='3' * 64, code_identity='4' * 64)
        self.tool = LabTools.__new__(LabTools)
        self.tool.transport = SimpleNamespace(profile=dict(manifest_sha256=INSTALLATION, hash_helper_sha256=HELPER))
        self.tool.capabilities = dict(worker_id=WORKER, machine_id=MACHINE, execution=execution)
        value = dict(sha256=TARGET, bytes=47)
        process = dict(pid=1, exit_code=0, process_identity=dict(pid=1, sid=service['sid'], session_id=0))
        receipt = dict(self.document, version='rea.lab-receipt/1', worker_id=WORKER, state='completed',
                       execution=execution, input_sha256=fingerprint(self.document),
                       parameters_sha256=fingerprint({}))
        body = dict(error=None, observations=[dict(id=1, kind='windows_input_hash', parents=[],
            payload=dict(value, source_sha256=HELPER, process=process, target_executed=False))],
            result=dict(engine='windows-input-hash', result=value, process=process, target_executed=False))
        self.packet = self.seal(dict(receipt=receipt, body=body))

    @staticmethod
    def seal(packet):
        body = packet['body']
        packet['receipt']['artifact'] = dict(store='lab-artifacts/1', sha256=fingerprint(body),
                                             bytes=len(canonical(body).encode()))
        packet['receipt_sha256'] = fingerprint(packet['receipt'])
        return packet

    def test_admitted_file_operation_cannot_change_target_or_parameters(self):
        args = dict(run=RUN, holder='5' * 64, fence=1, document=self.document)
        validate_hash_call('submit', args, TARGET)
        for changes in (dict(target_sha256='9' * 64), dict(parameters={'path': 'outside'}),
                        dict(operation='analysis.ida_pseudocode')):
            with self.subTest(changes=changes), self.assertRaises(PermissionError):
                validate_hash_call('submit', dict(args, document=dict(self.document, **changes)), TARGET)

    def test_capabilities_rejects_wrong_worker_or_machine(self):
        transport = SshLabTransport.__new__(SshLabTransport)
        transport.permanent = True
        transport.profile = dict(target_sha256=TARGET, expected_worker_id=WORKER,
                                 expected_machine_id=MACHINE, expected_worker_manifest=MANIFEST)
        cap = dict(worker_id=WORKER, machine_id=MACHINE, manifest_sha256=MANIFEST)
        transport._run = Mock(return_value=cap)
        self.assertEqual(transport.call('capabilities', {}), cap)
        for key in cap:
            with self.subTest(key=key), self.assertRaises(RecoveryRequired):
                transport._run.return_value = dict(cap, **{key: 'changed'})
                transport.call('capabilities', {})

    def test_verified_hash_and_tampering(self):
        self.tool.validate_packet(self.document, self.packet)
        changed = deepcopy(self.packet)
        changed['body']['result']['result']['bytes'] += 1
        with self.assertRaises(RecoveryRequired):
            self.tool.validate_packet(self.document, changed)
        changed = deepcopy(self.packet)
        changed['body']['observations'][0]['payload']['source_sha256'] = '0' * 64
        with self.assertRaisesRegex(RecoveryRequired, 'hash provenance'):
            self.tool.validate_packet(self.document, self.seal(changed))


if __name__ == '__main__':
    unittest.main()
