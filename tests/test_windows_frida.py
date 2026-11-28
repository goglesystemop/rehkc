"""Portable contracts and controlled Frida lifecycle doubles, without native claims."""
from contextlib import contextmanager
import copy
import hashlib
from pathlib import Path
import struct
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
import rea_lab_frida as contract
import rea_lab_frida_child as child_runtime
from rea_agent_tools import validate_action
from rea_durable_analysis import local_authority, registry_for
from rea_operations import Authority, Invocation, OperationRegistry, fingerprint


class ContractTests(unittest.TestCase):
    def test_exact_action_has_no_pid_script_or_executable(self):
        action={'operation':contract.OPERATION}
        validate_action(action)
        for key in ('pid','script','executable','patch','process'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_action(dict(action,**{key:'attempted'}))

    def test_authority_requires_separate_privilege(self):
        registry=OperationRegistry()
        worker=contract.WindowsFrida.__new__(contract.WindowsFrida)
        worker.digest=contract.FIXTURE_SHA256
        worker.register(registry)
        inv=Invocation('analysis.'+contract.OPERATION)
        op=registry.resolve(inv)
        self.assertEqual(op.effect,'instrumentation')
        without=Authority('ordinary',{'local':dict(operations=[op.id],privileges=['user'])})
        self.assertFalse(without.permits(inv,op))
        self.assertTrue(local_authority(registry).permits(inv,op))
        with self.assertRaises(ValueError):
            registry.resolve(Invocation(op.id,{'pid':123}))

    def test_profile_routes_only_owned_fixture_jobs(self):
        registry=registry_for(SimpleNamespace(input_scope=contract.SCOPE,register_durable_operations=lambda r:None))
        self.assertEqual(set(registry.operations),{'core.frida_fixture','core.frida_validate'})

    def test_script_is_immutable_and_export_specific(self):
        self.assertEqual(contract.SCRIPT_SHA256,hashlib.sha256(contract.SCRIPT.encode()).hexdigest())
        self.assertIn('getExportByName("rea_fixture_eval")',contract.SCRIPT)
        self.assertIn('Process.getModuleByName("input.exe")',contract.SCRIPT)
        self.assertNotIn('Memory.write',contract.SCRIPT)

    def test_trace_bounds_categories_and_time_order(self):
        rows=[dict(sequence=i,a=a,b=b,result=r,time_ns=i*10)
              for i,(a,b,r) in enumerate(contract.EXPECTED,1)]
        trace=contract.trace_document('d'*64,{'pid':123},rows)
        self.assertEqual(trace['coverage']['execution']['status'],'partial')
        self.assertEqual(trace['coverage']['network']['status'],'unavailable')
        self.assertEqual([e['time_ns'] for e in trace['events']],[10,20,30])
        rows[2]['time_ns']=1
        with self.assertRaises(ValueError):
            contract.trace_document('d'*64,{'pid':123},rows)


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.path=Path('input.exe')
        self.operation='d'*64
        self.identity=dict(pid=123,sid='service',session_id=0,
            image_path_sha256=hashlib.sha256(str(self.path).encode()).hexdigest())
        self.status=None
        self.call_index=0
        self.loaded=False
        self.detached=False
        self.mode='normal'
        self.session=Mock()
        self.script=Mock()
        self.session.create_script.return_value=self.script
        self.script.on.side_effect=lambda signal,cb:setattr(self,'on_message',cb)
        self.session.on.side_effect=lambda signal,cb:setattr(self,'on_detached',cb)
        self.script.load.side_effect=self.load_script
        self.script.unload.side_effect=lambda:setattr(self,'loaded',False)
        self.session.detach.side_effect=lambda:self.detach('application-requested')
        self.child=Mock(pid=123,job_id='e'*32)
        self.child.stdin.write.side_effect=self.command
        self.child.stdout.read.side_effect=lambda n:struct.pack('<i',self.answer) if self.status is None else b''
        self.child.poll.side_effect=lambda:self.status
        self.child.wait.side_effect=lambda timeout:self.status
        self.child.terminate.side_effect=lambda:setattr(self,'status',1)
        self.owner=Mock()
        self.owner.identity.return_value=dict(sid='service',session_id=0)
        self.owner.spawn.return_value=self.child
        self.owner.require_owned.return_value=self.identity
        self.frida=SimpleNamespace(__version__=contract.FRIDA_VERSION,get_local_device=Mock())
        self.device=Mock()
        self.frida.get_local_device.return_value=self.device
        self.device.attach.return_value=self.session
        self.report=Mock()

    def detach(self,reason):
        self.detached=True
        self.loaded=False
        self.on_detached(reason,None)

    def send(self,**payload):
        self.on_message(dict(type='send',payload=payload),None)

    def load_script(self):
        if self.mode=='script_error':
            self.on_message(dict(type='error',description='fixed fault fixture'),None)
            return
        if self.mode=='overflow':
            for _ in range(10):
                self.send(kind='ready',module='input.exe',symbol=contract.FUNCTION,rva=4096)
            return
        self.loaded=True
        self.send(kind='ready',module='input.exe',symbol=contract.FUNCTION,rva=4096)

    def command(self,value):
        if value==b'Q':
            self.status=0
            return
        self.call_index+=1
        if self.mode=='target_exit':
            self.status=3
            self.detach('process-terminated')
            return
        if self.mode=='detach':
            self.detach('connection-terminated')
        a,b,self.answer=(*contract.EXPECTED,(13,6,45))[self.call_index-1]
        if self.loaded:
            self.send(kind='call',sequence=self.call_index,a=a,b=b,result=self.answer)

    def run_child(self):
        @contextmanager
        def pinned(*args,**kwargs):
            yield self.path,b'reviewed'
        with patch('rea_lab_frida_child.pinned_read',pinned), patch('rea_lab_frida_child.time.sleep'),              patch('rea_lab_frida_child.FIXTURE_SHA256',hashlib.sha256(b'reviewed').hexdigest()),              patch('rea_lab_frida_child.get_platform',return_value=SimpleNamespace(processes=self.owner,storage=None)):
            return child_runtime.instrument(self.frida,self.path,self.operation,self.report)

    def test_owned_attach_trace_unload_detach_post_call_and_exit(self):
        result=self.run_child()
        contract.verify_result(result,self.operation)
        self.device.attach.assert_called_once_with(123)
        self.session.create_script.assert_called_once_with(contract.SCRIPT,name='rea-owned-fixture-v1',runtime='qjs')
        self.script.unload.assert_called_once()
        self.session.detach.assert_called_once()
        self.child.close.assert_called_once()
        self.child.terminate.assert_not_called()
        self.assertEqual([c.kwargs['audit'] for c in self.report.call_args_list],
                         ['frida_owned_target','frida_attached','frida_cleanup'])

    def test_replaced_birth_is_refused_before_attach(self):
        self.owner.require_owned.side_effect=PermissionError('PID generation changed')
        result=self.run_child()
        self.assertIn('PID generation',result['failure'])
        self.device.attach.assert_not_called()
        self.assertTrue(result['process_exit_verified'])

    def test_different_service_identity_refused(self):
        self.identity['sid']='other-service'
        self.assertIn('identity mismatch',self.run_child()['failure'])
        self.device.attach.assert_not_called()

    def test_script_error_has_no_trace_and_cleanup_is_proven(self):
        self.mode='script_error'
        result=self.run_child()
        self.assertIn('fixed fault fixture',result['failure'])
        self.assertNotIn('trace',result)
        self.assertTrue(result['attach_outcome_known'])
        self.assertEqual(result['detached_reason'],'application-requested')

    def test_event_budget_exceeded_fails_closed(self):
        self.mode='overflow'
        result=self.run_child()
        self.assertIn('Unexpected instrumentation message',result['failure'])
        self.assertNotIn('trace',result)

    def test_target_exit_retains_real_reason_without_success(self):
        self.mode='target_exit'
        result=self.run_child()
        self.assertEqual(result['process_exit_code'],3)
        self.assertEqual(result['detached_reason'],'process-terminated')
        self.assertNotIn('trace',result)

    def test_unexpected_detach_without_complete_observations_fails(self):
        self.mode='detach'
        result=self.run_child()
        self.assertEqual(result['detached_reason'],'connection-terminated')
        self.assertNotIn('trace',result)

    def test_unconfirmed_attach_is_unknown_even_after_exit(self):
        self.device.attach.side_effect=RuntimeError('transport interruption')
        result=self.run_child()
        self.assertFalse(result['attach_outcome_known'])
        self.assertTrue(result['process_exit_verified'])

    def test_forged_trace_order_and_cleanup_fail_even_with_new_hash(self):
        result=self.run_child()
        for field in ('cleanup','event'):
            altered=copy.deepcopy(result)
            if field=='cleanup':
                altered['cleanup']['script_unloaded']=False
            else:
                altered['trace']['events'][1]['data']['sequence']=1
                altered['trace_sha256']=fingerprint(altered['trace'])
            with self.subTest(field=field), self.assertRaises(ValueError):
                contract.verify_result(altered,self.operation)


if __name__=='__main__':
    unittest.main()
