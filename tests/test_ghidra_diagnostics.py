"""Bounded local Ghidra evidence and unchanged failure admission."""
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_agent_tools import AgentTools
from rea_ghidra_diagnostics import KIND, provider_failure
from rea_mcp import McpCancelled, McpTimeout


def failure():
    primary = dict(code='execution_failure',details=dict(operation='ghidra:java',
        captured_output=dict(stderr='PRIVATE_STREAM_'*10000,stdout_bytes=0,stderr_bytes=150000,
                             signal=None,exit_code=0),
        diagnostics=dict(stage='cleanup',java_observation=dict(version='21.0.13',major=21,home='/private/java'))))
    process = dict(cleaned=False,reason='Owned token read was inconclusive',
                   failures=[dict(pid=73,reason='environment-unreadable',diagnostic='environment_errno_EACCES')])
    cleanup = dict(code='cleanup_incomplete',details=dict(diagnostics=dict(process_cleanup=process,
                  reason='Process ownership could not be revalidated')))
    return dict(error=dict(code='cleanup_incomplete',retryable=False,details=dict(
        operation='open_binary',resources=['pid:72','process-group:72','/private/path'],
        diagnostics=dict(primary_error=primary,cleanup_error=cleanup))))


class GhDiagnosticsTests(unittest.TestCase):
    def test_ownership_reason_survives_unrelated_stderr(self):
        snapshot=provider_failure(failure())
        detail=snapshot['error']['details']
        self.assertEqual(detail['resources'],['pid:72','process-group:72'])
        inner=detail['diagnostics']
        self.assertEqual(inner['primary_error']['details']['captured_output'],dict(exit_code=0,
            signal=None,stdout_bytes=0,stderr_bytes=150000))
        cleanup=inner['cleanup_error']['details']['diagnostics']['process_cleanup']
        self.assertFalse(cleanup['cleaned'])
        self.assertEqual(cleanup['failures'][0]['diagnostic'],'environment_errno_EACCES')
        self.assertNotIn('PRIVATE_STREAM',json.dumps(snapshot))
        self.assertNotIn('/private',json.dumps(snapshot))
        self.assertFalse(snapshot['projection_limited'])

    def test_unknown_fields_and_excess_depth_do_not_become_facts(self):
        x={'reason':'diagnostic '*1000}
        self.assertTrue(provider_failure({'error':x})['projection_limited'])
        nested={'stage':'cleanup'}
        for _ in range(25):nested={'details':nested}
        self.assertTrue(provider_failure({'error':nested})['projection_limited'])
        self.assertEqual(provider_failure({'error':{'stage':42,'exit_code':True,
                             'signal':'unparsed','other':'ignored'}})['error'],{})

    def test_local_diagnostics_are_excluded_from_dynamic_context(self):
        from rea_context import rank
        from rea_task_store import RecoveryRequired
        entries=[dict(id=1,kind=KIND,parents=[],payload=dict(error=dict(code='cleanup_incomplete'))),
                 dict(id=2,kind='tool_failure',parents=[],payload=dict(reason='Ghidra cleanup_incomplete'))]
        for lifecycle in (False,True):
            with self.subTest(lifecycle=lifecycle):
                self.assertEqual([r['entry']['id'] for r in rank(entries,None,'critic',[2],'quote',lifecycle=lifecycle)],[2])
                with self.assertRaisesRegex(RecoveryRequired,'cannot enter'):
                    rank(entries,None,'critic',[1],'quote',lifecycle=lifecycle)

    def setup_engine(self):
        root=tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        target=Path(root.name)/'owned-fixture'
        target.write_bytes(b'isolated test')
        tool=AgentTools('not-executed')
        client=SimpleNamespace(process=Mock(pid=91));client.process.poll.return_value=0
        lease=Mock(client=client,reused=False,inventory={})
        tool.pool=Mock();tool.pool.acquire.return_value=lease
        master=SimpleNamespace(digest='a'*64,stop=Mock(),deadline=60,before=None)
        return tool,lease,Mock(path=target,master=master,agent='fixture')

    def test_native_failure_stays_failure_and_records_after_release(self):
        tool,lease,ctx=self.setup_engine()
        with patch('rea_mcp.SelectedTargetTools') as router:
            router.return_value.execute.return_value=dict(isError=True,structuredContent=failure())
            def publish(kind,value):
                lease.release.assert_called_once_with(healthy=False)
                self.assertEqual(kind,KIND)
                self.assertEqual(value['mcp_exit_code'],0)
                self.assertLessEqual(value['started_monotonic_ns'],value['observed_monotonic_ns'])
                self.assertLessEqual(value['observed_monotonic_ns'],value['released_monotonic_ns'])
            ctx.publish.side_effect=publish
            with self.assertRaisesRegex(ValueError,'cleanup_incomplete'):
                tool._execute(ctx,dict(operation='ghidra_decompile',procedure='normalize_units'))
        ctx.publish.assert_called_once()

    def test_timeout_and_cancellation_still_dispose_unhealthy_lease(self):
        for error in (McpTimeout('operation','scope',1,2),McpCancelled('cancelled')):
            with self.subTest(error=type(error).__name__):
                tool,lease,ctx=self.setup_engine()
                with patch('rea_mcp.SelectedTargetTools') as router:
                    router.return_value.execute.side_effect=error
                    with self.assertRaises(type(error)):
                        tool._execute(ctx,dict(operation='ghidra_decompile',procedure='normalize_units'))
                lease.release.assert_called_once_with(healthy=False)
                ctx.publish.assert_not_called()


if __name__=='__main__':unittest.main()
