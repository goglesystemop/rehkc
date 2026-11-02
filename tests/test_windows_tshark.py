"""Linux fixtures for W3-B contracts. Live Windows proof uses separate drivers."""
import copy
from contextlib import contextmanager, redirect_stdout
import hashlib
from io import StringIO
import json
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
from rea_agent_tools import validate_action
from rea_durable_analysis import capture_validation_agent, registry_for
from rea_lab_capture import main as run_capture
from rea_lab_tshark import (ARGS, LIMITS, SCOPE, TEMPLATE_SHA256, WindowsTshark,
                            executable_machine, parse_fields, validate_profile, validate_receipt)
from rea_lab_worker import NativeOperationFailed
from rea_operations import Authority, Invocation, Operation, OperationRegistry, fingerprint
from rea_run_coordinator import local_discovery
from rea_lab_tshark import PARAMETERS
from rea_pcap import MAX_BYTES, MAX_PACKETS, inspect_capture
from rea_task_store import RecoveryRequired
from tshark_fixture import SECONDS, capture


TOOL = dict(executable=r'C:\Program Files\Wireshark\tshark.exe', sha256='a'*64, version='4.6.9')
ROUTES = (
    ('eth:ethertype:ip:udp:data', '192.0.2.10', '198.51.100.20', '', '', '', '', '64001', '65001'),
    ('eth:ethertype:ip:tcp', '192.0.2.10', '198.51.100.20', '', '', '64002', '65002', '', ''),
    ('eth:ethertype:ipv6:udp:data', '', '', '2001:db8::1', '2001:db8::2', '', '', '64001', '65003'),
    ('eth:ethertype:ip:udp:data', '192.0.2.10', '198.51.100.20', '', '', '', '', '64001', '65004'),
)


def output_rows(frames):
    rows = []
    for index, frame in enumerate(frames):
        whole, fraction = divmod(frame.epoch_ns, 10**9)
        rows.append([str(index+1), f'{whole}.{fraction:09}', str(frame.length),
                     str(frame.length), *ROUTES[index % 4], ''])
    return rows


def encode(rows):
    return ('\r\n'.join('\t'.join(row) for row in rows) + '\r\n').encode('ascii')


class FramingTests(unittest.TestCase):
    def test_supported_fixtures_agree_on_frame_metadata(self):
        pcap, left = inspect_capture(capture('pcap'))
        pcapng, right = inspect_capture(capture())
        self.assertEqual((pcap, pcapng), ('pcap', 'pcapng'))
        self.assertEqual(left, right)
        self.assertEqual([frame.epoch_ns for frame in left], [SECONDS * 10**9 + i*1000 for i in range(4)])
        self.assertEqual([frame.length for frame in left], [60, 60, 66, 60])

    def test_classic_big_endian_nanoseconds(self):
        raw = capture('pcap')
        header = struct.pack('>IHHIIII', 0xa1b23c4d, 2, 4, 0, 0, 65535, 1)
        packet = struct.pack('>IIII', SECONDS, 7, 60, 60) + raw[40:100]
        self.assertEqual(inspect_capture(header + packet)[1][0].epoch_ns, SECONDS*10**9 + 7)

    def test_truncated_and_unknown_inputs(self):
        for raw in (b'MZ', capture('pcap')[:20], capture('pcap')[:-1], capture()[:-1], capture()+b'x'):
            with self.subTest(raw=raw[:4]), self.assertRaises(ValueError):
                inspect_capture(bytes(raw))

    def test_reject_mismatched_lengths_and_invalid_timestamp(self):
        for offset, value in ((28, 10**6), (32, 59), (36, 61), (20, 101)):
            raw = bytearray(capture('pcap'))
            struct.pack_into('<I', raw, offset, value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                inspect_capture(bytes(raw))

    def test_reject_pcapng_unknown_block_interface_and_trailer(self):
        for offset, value in ((48, 3), (56, 1), (-4, 1), (4, 32)):
            raw = bytearray(capture())
            struct.pack_into('<I', raw, offset, value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                inspect_capture(bytes(raw))

    def test_packet_and_byte_budgets(self):
        with self.assertRaisesRegex(ValueError, 'byte budget'):
            inspect_capture(b'X' * (MAX_BYTES + 1))
        with self.assertRaisesRegex(ValueError, 'packet budget'):
            inspect_capture(capture(repeats=MAX_PACKETS // 4 + 1))

    def test_empty_capture_has_explicit_empty_time_range(self):
        fmt, frames = inspect_capture(capture('pcap')[:24])
        summary = parse_fields(b'', frames, fmt, 'all')
        self.assertIsNone(summary['capture_time_ns'])
        self.assertEqual(summary['matched_packets'], 0)


class FieldsTests(unittest.TestCase):
    def setUp(self):
        self.format, self.frames = inspect_capture(capture())
        self.rows = output_rows(self.frames)

    def test_counts_addresses_ports_times_and_filter(self):
        full = parse_fields(encode(self.rows), self.frames, self.format, 'all')
        udp = parse_fields(encode(self.rows), self.frames, self.format, 'udp')
        tcp = parse_fields(encode(self.rows), self.frames, self.format, 'tcp')
        self.assertEqual(full['protocol_packet_counts'], {'eth':4, 'ethertype':4, 'data':3, 'ip':3, 'ipv6':1, 'tcp':1, 'udp':3})
        self.assertEqual(full['capture_time_ns'], [SECONDS*10**9, SECONDS*10**9+3000])
        self.assertEqual((tcp['packets'], tcp['matched_packets'], tcp['samples'][0]['tcp_dstport']), (4, 1, 65002))
        self.assertEqual(udp['samples'][1]['ipv6_src'], '2001:db8::1')
        self.assertEqual(udp['samples'][2]['udp_dstport'], 65004)

    def test_sample_cap_preserves_complete_counts(self):
        fmt, frames = inspect_capture(capture(repeats=7))
        result = parse_fields(encode(output_rows(frames)), frames, fmt, 'all')
        self.assertEqual((result['matched_packets'], len(result['samples'])), (28, 12))
        self.assertTrue(result['coverage']['sample_truncated'])
        self.assertTrue(result['coverage']['all_rows_validated'])

    def test_incomplete_extra_and_nonascii_stdout_fail(self):
        for stdout in (encode(self.rows[:-1]), encode(self.rows+[self.rows[0]]), b'\xff'):
            with self.subTest(stdout=stdout[:20]), self.assertRaises(ValueError):
                parse_fields(stdout, self.frames, self.format, 'all')

    def test_corrupt_fields_rejected_even_if_not_in_selected_filter(self):
        for column, value in ((0,'2'), (1,'1700000000.000001'), (2,'59'), (3,'61'),
                              (4,'eth:udp;evil'), (5,'2001:db8::1'), (12,'65536'), (13,'[Malformed Packet]')):
            rows = copy.deepcopy(self.rows)
            rows[0][column] = value
            with self.subTest(column=column), self.assertRaises(ValueError):
                parse_fields(encode(rows), self.frames, self.format, 'tcp')


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.worker = WindowsTshark.__new__(WindowsTshark)
        self.worker.profile = TOOL
        self.worker.native_identity = dict(targets=['a'*64])
        self.worker.scratch = Path('private')
        self.worker.env = {'WIRESHARK_CONFIG_DIR':'private'}
        self.run = Mock(return_value=dict(stdout=encode(output_rows(inspect_capture(capture())[1])),
                                          stderr=b'', exit_code=0))
        self.worker.platform = SimpleNamespace(
            lifecycle=SimpleNamespace(store=Mock(), execution_metadata=lambda: {'role':'executor'}),
            processes=SimpleNamespace(run_bounded=self.run), storage=object())
        self.raw = capture()
        self.ctx = SimpleNamespace(path=Path('approved capture.dat'), master=SimpleNamespace(digest=hashlib.sha256(self.raw).hexdigest()),
            check=Mock(), operation_identity={'operation_id':'operation'}, publish=Mock(return_value=1))

    def execute(self, selection):
        @contextmanager
        def read(*args, **kwargs):
            yield self.ctx.path, self.raw
        @contextmanager
        def binary():
            yield TOOL['executable']
        with patch('rea_lab_tshark.pinned_read', read), patch.object(self.worker, 'executable', binary):
            return self.worker.execute(self.ctx, {'filter':selection})

    def test_fixed_argv_and_job_limits(self):
        result = self.execute('udp')
        argv, = self.run.call_args.args
        self.assertEqual(argv, [TOOL['executable'], *(str(self.ctx.path) if arg=='{approved_capture}' else arg for arg in ARGS)])
        self.assertNotIn('udp', argv)
        self.assertNotIn('-i', argv)
        self.assertEqual({key:self.run.call_args.kwargs[key] for key in LIMITS}, LIMITS)
        self.assertEqual(self.run.call_args.kwargs['env'], self.worker.env)
        self.run.call_args.kwargs['on_started']({'pid':123})
        self.worker.platform.lifecycle.store.event.assert_called_once_with(
            'operation', 'tshark_child_started', {'identity':{'pid':123},'template_sha256':TEMPLATE_SHA256})
        self.assertEqual(result['result']['matched_packets'], 3)
        self.assertEqual(self.ctx.publish.call_args.args[0], 'packet_capture_observation')

    def test_wrong_hash_refused_before_launch(self):
        self.ctx.master.digest = 'b'*64
        with self.assertRaisesRegex(ValueError, 'hash changed'):
            self.execute('all')
        self.run.assert_not_called()
        self.ctx.publish.assert_not_called()

    def test_stderr_failed_exit_and_partial_output_never_publish(self):
        for code, stderr, stdout in ((0,b'diagnostics',b''), (2,b'',b''), (0,b'',b'')):
            self.run.return_value = dict(exit_code=code, stderr=stderr, stdout=stdout)
            with self.subTest(code=code,stderr=stderr), self.assertRaises(NativeOperationFailed):
                self.execute('all')
        self.ctx.publish.assert_not_called()

    def test_injection_and_general_parameters_refused(self):
        registry = OperationRegistry()
        self.worker.register(registry)
        op = 'analysis.tshark_packets'
        for parameters in ({'filter':'all -i 1'}, {'filter':'all','path':'C:/bad'}, {}, {'filter':['all']}):
            with self.subTest(parameters=parameters):
                with self.assertRaises(ValueError):
                    registry.resolve(Invocation(op, parameters))
                with self.assertRaises(ValueError):
                    validate_action(dict(operation='tshark_packets', **parameters))
        with self.assertRaises(ValueError):
            self.execute('all && calc')
        self.run.assert_not_called()

    def test_operation_authority_and_scope(self):
        registry = OperationRegistry()
        self.worker.register(registry)
        invocation = Invocation('analysis.tshark_packets', {'filter':'all'}, machine='machine')
        operation = registry.resolve(invocation)
        authority = Authority('capture-only', {'machine':dict(operations=[operation.id],privileges=['user'])})
        self.assertTrue(authority.permits(invocation, operation))
        self.assertFalse(authority.permits(Invocation(operation.id, invocation.parameters, machine='other'), operation))
        self.assertEqual(operation.document()['resource'], 'tshark-offline')
        scoped = registry_for(SimpleNamespace(input_scope=SCOPE, register_durable_operations=lambda registry: None))
        self.assertEqual(set(scoped.operations), {'core.capture', 'core.capture_validate'})

    def test_direct_executable_pin_and_architecture(self):
        self.assertEqual(validate_profile(TOOL), TOOL)
        for changes in ({'executable':r'C:\shim\tshark.cmd'}, {'sha256':'bad'}, {'version':'4.6.9 text'}, {'args':[]}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                validate_profile(dict(TOOL, **changes))
        pe = b'MZ' + b'\0'*58 + struct.pack('<I',64) + b'PE\0\0' + struct.pack('<H',0x8664)
        self.assertEqual(executable_machine(pe), 0x8664)
        with self.assertRaises(ValueError):
            executable_machine(pe[:-1])


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        service = dict(role='executor', session_id=0, sid='test-executor')
        self.doc = dict(run_id='run', task_id='task', operation_id='id', parameters={'filter':'all'},target_sha256='b'*64)
        self.receipt = dict(worker_session='session', execution=dict(service=service, code_identity='code',
                           configuration_sha256='config', process={'boot_guid':'boot'}))
        self.capabilities = dict(providers=dict(provider='windows-native-tshark', input_scope=SCOPE, tool=TOOL,
             targets=[self.doc['target_sha256']], template_sha256=TEMPLATE_SHA256), execution=copy.deepcopy(self.receipt['execution']))
        fmt, frames = inspect_capture(capture())
        result = parse_fields(encode(output_rows(frames)), frames, fmt, 'all')
        child = dict(schema='rea.windows-process/1', sid=service['sid'], session_id=0, boot_guid='boot', pid=123,
                     image_path_sha256=hashlib.sha256(TOOL['executable'].casefold().encode()).hexdigest())
        process = dict(process_identity=child, pid=123, exit_code=0,
            job_limits=dict(memory_bytes=LIMITS['memory_bytes'], cpu_seconds=LIMITS['cpu_seconds'],wall_seconds=LIMITS['timeout']),
            stderr_sha256=hashlib.sha256(b'').hexdigest(), stdout_sha256='c'*64)
        payload = dict(engine='tshark', operation='tshark_packets', result=result,
            provenance=dict(operation_identity=dict(run='run',task='task',operation_id='id',worker_session='session'),
                service=service, process=process, execution_host='windows-native-worker', tool=TOOL, limits=LIMITS,
                template_sha256=TEMPLATE_SHA256, input_scope=SCOPE))
        self.body = dict(observations=[dict(payload=payload,id=1)], result=dict(copy.deepcopy(payload),evidence_ref=1))

    def test_complete_bound_receipt_validates(self):
        self.assertEqual(TEMPLATE_SHA256, fingerprint(ARGS))
        validate_receipt(self.capabilities, self.doc, self.receipt, self.body)

    def test_rehashed_semantic_corruption_still_rejected(self):
        for parts, change in ((('provenance','process','process_identity','boot_guid'),'foreign'),
                               (('provenance','process','exit_code'),1),
                               (('provenance','template_sha256'),'d'*64),
                               (('provenance','operation_identity','worker_session'),'foreign'),
                               (('result','coverage','all_rows_validated'),False),
                               (('result','filter'),'udp')):
            body = copy.deepcopy(self.body)
            for root in (body['result'], body['observations'][0]['payload']):
                for part in parts[:-1]:
                    root = root[part]
                root[parts[-1]] = change
            with self.subTest(parts=parts), self.assertRaises(RecoveryRequired):
                validate_receipt(self.capabilities, self.doc, self.receipt, body)

    def test_evidence_reference_and_observation_required(self):
        self.body['result']['evidence_ref'] = 2
        with self.assertRaises(RecoveryRequired):
            validate_receipt(self.capabilities, self.doc, self.receipt, self.body)
        self.body['observations'].clear()
        with self.assertRaises(RecoveryRequired):
            validate_receipt(self.capabilities, self.doc, self.receipt, self.body)


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.target = self.root / 'approved.pcapng'
        self.target.write_bytes(capture())

    def test_final_validator_links_observation_and_flags_framing_disagreement(self):
        fmt, frames = inspect_capture(capture())
        expected = parse_fields(encode(output_rows(frames)), frames, fmt, 'all')
        ctx = SimpleNamespace(path=self.target, master=SimpleNamespace(digest=hashlib.sha256(capture()).hexdigest()),
            check=Mock(), publish=Mock(), evidence=lambda kind: [
                dict(id=2, payload=dict(result=expected)),
                dict(id=3, payload=dict(result=dict(expected, packets=5))),
            ])
        capture_validation_agent(ctx)
        kind, payload, parents = ctx.publish.call_args.args
        self.assertEqual(kind, 'capture_validation')
        self.assertEqual(parents, [2, 3])
        self.assertEqual(payload['observation_checks'], [
            dict(evidence_ref=2, framing_matches=True), dict(evidence_ref=3, framing_matches=False)])

    def test_prompt_projection_keeps_whole_ports_and_valid_json(self):
        from rea_llm_orchestration import packet_prompt_excerpt
        fmt, frames = inspect_capture(capture(repeats=4))
        result = parse_fields(encode(output_rows(frames)), frames, fmt, 'all')
        excerpt, truncated = packet_prompt_excerpt(result)
        self.assertLessEqual(len(excerpt), 850)
        self.assertTrue(truncated)
        data = json.loads(excerpt)
        self.assertEqual(data['sample']['udp_dstport'], 65001)
        self.assertEqual(data['protocol_packet_counts']['udp'], 12)
        result['protocol_packet_counts'].update({f'protocol_{i:03}':1 for i in range(300)})
        excerpt, truncated = packet_prompt_excerpt(result)
        self.assertLessEqual(len(excerpt), 850)
        self.assertTrue(truncated)
        data = json.loads(excerpt)
        self.assertEqual(data['protocol_counts_omitted'], 307)
        self.assertEqual(data['packets'], 16)
        self.assertNotIn('sample', data)

    def test_deterministic_cli_reports_and_resumes_completed_run(self):
        config = self.root / 'enrollment.json'
        config.touch()
        remote_call = Mock(return_value={'packets':4})
        op = 'analysis.tshark_packets'
        def register(registry):
            registry.register(Operation(op, '1', PARAMETERS, None, discover=local_discovery))
        def record(ctx, action, value, parent, refs):
            return ctx.publish('tool_result', value, [parent])
        tools = SimpleNamespace(input_scope=SCOPE, capabilities={'operations':{op:{}}},
            worker_identity={'worker_id':'fixture'}, register_durable_operations=register,
            document=lambda master, task, inv: dict(run=master.run_id, task=task),
            execute=remote_call, record_result=record, close=Mock())
        argv = [str(self.target), '--state', str(self.root/'state.sqlite'), '--lab-config', str(config)]
        def invoke(extra):
            output = StringIO()
            with patch('rea_lab_capture.LabTools.from_config', return_value=tools), redirect_stdout(output):
                self.assertEqual(run_capture(argv + extra), 0)
            return json.loads(output.getvalue())
        initial = invoke([])
        resumed = invoke(['--resume', initial['run_id']])
        self.assertEqual(initial, resumed)
        self.assertEqual(initial['status'], 'completed')
        self.assertEqual([item['kind'] for item in initial['evidence']],
                         ['lab_analysis_request', 'tool_result', 'operation_receipt'])
        remote_call.assert_called_once()


if __name__ == '__main__':
    unittest.main()
