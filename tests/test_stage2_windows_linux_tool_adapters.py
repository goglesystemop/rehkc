"""Stage 2 tests: Windows & Linux analysis tool adapters, durable execution, GUI VM114/VM116 & resilience."""
import copy
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))

from PyQt5.QtCore import QProcess, Qt
from PyQt5.QtTest import QTest
from PyQt5.QtWidgets import QApplication

from rea_analysis import digest_file
from rea_durable_analysis import local_authority, registry_for
from rea_lab_adapters import (
    LINUX_ADAPTER_SPECS,
    WINDOWS_ADAPTER_SPECS,
    WindowsAnalysisBridge,
    build_windows_triage_action,
    verify_x64dbg_headless_provenance,
)
from rea_lab_associations import (
    HypervisorAssociationStore,
    build_association_record,
    evaluate_lab_tool_reuse,
    evaluate_unauthenticated_linux_inventory,
)
from rea_lab_client import LabTools
from rea_lab_hypervisor import TlsTrustConfig
from rea_lab_linux_tools import (
    ALL_LINUX_TOOL_IDS,
    LINUX_STATIC_OPERATIONS,
    _sanitize_discovered_linux_tools,
    is_trusted_posix_tool_path,
    parse_passive_qga_inventory,
    probe_linux_guest_os,
    validate_linux_static_action,
    validate_posix_literal_path,
)
from rea_lab_os_context import (
    adapter_kind_for_operation,
    build_guest_os_context,
    build_unauthenticated_guest_observation,
    require_guest_os_adapter,
)
from rea_lab_selection import ProfileCatalog, enrollment
from rea_lab_store import LabStore
from rea_lab_tools import (
    LAB_TOOL_OPERATIONS,
    RUNNABLE_TOOL_IDS,
    LabInterventionTools,
    encode_operation,
    template_source,
)
from rea_lab_worker import LabService, linux_static_backend, serve
from rea_model_capabilities import LEGACY, enrich_profile
from rea_operations import Invocation, OperationRegistry, fingerprint
from rea_orchestrator import Context, EvidenceStore
from rea_role_policy import AUTHORITY, SCHEMA as ROLE_SCHEMA
from rea_run_coordinator import RunCoordinator
from rea_task_store import RecoveryRequired
from rehkc_goal_ui import GoalDialog
from rehkc_lab_ui import LabDialog
from rehkc_worker_onboarding import WorkerOnboardingDialog
from test_role_panel import entries as _role_entries
from test_stage1_proxmox_lab_worker import (
    HEADLESS_STD_PATH,
    HEADLESS_STD_SHA256,
    X64DBG_STD_PATH,
    X64DBG_STD_SHA256,
    _win10_pro_19045_probe,
)


def _sample_linux_probe(*, observed_utc=None):
    return {
        'supported': True,
        'evidence_source': 'authenticated_worker_and_ssh_probe',
        'worker_authenticated': True,
        'probe': {
            'schema': 'rea.lab-linux-os-probe/1',
            'observed_utc': observed_utc or time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
            'python_version': '3.12.3',
            'coverage': {'complete': True, 'truncated': False, 'errors': []},
            'os': 'Linux',
            'architecture': 'x86_64',
            'arch_canonical': 'x64',
            'kernel': '6.8.0-71-generic',
            'kernel_version': '#71-Ubuntu SMP',
            'distro': 'Ubuntu 24.04.3 LTS',
            'distro_id': 'ubuntu',
            'version_id': '24.04',
            'version_codename': 'noble',
            'host_name': 'remnux',
            'account': 'remnux',
            'elevated': False,
            'cpu_count': 4,
            'ram_bytes': 8 * 1024 ** 3,
            'package_managers': {
                'apt': {'available': True, 'path': '/usr/bin/apt'},
                'dpkg': {'available': True, 'path': '/usr/bin/dpkg'},
                'snap': {'available': True, 'path': '/usr/bin/snap'},
            },
            'network_interfaces': [
                {'name': 'enp6s18', 'operstate': 'down', 'ipv4': []},
                {'name': 'enp6s19', 'operstate': 'up', 'ipv4': ['192.168.1.24/24']},
            ],
        },
        'receipt': {'receipt_sha256': 'd' * 64},
    }


class Stage2WindowsAdapterAndResilienceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='rea-stage2-win-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.target = self.root / 'sample.exe'
        self.target.write_bytes(b'MZ' + b'\x90' * 126)
        self.target_sha = digest_file(self.target)
        self.state = self.root / 'state.sqlite'

    def test_windows_template_budget_and_honest_classification(self):
        src = template_source()
        for op in LAB_TOOL_OPERATIONS:
            encoded = encode_operation(src, op)
            self.assertLessEqual(len(encoded), 7600, f'{op} exceeded OpenSSH encoded budget')

        # Non-integrated GUI/discovery-only tools are never mislabeled as integrated/runnable
        for tid in ('windbg', 'procmon', 'x32dbg', 'ida_free', 'binary_ninja', 'ghidra'):
            self.assertNotIn(tid, RUNNABLE_TOOL_IDS)
            self.assertEqual(WINDOWS_ADAPTER_SPECS[tid]['integration_state'], 'installed_not_integrated')
        for tid in ('x64dbg', 'x64dbg_headless', 'ida', 'capa', 'rizin', 'rz_bin', 'yara', 'strings', 'sigcheck', 'frida', 'tshark'):
            self.assertEqual(WINDOWS_ADAPTER_SPECS[tid]['integration_state'], 'integrated')

    def test_windows_triage_action_builder_bounds_and_rejections(self):
        act_str = build_windows_triage_action('strings', target_path=r'C:\Work\sample.exe', min_string_len=8)
        self.assertEqual(act_str['operation'], 'lab_tool_run')
        self.assertEqual(act_str['tool_id'], 'strings')
        self.assertEqual(act_str['args'], ['-nobanner', '-n', '8', r'C:\Work\sample.exe'])

        act_rz = build_windows_triage_action('rizin', target_path=r'C:\Work\sample.exe', rizin_cmd='iI')
        self.assertIn('-c', act_rz['args'])
        self.assertIn('iI', act_rz['args'])

        act_frida = build_windows_triage_action('frida')
        self.assertEqual(act_frida['args'], ['--version'])

        # Reject non-integrated tools, shell-injection rizin cmd, bad paths, oversized timeout
        with self.assertRaises(ValueError):
            build_windows_triage_action('binary_ninja', target_path=r'C:\Work\sample.exe')
        with self.assertRaises(ValueError):
            build_windows_triage_action('rizin', target_path=r'C:\Work\sample.exe', rizin_cmd='!cmd.exe')
        with self.assertRaises(ValueError):
            build_windows_triage_action('strings', target_path=r'\\unc\share\a.exe')
        with self.assertRaises(ValueError):
            build_windows_triage_action('strings', target_path=r'C:\Work\sample.exe', timeout_seconds=999)
        with self.assertRaises(ValueError):
            build_windows_triage_action('tshark', pcap_path=r'C:\Work\cap.pcap', max_packets=5000)

    def test_x64dbg_headless_provenance_verification_and_tamper_fail_closed(self):
        worker = {'os': 'Windows', 'architecture': 'AMD64', 'worker_id': '1' * 32, 'machine_id': '2' * 32}
        policy = evaluate_lab_tool_reuse(
            {
                'supported': True,
                'tools': [
                    {'id': 'x64dbg_headless', 'category': 'debugger', 'state': 'available',
                     'resolved_path': HEADLESS_STD_PATH, 'sha256': HEADLESS_STD_SHA256},
                ],
            },
            worker_identity=worker,
            os_probe=_win10_pro_19045_probe(),
        )
        prov = verify_x64dbg_headless_provenance(
            policy, expected_path=HEADLESS_STD_PATH, expected_sha256=HEADLESS_STD_SHA256,
        )
        self.assertEqual(prov['sha256'], HEADLESS_STD_SHA256)
        self.assertTrue(prov['reuse_installed'])
        with self.assertRaisesRegex(RecoveryRequired, 'SHA-256 mismatch'):
            verify_x64dbg_headless_provenance(policy, expected_sha256='0' * 64)
        with self.assertRaisesRegex(RecoveryRequired, 'path mismatch'):
            verify_x64dbg_headless_provenance(policy, expected_path=r'C:\Temp\headless.exe')

    def test_windows_bridge_enforces_role_grant_pinned_sha256_stale_os_and_durable_receipts(self):
        machine = 'b' * 32
        worker = {'worker_id': 'a' * 32, 'machine_id': machine, 'manifest_sha256': '3' * 64,
                  'os': 'Windows', 'architecture': 'AMD64', 'operations': ['lab.file.sha256'], 'operations_sha256': '4' * 64}
        binding = {'lab_id': '1' * 32, 'enrollment_sha256': '2' * 64, 'worker': worker}
        strings_sha = '05dbb43499bcff44424c7ac2d987ea9e9742cd90afe360e84ba0bccade17f71b'
        strings_path = r'C:\Tools\sysinternals\strings64.exe'

        class _FakeTransport:
            template_sha256 = 'e' * 64
            def __init__(self, *, return_sha=strings_sha):
                self.return_sha = return_sha
                self.calls = []
            def invoke(self, op, op_id, params, **kwargs):
                self.calls.append((op, params, kwargs))
                if op == 'lab_tools_discover':
                    return {
                        'response': {
                            'schema': 'rea.lab-tools-response/1', 'version': '1', 'operation': op,
                            'operation_id': op_id, 'nonce': 'n', 'echo': 'e',
                            'observed_utc': '2026-11-22T20:00:00Z', 'host_name': 'DESKTOP-NJBULQ6',
                            'account': r'DESKTOP-NJBULQ6\rea-lab', 'elevated': True, 'powershell_version': '5.1',
                            'data': {'tools': [{
                                'id': 'strings', 'category': 'binary_analysis', 'state': 'available',
                                'resolved_path': strings_path, 'sha256': strings_sha, 'candidates': [],
                            }]},
                        },
                        'transport': {'mode': 'fake', 'template_sha256': 'e' * 64},
                    }
                return {
                    'response': {
                        'schema': 'rea.lab-tools-response/1', 'version': '1', 'operation': op,
                        'operation_id': op_id, 'nonce': 'n', 'echo': 'e',
                        'observed_utc': '2026-11-22T20:00:01Z', 'host_name': 'DESKTOP-NJBULQ6',
                        'account': r'DESKTOP-NJBULQ6\rea-lab', 'elevated': True, 'powershell_version': '5.1',
                        'data': {
                            'tool_id': params['tool_id'], 'args': params['args'],
                            'executable': kwargs['resolved_executable'],
                            'executable_sha256': self.return_sha,
                            'exit_code': 0, 'timed_out': False, 'elapsed_ms': 12,
                            'stdout': 'hello_world\n', 'stdout_bytes': 12, 'stdout_truncated': False,
                            'stdout_sha256': hashlib.sha256(b'hello_world\n').hexdigest(),
                            'stderr': '', 'stderr_bytes': 0, 'stderr_truncated': False,
                            'stderr_sha256': hashlib.sha256(b'').hexdigest(),
                        },
                    },
                    'transport': {'mode': 'fake', 'template_sha256': 'e' * 64},
                }

        class _FakeBase:
            capabilities = {'operations': {}, 'inventory': {'os': 'Windows', 'architecture': 'AMD64'}}
            worker_identity = {'worker_id': 'a' * 32, 'machine_id': machine}
            analysis_allowlist = frozenset()
            static_context = {}
            def bind(self, master):
                return True

        fake_tr = _FakeTransport()
        fresh_probe = _win10_pro_19045_probe()
        gos = build_guest_os_context(worker, os_probe=fresh_probe)
        tools = LabInterventionTools(
            None, binding, _FakeBase(), ssh_transport=fake_tr, guest_os_context=gos,
        )
        tools.lab = object()
        bridge = WindowsAnalysisBridge(tools, os_probe=fresh_probe, pinned_tool_hashes={'strings': strings_sha})

        # Build durable RunCoordinator with explicit analyst LAB geniş role grant
        prof = enrich_profile(_role_entries()[0]['profile'])
        roles = {
            r: {'profile': 'p1', 'mode': 'manual', 'locked': True, 'reasoning': copy.deepcopy(LEGACY),
                'calls': 2, 'full_intervention': (r == 'analyst'), 'rule': 'manual-pinned'}
            for r in ('planner', 'analyst', 'analyst-review', 'critic', 'semantic', 'critic-final')
        }
        grant = copy.deepcopy(AUTHORITY)
        grant['full_intervention'] = True
        role_policy = {
            'schema': ROLE_SCHEMA, 'target_sha256': self.target_sha, 'roles': roles,
            'profiles': {'p1': prof}, 'authority': grant,
            'transfer': {'allow_goal': False, 'allow_task_scope': False, 'allow_excerpts': False},
        }
        def _new_coord(tag, custom_tools):
            ev = EvidenceStore(self.root / f'state-{tag}.sqlite')
            self.addCleanup(ev.close)
            r = OperationRegistry()
            custom_tools.register_durable_operations(r)
            a = local_authority(r, machine)
            c = RunCoordinator(
                self.target, ev, r, a,
                configuration={
                    'goal': 'stage2 win triage ' + tag, 'lab_selection': binding,
                    'lab_guest_os': gos, 'role_policy': role_policy,
                },
                budgets={'tokens': 10000},
            )
            self.addCleanup(c.close)
            return c

        action = build_windows_triage_action('strings', target_path=r'C:\Work\sample.exe')
        params = {k: v for k, v in action.items() if k != 'operation'}

        # 1. Unauthorized role (planner without full_intervention) MUST fail closed
        c1 = _new_coord('unauth', tools)
        planner_dec = c1.master.record(
            'planner', 'agent_decision',
            {'role': 'planner', 'decision': {'actions': [action]}},
        )
        inv_unauth = Invocation('analysis.lab_tool_run', params, machine=machine, evidence_refs=(planner_dec,))
        with self.assertRaisesRegex(RecoveryRequired, 'LAB geniş'):
            c1.execute(
                'triage-unauth', inv_unauth,
                handler=lambda ctx, _p: (
                    setattr(ctx, 'decision_evidence', planner_dec),
                    bridge.run_static_triage(ctx, 'strings', target_path=r'C:\Work\sample.exe'),
                )[1],
            )

        # 2. Stale OS probe MUST fail closed before dispatch
        c2 = _new_coord('stale', tools)
        stale_dec = c2.master.record(
            'analyst', 'agent_decision',
            {'role': 'analyst', 'decision': {'actions': [action]}},
        )
        stale_bridge = WindowsAnalysisBridge(
            tools, os_probe=_win10_pro_19045_probe(observed_utc='2026-01-01T00:00:00Z'),
        )
        inv_stale = Invocation('analysis.lab_tool_run', params, machine=machine, evidence_refs=(stale_dec,))
        with self.assertRaisesRegex(RecoveryRequired, 'stale guest OS'):
            c2.execute(
                'triage-stale', inv_stale,
                handler=lambda ctx, _p: (
                    setattr(ctx, 'decision_evidence', stale_dec),
                    stale_bridge.run_static_triage(ctx, 'strings', target_path=r'C:\Work\sample.exe'),
                )[1],
            )

        # 3. Authorized analyst role executes cleanly with pinned SHA-256 and durable provenance receipt
        c3 = _new_coord('ok', tools)
        analyst_dec = c3.master.record(
            'analyst', 'agent_decision',
            {'role': 'analyst', 'decision': {'actions': [action]}},
        )
        inv_ok = Invocation('analysis.lab_tool_run', params, machine=machine, evidence_refs=(analyst_dec,))
        res = c3.execute(
            'triage-ok', inv_ok,
            handler=lambda ctx, _p: (
                setattr(ctx, 'decision_evidence', analyst_dec),
                bridge.run_static_triage(ctx, 'strings', target_path=r'C:\Work\sample.exe'),
            )[1],
        )
        self.assertEqual(res['provenance']['tool']['executable_sha256'], strings_sha)
        self.assertEqual(res['provenance']['tool']['resolved_path'], strings_path)
        self.assertEqual(res['provenance']['tool']['integration_state'], 'integrated')
        run_call = [c for c in fake_tr.calls if c[0] == 'lab_tool_run'][0]
        self.assertEqual(run_call[2]['expected_executable_sha256'], strings_sha)

        # 4. Tampered returned executable SHA-256 fails closed
        fake_tr.return_sha = 'f' * 64
        c4 = _new_coord('tamper', tools)
        tamper_dec = c4.master.record(
            'analyst', 'agent_decision',
            {'role': 'analyst', 'decision': {'actions': [action]}},
        )
        inv_tamper = Invocation('analysis.lab_tool_run', params, machine=machine, evidence_refs=(tamper_dec,))
        with self.assertRaisesRegex(RecoveryRequired, 'SHA-256 mismatch'):
            c4.execute(
                'triage-tamper', inv_tamper,
                handler=lambda ctx, _p: (
                    setattr(ctx, 'decision_evidence', tamper_dec),
                    bridge.run_static_triage(ctx, 'strings', target_path=r'C:\Work\sample.exe'),
                )[1],
            )


class Stage2LinuxWorkerAndPosixAdapterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='r2l-', dir='/tmp')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_posix_path_validation_and_passive_qga_honest_boundary(self):
        self.assertEqual(validate_posix_literal_path('/usr/bin/readelf'), '/usr/bin/readelf')
        self.assertTrue(is_trusted_posix_tool_path('/usr/bin/readelf', allowed_names=('readelf',)))
        self.assertFalse(is_trusted_posix_tool_path('/tmp/readelf', allowed_names=('readelf',)))
        self.assertFalse(is_trusted_posix_tool_path('/home/remnux/Downloads/gdb', allowed_names=('gdb',)))
        for bad in (r'C:\Windows\System32\cmd.exe', '/usr/bin/../tmp/x', '/usr/bin/a;id', 'relative/path'):
            with self.assertRaises(ValueError):
                validate_posix_literal_path(bad)

        # Linux OS probe refuses Windows Worker before SSH spawn
        with patch('rea_lab_linux_tools.bounded_process') as run_ssh:
            with self.assertRaisesRegex(RecoveryRequired, 'non-Linux'):
                probe_linux_guest_os({}, worker_identity={'os': 'Windows', 'architecture': 'AMD64'})
            run_ssh.assert_not_called()

        # Passive QGA inventory is strictly untrusted and never substitutes for authenticated Worker
        qga = parse_passive_qga_inventory(
            {'id': 'ubuntu', 'pretty-name': 'Ubuntu 24.04.3 LTS', 'version-id': '24.04',
             'kernel-release': '6.8.0-71-generic', 'machine': 'x86_64'},
            [{'name': 'lo', 'ip-addresses': [{'ip-address-type': 'ipv4', 'ip-address': '127.0.0.1'}]}],
            vm_meta={'node': 'pve', 'vmid': 114, 'name': 'REA-LINUX-LAB'},
        )
        self.assertEqual(qga['evidence_source'], 'proxmox_qga_passive_readonly')
        self.assertFalse(qga['trusted'])
        self.assertFalse(qga['worker_authenticated'])
        self.assertFalse(qga['execution_allowed'])
        self.assertTrue(qga['network_isolated_hint'])

        unauth_ctx = build_unauthenticated_guest_observation(
            evidence_source='proxmox_qga_passive_readonly',
            os_name='Linux', architecture='x86_64', distro='Ubuntu 24.04.3 LTS', kernel='6.8.0-71-generic',
        )
        self.assertFalse(unauth_ctx['trusted'])
        self.assertTrue(unauth_ctx['must_block_execution'])
        with self.assertRaises(RecoveryRequired):
            require_guest_os_adapter(unauth_ctx, 'linux_posix_tools')

    def test_linux_tool_reuse_classification_and_cross_os_rejection(self):
        worker = {'os': 'Linux', 'architecture': 'x86_64', 'worker_id': 'a' * 32, 'machine_id': 'b' * 32}
        raw = [
            {'id': 'readelf', 'category': 'binary_analysis', 'state': 'available',
             'resolved_path': '/usr/bin/readelf', 'sha256': '1' * 64, 'discovery_source': 'catalog_literal', 'candidates': []},
            {'id': 'gdb', 'category': 'debugger', 'state': 'available',
             'resolved_path': '/usr/bin/gdb', 'sha256': '2' * 64, 'discovery_source': 'catalog_literal', 'candidates': []},
            {'id': 'lldb', 'category': 'debugger', 'state': 'unavailable',
             'resolved_path': None, 'candidates': []},
            {'id': 'strings', 'category': 'binary_analysis', 'state': 'available',
             'resolved_path': '/tmp/strings', 'sha256': '3' * 64, 'discovery_source': 'trusted_path', 'candidates': []},
        ]
        sanitized = _sanitize_discovered_linux_tools(raw)
        by_s = {r['id']: r for r in sanitized}
        self.assertEqual(by_s['strings']['state'], 'blocked')

        policy = evaluate_lab_tool_reuse(
            {'supported': True, 'discovery_mode': 'linux_posix_trusted_v1', 'tools': sanitized,
             'host_name': 'remnux', 'account': 'remnux', 'elevated': False},
            worker_identity=worker,
            os_probe=_sample_linux_probe(),
        )
        self.assertTrue(policy['supported'])
        self.assertEqual(policy['discovery_adapter']['id'], 'linux-posix-catalog-v1')
        tmap = {t['id']: t for t in policy['tools']}
        self.assertEqual(tmap['readelf']['integration_state'], 'integrated')
        self.assertEqual(tmap['gdb']['integration_state'], 'installed_not_integrated')
        self.assertEqual(tmap['lldb']['integration_state'], 'unavailable')
        self.assertEqual(tmap['strings']['integration_state'], 'blocked')
        self.assertTrue(policy['selected_debugger']['authorization_gated'])
        self.assertEqual(adapter_kind_for_operation('analysis.linux_static_readelf'), 'linux_posix_tools')
        self.assertEqual(adapter_kind_for_operation('analysis.gdb_attach'), 'linux_debugger')

    def test_real_authenticated_linux_worker_bounded_static_adapter_end_to_end(self):
        # Controlled real ELF fixture (copy of /bin/true or python3 binary's own small ELF)
        src_elf = Path('/bin/true') if Path('/bin/true').is_file() else Path(sys.executable)
        sample = self.root / 'fixture.elf'
        shutil.copy2(src_elf, sample)
        target_sha = digest_file(sample)

        secret_file = self.root / 'worker.key'
        secret_file.write_text(secrets.token_hex(32) + '\n', encoding='utf-8')
        secret_file.chmod(0o600)

        store_dir = self.root / 'worker-state'
        store = LabStore(store_dir)
        _, registry = linux_static_backend()
        clients = {
            'operator': {
                'token_file': str(secret_file),
                'realm': 'operator',
                'targets': [target_sha],
                'operations': list(registry.operations),
            }
        }
        service = LabService(store, registry, {target_sha: str(sample)}, clients)
        sock_path = self.root / 'worker.sock'
        endpoint = 'unix:' + str(sock_path)
        server, cleanup = serve(service, endpoint)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close(), service.close(), store.close(), cleanup()))

        client_profile = {
            'endpoint': endpoint,
            'client_id': 'operator',
            'token_file': str(secret_file),
            'expected_worker_id': store.worker_id,
        }
        lab = LabTools(client_profile)
        self.addCleanup(lab.close)
        gos = build_guest_os_context(lab.capabilities['inventory'])
        self.assertEqual(gos['family'], 'linux')
        self.assertTrue(gos['trusted'])
        self.assertTrue(require_guest_os_adapter(gos, 'linux_posix_tools'))
        with self.assertRaises(RecoveryRequired):
            require_guest_os_adapter(gos, 'windows_lab_tools')
        with self.assertRaises(RecoveryRequired):
            require_guest_os_adapter(gos, 'linux_debugger')

        # Execute bounded linux_static_readelf & linux_static_strings via durable RunCoordinator
        ev_store = EvidenceStore(self.root / 'run.sqlite')
        self.addCleanup(ev_store.close)
        coord_reg = registry_for(lab)
        auth = local_authority(coord_reg, lab.capabilities['machine_id'])
        coord = RunCoordinator(
            sample, ev_store, coord_reg, auth,
            configuration={'goal': 'linux static check', 'lab_guest_os': gos},
            budgets={'tokens': 10000},
        )
        self.addCleanup(coord.close)
        parent_ref = coord.master.record('analyst', 'agent_decision', {'role': 'analyst', 'decision': {'actions': []}})
        act_readelf = {'operation': 'linux_static_readelf', 'section': 'headers', 'timeout_seconds': 15}
        inv_readelf = Invocation(
            'analysis.linux_static_readelf',
            {'section': 'headers', 'timeout_seconds': 15},
            machine=lab.capabilities['machine_id'],
            evidence_refs=(parent_ref,),
        )
        res_readelf = coord.execute(
            't-readelf', inv_readelf,
            handler=lambda ctx, _p: lab.record_result(ctx, act_readelf, lab.execute(ctx, act_readelf), parent_ref, ()),
        )
        self.assertEqual(res_readelf['engine'], 'linux-posix-static')
        self.assertFalse(res_readelf['target_executed'])
        self.assertTrue(res_readelf['provenance']['target_unchanged'])
        self.assertEqual(res_readelf['provenance']['target_sha256'], target_sha)
        self.assertIn('ELF', res_readelf['result']['stdout'])
        self.assertEqual(len(res_readelf['executable_sha256']), 64)
        self.assertIn('lab_completion', res_readelf)

        act_strings = {'operation': 'linux_static_strings', 'min_length': 6, 'max_lines': 10, 'timeout_seconds': 15}
        inv_strings = Invocation(
            'analysis.linux_static_strings',
            {'min_length': 6, 'max_lines': 10, 'timeout_seconds': 15},
            machine=lab.capabilities['machine_id'],
            evidence_refs=(parent_ref,),
        )
        res_strings = coord.execute(
            't-strings', inv_strings,
            handler=lambda ctx, _p: lab.record_result(ctx, act_strings, lab.execute(ctx, act_strings), parent_ref, ()),
        )
        self.assertLessEqual(len(res_strings['result']['stdout'].splitlines()), 10)
        self.assertEqual(digest_file(sample), target_sha)

        # Negative: tampered executable SHA-256 pin fails closed on Linux Worker
        _, bad_reg = linux_static_backend({'pinned_tool_hashes': {'readelf': '0' * 64}})
        bad_store = LabStore(self.root / 'bad-worker-state')
        bad_service = LabService(bad_store, bad_reg, {target_sha: str(sample)}, clients)
        bad_sock = self.root / 'bad-worker.sock'
        bad_srv, bad_clean = serve(bad_service, 'unix:' + str(bad_sock))
        bt = threading.Thread(target=bad_srv.serve_forever, daemon=True)
        bt.start()
        self.addCleanup(lambda: (bad_srv.shutdown(), bad_srv.server_close(), bad_service.close(), bad_store.close(), bad_clean()))
        bad_lab = LabTools({
            'endpoint': 'unix:' + str(bad_sock), 'client_id': 'operator',
            'token_file': str(secret_file), 'expected_worker_id': bad_store.worker_id,
        })
        self.addCleanup(bad_lab.close)
        bad_ev = EvidenceStore(self.root / 'bad-run.sqlite')
        self.addCleanup(bad_ev.close)
        bad_coord_reg = registry_for(bad_lab)
        bad_coord = RunCoordinator(
            sample, bad_ev, bad_coord_reg, local_authority(bad_coord_reg, bad_lab.capabilities['machine_id']),
            configuration={'goal': 'tamper test', 'lab_guest_os': gos},
            budgets={'tokens': 10000},
        )
        self.addCleanup(bad_coord.close)
        bad_parent = bad_coord.master.record('analyst', 'agent_decision', {'role': 'analyst', 'decision': {'actions': []}})
        with self.assertRaises(RecoveryRequired):
            bad_coord.execute(
                't-bad-readelf',
                Invocation(
                    'analysis.linux_static_readelf', {'section': 'headers', 'timeout_seconds': 15},
                    machine=bad_lab.capabilities['machine_id'], evidence_refs=(bad_parent,),
                ),
                handler=lambda ctx, _p: bad_lab.record_result(ctx, act_readelf, bad_lab.execute(ctx, act_readelf), bad_parent, ()),
            )


class Stage2GuiVm114AndVm116ExposureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='rea-stage2-gui-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.cfg = self.root / 'config'
        self.data = self.root / 'data'
        self.cfg.mkdir(mode=0o700)
        self.data.mkdir(mode=0o700)
        self.env_patch = patch.dict(os.environ, {
            'REHKC_CONFIG_DIR': str(self.cfg),
            'REHKC_DATA_DIR': str(self.data),
        })
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)
        self.catalog = ProfileCatalog(self.cfg / 'labs')
        self.associations = HypervisorAssociationStore(self.cfg / 'lab-associations')

    def _make_enrollment(self, name, worker_id):
        tok = self.root / (name + '.tok')
        tok.write_text(secrets.token_hex(32) + '\n', encoding='utf-8')
        tok.chmod(0o600)
        p = self.root / name
        p.write_text(json.dumps({
            'endpoint': 'https://127.0.0.1:9443/rpc',
            'client_id': 'operator',
            'token_file': str(tok),
            'expected_worker_id': worker_id,
        }), encoding='utf-8')
        p.chmod(0o600)
        return p

    def test_lab_dialog_distinguishes_vm116_and_vm114_switch_resets_and_blocks_unenrolled(self):
        fp = 'AA:' * 31 + 'AA'
        win_enr = self._make_enrollment('vm116.json', '1' * 32)
        cat_w = self.catalog.add(win_enr, 'VM116 REA-WIN10-LAB')
        _, loc_w, dig_w = enrollment(win_enr)
        assoc_116 = self.associations.save(build_association_record(
            label='VM116 REA-WIN10-LAB', endpoint='https://192.168.1.50:8006',
            tls=TlsTrustConfig(mode='pinned_sha256', fingerprint_sha256=fp),
            token_id='ankare@pve!readonly', node='pve', vmid=116, vm_name='REA-WIN10-LAB',
            worker={
                'enrollment_profile': str(win_enr), 'enrollment_sha256': dig_w, 'lab_id': loc_w,
                'expected_worker_id': '1' * 32, 'expected_machine_id': '2' * 32, 'catalog_sha256': cat_w['sha256'],
                'verified_os': 'Windows', 'verified_architecture': 'AMD64',
                'verified_product_family': 'Windows 10', 'verified_edition': 'Professional', 'verified_build': 19045,
            },
        ))
        assoc_114 = self.associations.save(build_association_record(
            label='VM114 REA-LINUX-LAB', endpoint='https://192.168.1.50:8006',
            tls=TlsTrustConfig(mode='pinned_sha256', fingerprint_sha256=fp),
            token_id='ankare@pve!readonly', node='pve', vmid=114, vm_name='REA-LINUX-LAB',
            worker=None,
        ))

        dialog = LabDialog(catalog=self.catalog, associations=self.associations, choose=True)
        self.addCleanup(dialog.close)
        dialog.show()
        QApplication.processEvents()

        # Both VM116 and VM114 appear distinctly
        labels = [dialog.profiles.itemText(i) for i in range(dialog.profiles.count())]
        self.assertTrue(any('pve/116' in lb and 'Worker bağlı' in lb for lb in labels), labels)
        self.assertTrue(any('pve/114' in lb and 'Worker kayıtlı değil' in lb for lb in labels), labels)

        # Select VM116 and verify Windows reply -> usable
        idx_116 = next(i for i in range(dialog.profiles.count()) if 'pve/116' in dialog.profiles.itemText(i))
        dialog.profiles.setCurrentIndex(idx_116)
        win_worker = {'worker_id': '1' * 32, 'machine_id': '2' * 32, 'manifest_sha256': '3' * 64,
                      'os': 'Windows', 'architecture': 'AMD64', 'operations': ['lab.file.sha256'], 'operations_sha256': '4' * 64}
        win_probe = _win10_pro_19045_probe()
        win_reply = {
            'lab_id': loc_w, 'enrollment_sha256': dig_w, 'ready': True, 'worker': win_worker,
            'guest_os_probe': win_probe, 'guest_os_context': build_guest_os_context(win_worker, os_probe=win_probe),
            'lab_tools': {'supported': True, 'host_name': 'DESKTOP-NJBULQ6', 'account': r'DESKTOP-NJBULQ6\rea-lab',
                          'elevated': True, 'powershell_version': '5.1', 'available': ['x64dbg_headless'], 'unavailable': ['windbg'], 'blocked': [],
                          'tools': [{'id': 'x64dbg_headless', 'category': 'debugger', 'state': 'available',
                                     'resolved_path': HEADLESS_STD_PATH, 'sha256': HEADLESS_STD_SHA256}]},
        }
        dialog._probe_seq += 1
        dialog._active_probe_seq = dialog._probe_seq
        with patch.object(dialog.probe, 'readAllStandardOutput', return_value=json.dumps(win_reply).encode()), \
             patch.object(dialog.probe, 'readAllStandardError', return_value=b''):
            dialog._finished(0, QProcess.NormalExit)
        self.assertTrue(dialog.use_button.isEnabled())
        self.assertIsNotNone(dialog.binding)

        # Switch to VM114 -> MUST immediately clear binding, disable use_button & test_button, show blocked
        idx_114 = next(i for i in range(dialog.profiles.count()) if 'pve/114' in dialog.profiles.itemText(i))
        dialog.profiles.setCurrentIndex(idx_114)
        QApplication.processEvents()
        self.assertIsNone(dialog.binding)
        self.assertFalse(dialog.use_button.isEnabled())
        self.assertFalse(dialog.test_button.isEnabled())
        self.assertIn('ENGELLİ', dialog.status.text())
        self.assertIn('pve/114', dialog.inventory.toPlainText())

        # Display unauthenticated SSH-only VM114 preview -> still blocked, use_button stays OFF
        preview = evaluate_unauthenticated_linux_inventory(
            {'supported': True, 'discovery_mode': 'linux_posix_trusted_v1', 'tools': [
                {'id': 'readelf', 'category': 'binary_analysis', 'state': 'available', 'resolved_path': '/usr/bin/readelf', 'sha256': 'a' * 64},
                {'id': 'gdb', 'category': 'debugger', 'state': 'available', 'resolved_path': '/usr/bin/gdb', 'sha256': 'b' * 64},
            ]},
            linux_os_probe=_sample_linux_probe(),
            vm_label='VM114 REA-LINUX-LAB',
        )
        dialog.show_unauthenticated_observation(preview)
        self.assertFalse(dialog.use_button.isEnabled())
        self.assertIsNone(dialog.binding)
        self.assertIn('ssh_readonly_probe_no_worker', dialog.status.text())
        self.assertIn('/usr/bin/readelf', dialog.inventory.toPlainText())
        self.assertIn('Worker KAYITLI DEĞİL', dialog.inventory.toPlainText())

    def test_goal_dialog_and_role_panel_linux_worker_disables_windows_controls(self):
        lin_enr = self._make_enrollment('vm114-worker.json', '5' * 32)
        _, loc_l, dig_l = enrollment(lin_enr)
        lin_worker = {'worker_id': '5' * 32, 'machine_id': '6' * 32, 'manifest_sha256': '7' * 64,
                      'os': 'Linux', 'architecture': 'x86_64',
                      'operations': ['analysis.linux_static_readelf'], 'operations_sha256': '8' * 64}
        gos = build_guest_os_context(lin_worker, os_probe=_sample_linux_probe())
        goal = GoalDialog()
        self.addCleanup(goal.close)
        goal._set_lab(
            {'profile': str(lin_enr), 'binding': {'lab_id': loc_l, 'enrollment_sha256': dig_l, 'worker': lin_worker}},
            ida=None,
            lab_tools={'supported': True, 'discovery_mode': 'linux_posix_trusted_v1',
                       'available': ['readelf', 'objdump', 'strings', 'gdb'], 'unavailable': ['lldb']},
            x64dbg_gui={'supported': False, 'gui_ready': False},
            hypervisor={'provider': 'proxmox', 'node': 'pve', 'vmid': 114},
            guest_os=gos,
        )
        self.assertFalse(goal.x64dbg_gui_enable.isEnabled())
        self.assertFalse(goal.ida_procedure.isEnabled())
        self.assertFalse(goal.ida_open.isEnabled())
        notice = goal.role_panel.lab_capability_notice.text()
        self.assertIn('Ubuntu 24.04.3 LTS', notice)
        self.assertIn('Proxmox pve/114', notice)
        self.assertIn('Linux LAB yürütme sınırı', notice)
        self.assertIn('Windows PowerShell/x64dbg kapalı', notice)

    def test_worker_onboarding_linux_ssh_worker_absent_stays_fail_closed(self):
        dlg = WorkerOnboardingDialog(catalog=self.catalog, suggested_label='VM114 REA-LINUX-LAB')
        self.addCleanup(dlg.close)
        idx = dlg.os_channel_combo.findData('linux_ssh')
        dlg.os_channel_combo.setCurrentIndex(idx)
        dlg._req_seq += 1
        dlg._on_discover_completed(dlg._req_seq, True, {
            'status': 'worker_absent',
            'os_family': 'linux',
            'evidence_source': 'ssh_readonly_probe_no_worker',
            'worker_authenticated': False,
            'host_os': _sample_linux_probe()['probe'],
            'guest_os_probe': _sample_linux_probe(),
            'lab_tools': {'supported': True, 'discovery_mode': 'linux_posix_trusted_v1',
                          'available': ['readelf', 'gdb'], 'unavailable': ['lldb'], 'blocked': [],
                          'tools': [
                              {'id': 'readelf', 'category': 'binary_analysis', 'state': 'available', 'resolved_path': '/usr/bin/readelf', 'sha256': '1' * 64},
                              {'id': 'gdb', 'category': 'debugger', 'state': 'available', 'resolved_path': '/usr/bin/gdb', 'sha256': '2' * 64},
                          ]},
            'candidates': [],
            'guidance': 'AnkaRe Linux Worker bulunamadı.',
        }, '')
        self.assertFalse(dlg.create_button.isEnabled())
        self.assertIn('Ubuntu 24.04.3 LTS', dlg.details_text.toPlainText())
        self.assertIn('ssh_readonly_probe_no_worker', dlg.details_text.toPlainText())


if __name__ == '__main__':
    unittest.main()
