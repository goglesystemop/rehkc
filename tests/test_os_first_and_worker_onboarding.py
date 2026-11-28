"""Hermetic unit, end-to-end CLI, and offscreen GUI tests for OS-First runtime gating & Worker onboarding."""
import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

os.environ['QT_QPA_PLATFORM'] = 'offscreen'
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))

from PyQt5.QtWidgets import QApplication

from rea_durable_analysis import local_authority, registry_for
from rea_lab_associations import (
    HypervisorAssociationStore,
    assert_no_secrets,
    build_association_record,
    evaluate_lab_tool_reuse,
    validate_association,
    verify_worker_matches_association,
)
from rea_lab_hypervisor import TlsTrustConfig
from rea_lab_onboarding import (
    WORKER_DISCOVER_TEMPLATE,
    create_sealed_ssh_enrollment,
    lookup_known_host_keys,
    probe_existing_worker_over_ssh,
    record_verified_host_key,
    ssh_key_fingerprint,
    worker_setup_guidance,
)
from rea_lab_os_context import (
    GUEST_OS_CONTEXT_SCHEMA,
    build_guest_os_context,
    canonical_guest_os_identity,
    check_guest_os_drift,
    classify_windows_version,
    format_guest_os_summary,
    os_probe_template_source,
    probe_windows_guest_os,
    require_guest_os_adapter,
    validate_windows_os_probe,
)
from rea_lab_relay_policy import HASH_BOOTSTRAP, PERMANENT_SCHEMA
from rea_lab_selection import ProfileCatalog, check_binding, enrollment
from rea_lab_ssh import ECHO, AccessBlocked, encode_fixed_template
from rea_lab_tools import (
    LabInterventionTools,
    _encode_lab_template,
    _sanitize_discovered_tools,
    discover_lab_tools,
    is_trusted_windows_tool_path,
)
from rea_lab_x64dbg_gui import X64DbgGuiController, discover_x64dbg_gui
from rea_llm_orchestration import main as cli_main
from rea_model_adapter import object_schema
from rea_operations import Invocation, Operation, OperationRegistry, fingerprint
from rea_orchestrator import EvidenceStore
from rea_run_coordinator import RunCoordinator
from rea_task_store import RecoveryRequired
from rehkc_goal_state import SCHEMA as GOAL_SCHEMA
from rehkc_goal_ui import GoalDialog
from rehkc_lab_ui import LabDialog
from rehkc_proxmox_wizard import ProxmoxWizardDialog
from rehkc_worker_onboarding import WorkerOnboardingDialog


def _write_private(path, doc):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2), encoding='utf-8')
    path.chmod(0o600)
    return path


def _sample_ssh_key_b64():
    return base64.b64encode(b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 ' + b'K' * 32).decode('ascii')


def _make_ssh_enrollment(root, *, lab_id=None, worker_id=None, machine_id=None):
    lab_id = lab_id or '1' * 32
    worker_id = worker_id or 'a' * 32
    machine_id = machine_id or 'b' * 32
    key_b64 = _sample_ssh_key_b64()
    fp = ssh_key_fingerprint(key_b64)
    kh = root / 'known_hosts'
    kh.write_text(f'192.168.1.104 ssh-ed25519 {key_b64}\n', encoding='utf-8')
    kh.chmod(0o600)
    reg_path = _write_private(root / f'{lab_id}-reg.json', {
        'schema': 'rea.lab-profile/1',
        'lab_id': lab_id,
        'machine_id': machine_id,
        'transport': {
            'mode': 'endpoint',
            'host': '192.168.1.104',
            'port': 22,
            'user': 'rea-lab',
            'known_hosts_file': str(kh),
            'host_key_sha256': fp,
            'launcher': 'powershell.exe',
        },
        'catalog': {
            'roots': ['C:\\'],
            'tools': [{'id': 'powershell', 'paths': [r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe']}],
            'services': ['sshd'],
            'processes': ['powershell'],
        },
        'authority': {
            'principal': 'operator',
            'operations': ['lab.host.inspect', 'lab.tools.discover', 'lab.services.inspect',
                           'lab.processes.inspect', 'lab.requirements.evaluate'],
            'privileges': ['user'],
        },
        'budgets': {
            'timeout_seconds': 30, 'ttl_seconds': 300, 'attempts': 2,
            'stdout_bytes': 2 * 1024 ** 2, 'stderr_bytes': 65536,
            'hash_file_bytes': 64 * 1024 ** 2, 'hash_total_bytes': 256 * 1024 ** 2,
        },
        'isolation_class': 'research_lab',
        'disposable': False,
        'unknown_executable_execution': False,
    })
    client_path = _write_private(root / f'{lab_id}-client.json', {
        'schema': PERMANENT_SCHEMA,
        'registry_profile': str(reg_path),
        'root': r'C:\ProgramData\REA-Lab-' + 'c' * 32,
        'manifest_sha256': '1' * 64,
        'relay_sha256': hashlib.sha256(HASH_BOOTSTRAP.encode()).hexdigest(),
        'client_profile_sha256': '2' * 64,
        'expected_worker_id': worker_id,
        'expected_machine_id': machine_id,
        'expected_worker_manifest': '3' * 64,
        'target_sha256': '4' * 64,
        'hash_helper_sha256': '5' * 64,
    })
    _, locator, digest = enrollment(client_path)
    return client_path, reg_path, kh, fp, locator, digest


def _win_probe_payload(*, version='10.0.19045', build='19045', ubr=5011, product_type=1,
                       caption='Microsoft Windows 10 Pro', edition_id='Professional',
                       display_version='22H2', product_name='Windows 10 Pro',
                       architecture='AMD64', host_name='VM116-WIN10'):
    cls = classify_windows_version(
        version=version, build=build, ubr=ubr, product_type=product_type,
        caption=caption, edition_id=edition_id, display_version=display_version,
        product_name=product_name,
    )
    return {
        'supported': True,
        'probe': {
            'schema': 'rea.lab-os-probe/1',
            'observed_utc': '2026-11-22T12:00:00Z',
            'powershell_version': '5.1.19041.3803',
            'powershell_edition': 'Desktop',
            'coverage': {'complete': True, 'truncated': False, 'errors': []},
            'os': 'Windows',
            'architecture': architecture,
            'arch_canonical': 'x64' if architecture == 'AMD64' else 'arm64' if architecture == 'ARM64' else 'x86',
            'host_name': host_name,
            'account': f'{host_name}\\rea-lab',
            'elevated': False,
            'cpu_count': 6,
            'ram_bytes': 8 * 1024 ** 3,
            'package_managers': {
                'choco': {'available': True, 'path': r'C:\ProgramData\chocolatey\bin\choco.exe'},
                'winget': {'available': False, 'path': None},
                'scoop': {'available': False, 'path': None},
            },
            'classification': cls,
        },
        'receipt': {
            'schema': 'rea.lab-os-probe-receipt/1',
            'receipt_sha256': '9' * 64,
        },
    }


class WindowsVersionClassificationTests(unittest.TestCase):
    def test_windows_10_vs_windows_11_vs_windows_server_and_unknown_build(self):
        # Windows 10 Pro
        w10 = classify_windows_version(
            version='10.0.19045', build='19045', ubr=5011, product_type=1,
            caption='Microsoft Windows 10 Pro', edition_id='Professional', display_version='22H2',
        )
        self.assertEqual(w10['product_family'], 'Windows 10')
        self.assertEqual(w10['edition'], 'Professional')
        self.assertEqual(w10['build'], 19045)
        self.assertEqual(w10['version_display'], '10.0.19045.5011')
        self.assertFalse(w10['is_server'])

        # Windows 11 Pro even when stale registry ProductName still says "Windows 10 Pro"
        w11 = classify_windows_version(
            version='10.0.22631', build=22631, ubr=4317, product_type=1,
            caption='Microsoft Windows 11 Pro', edition_id='Professional',
            display_version='23H2', product_name='Windows 10 Pro',
        )
        self.assertEqual(w11['product_family'], 'Windows 11')
        self.assertEqual(w11['build'], 22631)
        self.assertEqual(w11['version_display'], '10.0.22631.4317')

        # Windows 11 24H2 (build 26100, ProductType=1) vs Windows Server 2025 (same build 26100, ProductType=3)
        w11_24h2 = classify_windows_version(version='10.0.26100', build=26100, product_type=1, edition_id='Enterprise')
        srv_2025 = classify_windows_version(version='10.0.26100', build=26100, product_type=3, edition_id='ServerDatacenter')
        self.assertEqual(w11_24h2['product_family'], 'Windows 11')
        self.assertEqual(srv_2025['product_family'], 'Windows Server 2025')
        self.assertTrue(srv_2025['is_server'])

        # Windows Server 2022 and Domain Controller (ProductType=2)
        srv_2022 = classify_windows_version(version='10.0.20348', build=20348, product_type=3, caption='Microsoft Windows Server 2022 Standard')
        srv_dc = classify_windows_version(version='10.0.17763', build=17763, product_type=2, caption='Microsoft Windows Server 2019 Datacenter')
        self.assertEqual(srv_2022['product_family'], 'Windows Server 2022')
        self.assertEqual(srv_dc['product_family'], 'Windows Server 2019')

        # Conflicting ProductType=1 vs Server caption is flagged, not guessed
        conflict = classify_windows_version(version='10.0.20348', build=20348, product_type=1, caption='Microsoft Windows Server 2022')
        self.assertTrue(conflict['classification_conflict'])
        self.assertIn('conflicting', conflict['product_family'].lower())

        # Unknown build NEVER fabricates Windows 10 or Windows 11
        unk = classify_windows_version(version=None, build=None)
        self.assertEqual(unk['product_family'], 'Windows (build unknown)')
        self.assertIsNone(unk['build'])

    def test_templates_fit_within_openssh_budget(self):
        self.assertLessEqual(len(encode_fixed_template(os_probe_template_source())), 7600)
        self.assertLessEqual(len(_encode_lab_template(WORKER_DISCOVER_TEMPLATE.read_text(encoding='utf-8'))), 7600)

    def test_os_probe_refuses_non_windows_before_ssh(self):
        with patch('rea_lab_os_context.bounded_process') as run_ssh:
            with self.assertRaisesRegex(RecoveryRequired, 'non-Windows'):
                probe_windows_guest_os({}, worker_identity={'os': 'Linux', 'architecture': 'x86_64'})
            run_ssh.assert_not_called()

    def test_untrusted_proxmox_hint_cannot_override_worker_os(self):
        ctx = build_guest_os_context(
            {'os': 'Linux', 'architecture': 'x86_64', 'os_details': {'distro': 'Ubuntu 24.04', 'kernel': '6.8.0'}},
            hypervisor_hint={'provider': 'proxmox', 'node': 'pve1', 'vmid': 116, 'ostype': 'win10'},
        )
        self.assertEqual(ctx['family'], 'linux')
        self.assertEqual(ctx['product_family'], 'Ubuntu 24.04')
        self.assertEqual(ctx['adapters']['tool_discovery']['id'], 'linux-posix-catalog-v1')
        self.assertTrue(require_guest_os_adapter(ctx, 'linux_posix_tools'))
        with self.assertRaises(RecoveryRequired):
            require_guest_os_adapter(ctx, 'windows_lab_tools')
        with self.assertRaises(RecoveryRequired):
            require_guest_os_adapter(ctx, 'windows_x64dbg_gui')
        with self.assertRaises(RecoveryRequired):
            require_guest_os_adapter(ctx, 'linux_debugger')

    def test_drift_detection_blocks_build_and_os_changes(self):
        w10_ctx = build_guest_os_context(
            {'os': 'Windows', 'architecture': 'AMD64'},
            os_probe=_win_probe_payload(version='10.0.19045', build='19045'),
        )
        w11_ctx = build_guest_os_context(
            {'os': 'Windows', 'architecture': 'AMD64'},
            os_probe=_win_probe_payload(version='10.0.22631', build='22631', caption='Microsoft Windows 11 Pro'),
        )
        unk_build_ctx = build_guest_os_context({'os': 'Windows', 'architecture': 'AMD64'})
        self.assertTrue(check_guest_os_drift(canonical_guest_os_identity(w10_ctx), w10_ctx))
        with self.assertRaisesRegex(RecoveryRequired, 'build changed'):
            check_guest_os_drift(canonical_guest_os_identity(w10_ctx), w11_ctx)
        with self.assertRaisesRegex(RecoveryRequired, 'could not be re-verified'):
            check_guest_os_drift(canonical_guest_os_identity(w10_ctx), unk_build_ctx)


class RuntimeAndCliEnforcementTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='rea-os-first-cli-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.target = self.root / 'sample.exe'
        self.target.write_bytes(b'MZ' + b'\x00' * 126)
        self.target_sha = hashlib.sha256(self.target.read_bytes()).hexdigest()
        self.state = self.root / 'state.sqlite'

    def _role_policy_file(self, *, full_intervention=True):
        from rea_model_capabilities import LEGACY, enrich_profile
        from rea_role_policy import AUTHORITY, SCHEMA as ROLE_SCHEMA
        from test_role_panel import entries
        prof = enrich_profile(entries()[0]['profile'])
        roles = {}
        for r in ('planner', 'analyst', 'analyst-review', 'critic', 'semantic', 'critic-final'):
            roles[r] = {
                'profile': 'p1', 'mode': 'manual', 'locked': True, 'reasoning': copy.deepcopy(LEGACY),
                'calls': 2, 'full_intervention': (full_intervention and r == 'analyst'),
                'rule': 'manual-pinned',
            }
        grant = copy.deepcopy(AUTHORITY)
        grant['full_intervention'] = full_intervention
        doc = {
            'schema': ROLE_SCHEMA,
            'target_sha256': self.target_sha,
            'roles': roles,
            'profiles': {'p1': prof},
            'authority': grant,
            'transfer': {'allow_goal': False, 'allow_task_scope': False, 'allow_excerpts': False},
        }
        return _write_private(self.root / 'role-policy.json', doc)

    def test_windows_adapters_fail_closed_for_linux_darwin_and_arm64(self):
        linux_binding = {'lab_id': '1' * 32, 'enrollment_sha256': '2' * 64,
                         'worker': {'worker_id': 'a' * 32, 'machine_id': 'b' * 32, 'os': 'Linux', 'architecture': 'x86_64'}}
        arm64_binding = {'lab_id': '1' * 32, 'enrollment_sha256': '2' * 64,
                         'worker': {'worker_id': 'a' * 32, 'machine_id': 'b' * 32, 'os': 'Windows', 'architecture': 'ARM64'}}
        with self.assertRaisesRegex(RecoveryRequired, 'non-Windows'):
            discover_lab_tools({}, worker_identity=linux_binding['worker'])
        with self.assertRaisesRegex(RecoveryRequired, 'non-Windows'):
            discover_x64dbg_gui({}, worker_identity=linux_binding['worker'])
        with self.assertRaisesRegex(RecoveryRequired, 'non-Windows'):
            LabInterventionTools(None, linux_binding, object(), ssh_transport=object())
        with self.assertRaisesRegex(RecoveryRequired, 'non-Windows'):
            X64DbgGuiController(linux_binding, object())
        with self.assertRaisesRegex(RecoveryRequired, 'x86/x64'):
            X64DbgGuiController(arm64_binding, object())

    def test_run_coordinator_blocks_windows_op_on_linux_guest_before_discover_or_handler(self):
        evidence = EvidenceStore(self.state)
        self.addCleanup(evidence.close)
        discovered = []
        handled = []
        reg = OperationRegistry()
        reg.register(Operation(
            'analysis.lab_terminal_exec', '1', object_schema({'interpreter': {'type': 'string'}}),
            lambda ctx, p: handled.append(p),
            effect='temporary', resource='lab-tools',
            discover=lambda m, i: (discovered.append(i), {'ready': True})[1],
        ))
        linux_os = canonical_guest_os_identity(build_guest_os_context({'os': 'Linux', 'architecture': 'x86_64'}))
        machine = 'b' * 32
        auth = local_authority(reg, machine)
        coord = RunCoordinator(
            self.target, evidence, reg, auth,
            configuration={'goal': 'test', 'lab_guest_os': linux_os},
            budgets={'tokens': 10000},
        )
        try:
            inv = Invocation('analysis.lab_terminal_exec', {'interpreter': 'powershell'}, machine=machine)
            with self.assertRaisesRegex(RecoveryRequired, 'non-Windows'):
                coord.execute('t1', inv)
            self.assertEqual(discovered, [])
            self.assertEqual(handled, [])
        finally:
            coord.close()

    def test_cli_blocks_linux_and_darwin_before_tool_construction_or_dispatch(self):
        client_path, _, _, _, locator, digest = _make_ssh_enrollment(self.root)
        linux_worker = {
            'worker_id': 'a' * 32, 'machine_id': 'b' * 32, 'manifest_sha256': '3' * 64,
            'os': 'Linux', 'architecture': 'x86_64', 'operations': ['analysis.ghidra_decompile'],
            'operations_sha256': '6' * 64,
            'os_details': {'os': 'Linux', 'distro': 'Debian 12', 'kernel': '6.1.0'},
        }
        binding_file = _write_private(self.root / 'lab-selection.json', {
            'profile': str(client_path),
            'binding': {'lab_id': locator, 'enrollment_sha256': digest, 'worker': linux_worker},
        })
        role_file = self._role_policy_file(full_intervention=True)
        live_reply = {'lab_id': locator, 'enrollment_sha256': digest, 'worker': linux_worker, 'ready': True}

        with patch('rea_lab_selection.inspect', return_value=live_reply), \
             patch('rea_lab_tools.LabInterventionTools.from_selected_lab') as lit, \
             patch('rea_lab_x64dbg_gui.discover_x64dbg_gui') as gdisc:
            with self.assertRaisesRegex(RecoveryRequired, 'non-Windows'):
                cli_main([
                    str(self.target), '--state', str(self.state), '--goal', 'Inspect on Linux LAB',
                    '--lab-config', str(client_path), '--lab-binding', str(binding_file),
                    '--role-policy', str(role_file), '--durable', '--model', 'fixture-model',
                ])
            lit.assert_not_called()
            gdisc.assert_not_called()

        # Darwin / macOS refused even for static-only LAB runs
        darwin_worker = dict(linux_worker, os='Darwin', architecture='ARM64', os_details={'os': 'Darwin', 'version': '14.5'})
        binding_file_mac = _write_private(self.root / 'lab-selection-mac.json', {
            'profile': str(client_path),
            'binding': {'lab_id': locator, 'enrollment_sha256': digest, 'worker': darwin_worker},
        })
        mac_reply = {'lab_id': locator, 'enrollment_sha256': digest, 'worker': darwin_worker, 'ready': True}
        with patch('rea_lab_selection.inspect', return_value=mac_reply), \
             patch('rea_lab_selection.static_tools') as st_mock:
            with self.assertRaisesRegex(RecoveryRequired, 'unsupported'):
                cli_main([
                    str(self.target), '--state', str(self.state), '--goal', 'Inspect on macOS LAB',
                    '--lab-config', str(client_path), '--lab-binding', str(binding_file_mac),
                    '--durable', '--model', 'fixture-model',
                ])
            st_mock.assert_not_called()

    def test_cli_end_to_end_windows10_association_evidence_and_resume_drift_block(self):
        client_path, _, _, _, locator, digest = _make_ssh_enrollment(self.root)
        win_worker = {
            'worker_id': 'a' * 32, 'machine_id': 'b' * 32, 'manifest_sha256': '3' * 64,
            'os': 'Windows', 'architecture': 'AMD64', 'operations': ['analysis.ghidra_decompile'],
            'operations_sha256': '6' * 64,
        }
        binding = {'lab_id': locator, 'enrollment_sha256': digest, 'worker': win_worker}
        binding_file = _write_private(self.root / 'lab-selection-win.json', {
            'profile': str(client_path), 'binding': binding,
        })
        assoc = build_association_record(
            label='VM116 Win10',
            endpoint='https://192.168.1.50:8006',
            tls=TlsTrustConfig(mode='pinned_sha256', fingerprint_sha256='AA:' * 31 + 'AA'),
            token_id='audit@pve!ro',
            node='pve1', vmid=116, vm_name='win10-lab',
            worker={
                'enrollment_profile': str(client_path),
                'enrollment_sha256': digest,
                'lab_id': locator,
                'expected_worker_id': 'a' * 32,
                'expected_machine_id': 'b' * 32,
                'catalog_sha256': digest,
                'verified_os': 'Windows',
                'verified_architecture': 'AMD64',
                'verified_product_family': 'Windows 10',
                'verified_edition': 'Professional',
                'verified_version': '10.0.19045.5011',
                'verified_build': 19045,
            },
        )
        assoc_file = _write_private(self.root / 'lab-association.json', assoc)

        # Mismatched association (wrong expected_machine_id) blocked BEFORE static_tools/RunCoordinator
        bad_assoc = copy.deepcopy(assoc)
        bad_assoc['worker']['expected_machine_id'] = 'f' * 32
        bad_assoc_file = _write_private(self.root / 'bad-assoc.json', bad_assoc)
        live_reply = {'lab_id': locator, 'enrollment_sha256': digest, 'worker': win_worker, 'ready': True}
        win10_probe = _win_probe_payload(version='10.0.19045', build='19045', ubr=5011)

        with patch('rea_lab_selection.inspect', return_value=live_reply), \
             patch('rea_lab_os_context.probe_windows_guest_os', return_value=win10_probe), \
             patch('rea_lab_selection.static_tools') as st_mock:
            with self.assertRaisesRegex(ValueError, 'Makine ID'):
                cli_main([
                    str(self.target), '--state', str(self.state), '--goal', 'Inspect PE',
                    '--lab-config', str(client_path), '--lab-binding', str(binding_file),
                    '--lab-association', str(bad_assoc_file),
                    '--durable', '--model', 'fixture-model',
                ])
            st_mock.assert_not_called()

        # Valid Windows 10 run succeeds, seals lab_guest_os + lab_association, records lab_guest_os_context evidence
        class FakeStaticLab:
            sandbox = None
            input_scope = None
            engine = 'lab-worker:' + 'a' * 32
            analysis_allowlist = frozenset({'analysis.ghidra_decompile'})
            capabilities = {'operations': {'analysis.ghidra_decompile': {}}}
            worker_identity = {'protocol': 'rea.lab/1', 'worker_id': 'a' * 32, 'machine_id': 'b' * 32, 'manifest_sha256': '3' * 64}
            static_context = {'lab_id': locator, 'worker_id': 'a' * 32, 'machine_id': 'b' * 32,
                              'os': 'Windows', 'architecture': 'AMD64', 'operations': ['analysis.ghidra_decompile']}
            lab = object()
            def bind(self, m): return True
            def close(self): return True
            def register_durable_operations(self, reg):
                reg.register(Operation('analysis.ghidra_decompile', '1',
                    object_schema({'procedure': {'type': 'string'}}),
                    lambda ctx, p: {'engine': 'ghidra', 'text': 'ok'},
                    discover=lambda m, i: {'ready': True}))

        seen_inputs = []
        def fake_complete(self_model, messages, schema, **_):
            body = json.loads(messages[-1]['content'])
            seen_inputs.append(body)
            refs = [e['id'] for e in body['evidence']]
            return {'value': {'rationale': 'Observed OS', 'hypotheses': [], 'evidence_refs': refs,
                              'actions': [], 'assessment': 'insufficient'},
                    'model': 'fixture-model', 'transport': {'provider': 'fixture'}, 'usage': {}}

        import io
        buf = io.StringIO()
        with patch('rea_lab_selection.inspect', return_value=live_reply), \
             patch('rea_lab_os_context.probe_windows_guest_os', return_value=win10_probe), \
             patch('rea_lab_selection.static_tools', return_value=FakeStaticLab()), \
             patch('rea_model_adapter.LocalModelAdapter.complete', fake_complete), \
             patch('sys.stdout', buf):
            cli_main([
                str(self.target), '--state', str(self.state), '--goal', 'Inspect PE on VM116',
                '--lab-config', str(client_path), '--lab-binding', str(binding_file),
                '--lab-association', str(assoc_file),
                '--durable', '--rounds', '1', '--model', 'fixture-model',
            ])
        report = json.loads(buf.getvalue())
        run_id = report['run_id']
        ev_kinds = [e['kind'] for e in report['evidence']]
        self.assertIn('lab_guest_os_context', ev_kinds)
        gos_ev = next(e['payload'] for e in report['evidence'] if e['kind'] == 'lab_guest_os_context')
        self.assertEqual(gos_ev['product_family'], 'Windows 10')
        self.assertEqual(gos_ev['build'], 19045)
        self.assertEqual(gos_ev['probe_receipt_sha256'], '9' * 64)
        self.assertTrue(any('Windows 10' in (inp.get('lab_context', {}).get('guest_os_summary', '')) for inp in seen_inputs))

        # Mark run paused in SQLite, then attempt --resume when live VM upgraded/swapped to Windows 11 -> MUST BLOCK!
        import sqlite3
        con = sqlite3.connect(self.state)
        con.execute("UPDATE durable_runs SET state='paused' WHERE id=?", (run_id,))
        con.commit()
        con.close()

        win11_probe = _win_probe_payload(version='10.0.22631', build='22631', ubr=4317, caption='Microsoft Windows 11 Pro')
        with patch('rea_lab_selection.inspect', return_value=live_reply), \
             patch('rea_lab_os_context.probe_windows_guest_os', return_value=win11_probe), \
             patch('rea_lab_selection.static_tools') as st_mock:
            with self.assertRaises((RecoveryRequired, ValueError)):
                cli_main([
                    str(self.target), '--state', str(self.state), '--goal', 'Inspect PE on VM116',
                    '--lab-config', str(client_path), '--lab-binding', str(binding_file),
                    '--lab-association', str(assoc_file),
                    '--resume', run_id, '--rounds', '1', '--model', 'fixture-model',
                ])
            st_mock.assert_not_called()

    def test_local_non_lab_analysis_has_no_false_os_gate_failure(self):
        from rea_durable_analysis import static_tasks
        evidence = EvidenceStore(self.state)
        self.addCleanup(evidence.close)
        reg = registry_for()
        coord = RunCoordinator(self.target, evidence, reg, local_authority(reg),
                               configuration={'goal': 'local static'}, budgets={'tokens': 1000})
        try:
            self.assertIsNone(coord.guest_os_context)
            res = coord.master.run(static_tasks())
            self.assertEqual(res['status'], 'completed')
        finally:
            coord.close()


class GuidedWorkerOnboardingAndToolDiscoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='rea-onboard-test-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.catalog = ProfileCatalog(self.root / 'labs')

    def test_host_key_explicit_verification_and_no_silent_tofu(self):
        key_b64 = _sample_ssh_key_b64()
        fp = ssh_key_fingerprint(key_b64)
        kh = self.root / 'private_known_hosts'
        # Wrong expected fingerprint MUST fail before writing
        with self.assertRaises(ValueError):
            record_verified_host_key(
                kh, host_lookup='192.168.1.104', key_type='ssh-ed25519',
                key_base64=key_b64, expected_fingerprint='SHA256:' + 'A' * 43,
            )
        self.assertFalse(kh.exists())
        # Confirmed fingerprint writes 0o600 known_hosts
        saved = record_verified_host_key(
            kh, host_lookup='192.168.1.104', key_type='ssh-ed25519',
            key_base64=key_b64, expected_fingerprint=fp,
        )
        self.assertEqual(saved['fingerprint_sha256'], fp)
        self.assertEqual(stat.S_IMODE(kh.stat().st_mode), 0o600)
        found = lookup_known_host_keys(mode='endpoint', host='192.168.1.104', port=22, known_hosts_file=str(kh))
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]['fingerprint_sha256'], fp)

        # Unpinned host key MUST block probe_existing_worker_over_ssh before spawning ssh
        with patch('rea_lab_onboarding.bounded_process') as bp:
            # First call is ssh-keygen -F returning mismatch
            bp.return_value = (0, f'192.168.1.104 ssh-ed25519 {key_b64}\n'.encode(), b'')
            with self.assertRaisesRegex(AccessBlocked, 'sessiz TOFU'):
                probe_existing_worker_over_ssh(
                    mode='endpoint', host='192.168.1.104', port=22, user='rea-lab',
                    known_hosts_file=str(kh), host_key_sha256='SHA256:' + 'B' * 43,
                )
            self.assertEqual(bp.call_count, 1)  # ONLY ssh-keygen, NEVER ssh!

    def test_sealed_ssh_enrollment_generation_permissions_and_failure_cleanup(self):
        key_b64 = _sample_ssh_key_b64()
        fp = ssh_key_fingerprint(key_b64)
        kh = self.root / 'known_hosts'
        record_verified_host_key(
            kh, host_lookup='192.168.1.104', key_type='ssh-ed25519',
            key_base64=key_b64, expected_fingerprint=fp,
        )
        transport = {
            'mode': 'endpoint', 'host': '192.168.1.104', 'port': 22, 'user': 'rea-lab',
            'known_hosts_file': str(kh), 'host_key_sha256': fp, 'launcher': 'powershell.exe',
        }
        cand = {
            'schema': PERMANENT_SCHEMA,
            'root': r'C:\ProgramData\REA-Lab-' + 'd' * 32,
            'manifest_sha256': '1' * 64,
            'relay_sha256': hashlib.sha256(HASH_BOOTSTRAP.encode()).hexdigest(),
            'client_profile_sha256': '2' * 64,
            'expected_worker_id': 'a' * 32,
            'expected_machine_id': 'b' * 32,
            'expected_worker_manifest': '3' * 64,
            'target_sha256': '4' * 64,
            'hash_helper_sha256': '5' * 64,
        }
        out_dir = self.root / 'lab-enrollments'

        # 1. Live inspect failure cleans up generated files (no orphan/unverified enrollment)
        def fail_inspect(path):
            raise RecoveryRequired('Worker pipe offline')

        with self.assertRaises(RecoveryRequired):
            create_sealed_ssh_enrollment(
                label='ShouldCleanUp', transport=transport, candidate=cand,
                catalog=self.catalog, storage_dir=out_dir, verify_live=True, inspector=fail_inspect,
            )
        self.assertEqual(list(out_dir.glob('*.json')), [])
        self.assertEqual(self.catalog.entries(), [])

        # 2. Successful live inspect creates 0o600 secret-free files, passes SshLabTransport & ProfileCatalog.add
        def ok_inspect(path):
            _, loc, dig = enrollment(path)
            return {
                'lab_id': loc, 'enrollment_sha256': dig, 'ready': True,
                'worker': {'worker_id': 'a' * 32, 'machine_id': 'b' * 32, 'manifest_sha256': '3' * 64,
                           'os': 'Windows', 'architecture': 'AMD64', 'operations': ['lab.file.sha256'],
                           'operations_sha256': '6' * 64},
            }

        res = create_sealed_ssh_enrollment(
            label='VM116 Guided', transport=transport, candidate=cand,
            catalog=self.catalog, storage_dir=out_dir, provider_reference='pve1/116',
            verify_live=True, inspector=ok_inspect,
        )
        reg_p = Path(res['registry_path'])
        cli_p = Path(res['client_path'])
        self.assertEqual(stat.S_IMODE(reg_p.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(cli_p.stat().st_mode), 0o600)
        assert_no_secrets(json.loads(reg_p.read_text()))
        assert_no_secrets(json.loads(cli_p.read_text()))
        self.assertEqual(len(self.catalog.entries()), 1)
        self.assertEqual(self.catalog.entries()[0]['label'], 'VM116 Guided')

    def test_trusted_tool_discovery_rejects_path_injection_and_wrong_binary(self):
        # Trusted roots + matching exe name accepted
        self.assertTrue(is_trusted_windows_tool_path(r'C:\Program Files\IDA Pro 9.2\idat.exe', allowed_exe_names=('idat.exe', 'ida.exe')))
        self.assertTrue(is_trusted_windows_tool_path(r'C:\ProgramData\chocolatey\bin\x64dbg.exe', allowed_exe_names=('x64dbg.exe',)))
        self.assertTrue(is_trusted_windows_tool_path(r'C:\Python312\python.exe', allowed_exe_names=('python.exe',)))
        # Untrusted roots / PATH injection / wrong binary rejected
        for bad in (
            r'C:\Users\rea-lab\Downloads\x64dbg.exe',
            r'C:\Temp\x64dbg.exe',
            r'C:\Users\rea-lab\Desktop\x64dbg.exe',
            r'C:\Windows\Temp\x64dbg.exe',
            r'C:\Program Files\Evil\notepad.exe',  # wrong binary name
            r'\\attacker\share\x64dbg.exe',
            r'C:\PROGRA~1\x64dbg\x64dbg.exe',
        ):
            self.assertFalse(is_trusted_windows_tool_path(bad, allowed_exe_names=('x64dbg.exe',)), bad)

        sanitized = _sanitize_discovered_tools([
            {'id': 'x64dbg', 'state': 'available', 'resolved_path': r'C:\Users\rea-lab\Downloads\x64dbg.exe', 'discovery_source': 'trusted_path'},
            {'id': 'ida', 'state': 'available', 'resolved_path': r'C:\Program Files\IDA Pro 9.2\idat.exe', 'discovery_source': 'uninstall_registry', 'version': '9.2'},
            {'id': 'capa', 'state': 'unavailable', 'resolved_path': None},
        ])
        by_id = {r['id']: r for r in sanitized}
        self.assertEqual(by_id['x64dbg']['state'], 'blocked')
        self.assertIsNone(by_id['x64dbg']['resolved_path'])
        self.assertEqual(by_id['ida']['state'], 'available')
        self.assertEqual(by_id['ida']['discovery_source'], 'uninstall_registry')

        policy = evaluate_lab_tool_reuse(
            {'supported': True, 'tools': sanitized},
            worker_identity={'os': 'Windows', 'architecture': 'AMD64', 'machine_id': 'b' * 32},
            os_probe=_win_probe_payload(version='10.0.22631', build='22631', caption='Microsoft Windows 11 Pro'),
        )
        self.assertEqual(policy['guest_os']['product_family'], 'Windows 11')
        self.assertIn('choco', policy['guest_os']['package_managers'])
        self.assertFalse(policy['general_auto_installer_implemented'])
        tools_by_id = {t['id']: t for t in policy['tools']}
        self.assertEqual(tools_by_id['ida']['decision'], 'reuse_installed')
        self.assertFalse(tools_by_id['ida']['download_required'])
        self.assertEqual(tools_by_id['ida']['discovery_source'], 'uninstall_registry')
        self.assertEqual(tools_by_id['capa']['decision'], 'install_required')
        self.assertIn('Kurulum gerekiyor', tools_by_id['capa']['status_label'])

    def test_gui_dialogs_expose_guided_worker_onboarding_and_linux_fail_closed(self):
        dlg = WorkerOnboardingDialog(catalog=self.catalog, suggested_label='Test VM')
        self.addCleanup(dlg.close)
        # Linux channel uses POSIX launcher (never PowerShell) and keeps creation fail-closed without verified Worker
        idx = dlg.os_channel_combo.findData('linux_ssh')
        self.assertGreaterEqual(idx, 0)
        dlg.os_channel_combo.setCurrentIndex(idx)
        self.assertFalse(dlg.create_button.isEnabled())
        self.assertEqual(dlg.launcher_combo.currentData(), '/bin/sh')
        self.assertIn('fail-closed', dlg.details_text.toPlainText().lower())

        # ProxmoxWizardDialog & LabDialog expose guided onboarding buttons (no manual JSON required)
        assoc_store = HypervisorAssociationStore(self.root / 'lab-associations')
        wiz = ProxmoxWizardDialog(catalog=self.catalog, associations=assoc_store)
        self.addCleanup(wiz.close)
        self.assertTrue(hasattr(wiz, 'guided_onboard_button'))
        self.assertIn('Rehberli Worker', wiz.guided_onboard_button.text())
        self.assertNotIn('manuel oluşturup', wiz.unenrolled_guide.text())

        lab_dlg = LabDialog(catalog=self.catalog, associations=assoc_store, choose=True)
        self.addCleanup(lab_dlg.close)
        self.assertTrue(hasattr(lab_dlg, 'worker_onboard_button'))
        self.assertIn('Sihirbaz', lab_dlg.worker_onboard_button.text())

    def test_goal_dialog_offline_reopen_preserves_legacy_and_verifies_lab_association(self):
        client_path, _, _, _, locator, digest = _make_ssh_enrollment(self.root)
        target = self.root / 'bin.exe'
        target.write_bytes(b'MZ' + b'\x00' * 64)
        selection = {
            'profile': str(client_path),
            'binding': {
                'lab_id': locator, 'enrollment_sha256': digest,
                'worker': {'worker_id': 'a' * 32, 'machine_id': 'b' * 32, 'manifest_sha256': '3' * 64,
                           'os': 'Windows', 'architecture': 'AMD64', 'operations': ['lab.file.sha256'],
                           'operations_sha256': '6' * 64},
            },
        }
        assoc = build_association_record(
            label='VM116 Offline Test',
            endpoint='https://192.168.1.50:8006',
            tls=TlsTrustConfig(mode='pinned_sha256', fingerprint_sha256='AA:' * 31 + 'AA'),
            token_id='audit@pve!ro',
            node='pve1', vmid=116, vm_name='win10-lab',
            worker={
                'enrollment_profile': str(client_path), 'enrollment_sha256': digest, 'lab_id': locator,
                'expected_worker_id': 'a' * 32, 'expected_machine_id': 'b' * 32, 'catalog_sha256': digest,
                'verified_os': 'Windows', 'verified_architecture': 'AMD64',
            },
        )
        # 1. Legacy run.json (no lab_association) reopens with 0 network sockets
        legacy_dir = self.root / 'legacy-job'
        legacy_dir.mkdir(mode=0o700)
        _write_private(legacy_dir / 'lab-selection.json', selection)
        legacy_run = _write_private(legacy_dir / 'run.json', {
            'schema': GOAL_SCHEMA, 'target': str(target), 'engine': '', 'goal': 'Legacy reopen',
            'provider': 'lmstudio', 'base': 'http://127.0.0.1:1234', 'model': 'm', 'cloud_model': '',
            'run_id': None, 'lab_selection': selection,
        })
        # 2. New run.json WITH lab_association reopens with 0 network sockets
        new_dir = self.root / 'assoc-job'
        new_dir.mkdir(mode=0o700)
        _write_private(new_dir / 'lab-selection.json', selection)
        _write_private(new_dir / 'lab-association.json', assoc)
        new_run = _write_private(new_dir / 'run.json', {
            'schema': GOAL_SCHEMA, 'target': str(target), 'engine': '', 'goal': 'Assoc reopen',
            'provider': 'lmstudio', 'base': 'http://127.0.0.1:1234', 'model': 'm', 'cloud_model': '',
            'run_id': None, 'lab_selection': selection,
            'lab_association': assoc, 'lab_association_sha256': fingerprint(assoc),
        })

        with patch.object(socket.socket, 'connect', side_effect=AssertionError('Offline reopen must open 0 sockets')):
            gd = GoalDialog()
            self.addCleanup(gd.close)
            gd.open_record(legacy_run)
            self.assertEqual(gd.record['goal'], 'Legacy reopen')
            gd.open_record(new_run)
            self.assertEqual(gd.record['goal'], 'Assoc reopen')
            self.assertIn('Proxmox pve1/116', gd.lab_status.text())

            # Tampered lab-association.json must be rejected
            bad_assoc = copy.deepcopy(assoc)
            bad_assoc['vm']['vmid'] = 999
            _write_private(new_dir / 'lab-association.json', bad_assoc)
            gd.open_record(new_run)
            self.assertIn('açılamadı', gd.status_label.text())

    def test_qa_regressions_arch_no_fabrication_and_legacy_worker_bind(self):
        from rea_lab_os_context import normalize_architecture
        from rea_lab_tools import LabInterventionTools
        from rea_lab_x64dbg_gui import X64DbgGuiController

        # 1. Architecture normalization precision
        self.assertEqual(normalize_architecture('aarch64 64-bit')[1], 'arm64')
        self.assertEqual(normalize_architecture('64-bit RISC-V')[1], 'unsupported')
        self.assertEqual(normalize_architecture('32-bit ARM')[1], 'arm')
        self.assertEqual(normalize_architecture('AMD64')[1], 'x64')
        self.assertEqual(normalize_architecture('64-bit')[1], 'x64')

        # 2. No silent AMD64 fabrication when architecture is missing
        missing_arch_binding = {
            'lab_id': 'a' * 32, 'enrollment_sha256': 'b' * 64,
            'worker': {'worker_id': 'c' * 32, 'machine_id': 'd' * 32, 'manifest_sha256': 'e' * 64,
                       'os': 'Windows', 'operations': [], 'operations_sha256': 'f' * 64},
        }
        with self.assertRaises(RecoveryRequired):
            X64DbgGuiController(missing_arch_binding, object())
        base_mock = Mock()
        base_mock.ida = None
        base_mock.lab = Mock()
        base_mock.lab.capabilities = {'worker_id': 'c' * 32, 'machine_id': 'd' * 32, 'manifest_sha256': 'e' * 64}
        with self.assertRaises(RecoveryRequired):
            LabInterventionTools(self.root / 'e.json', missing_arch_binding, base_mock, ssh_transport=object())

        # 3. Legacy Windows Worker (capabilities.inventory without os_details.build) succeeds on bind()
        #    while missing inventory or OS drift FAILS CLOSED
        from types import SimpleNamespace
        valid_binding = copy.deepcopy(missing_arch_binding)
        valid_binding['worker']['architecture'] = 'AMD64'
        win10_ctx = build_guest_os_context(valid_binding['worker'], os_probe=_win_probe_payload(build='19045'))
        self.assertEqual(win10_ctx['build'], 19045)
        caps = {
            'worker_id': 'c' * 32, 'machine_id': 'd' * 32, 'manifest_sha256': 'e' * 64,
            'inventory': {'os': 'Windows', 'architecture': 'AMD64'},
        }
        lab_stub = SimpleNamespace(
            capabilities=caps,
            transport=Mock(),
            worker_identity=dict(valid_binding['worker']),
            static_context={'lab_id': 'a' * 32, 'worker_id': 'c' * 32, 'machine_id': 'd' * 32, 'os': 'Windows', 'operations': []},
            analysis_allowlist=frozenset(),
            engine='lab-worker:' + 'c' * 32,
        )
        lab_stub.transport.call.return_value = copy.deepcopy(caps)
        tools = LabInterventionTools(
            self.root / 'e.json', valid_binding, lab_stub,
            ssh_transport=object(), guest_os_context=win10_ctx,
        )
        with patch('rea_lab_tools.check_binding'):
            tools.bind(Mock())  # Must NOT raise even though live inventory lacks os_details.build
            # Live inventory missing os/arch MUST fail closed
            lab_stub.transport.call.return_value = {
                'worker_id': 'c' * 32, 'machine_id': 'd' * 32, 'manifest_sha256': 'e' * 64,
                'inventory': {},
            }
            with self.assertRaises(RecoveryRequired):
                tools.bind(Mock())
            # Live inventory drifted to Linux MUST fail closed
            lab_stub.transport.call.return_value = {
                'worker_id': 'c' * 32, 'machine_id': 'd' * 32, 'manifest_sha256': 'e' * 64,
                'inventory': {'os': 'Linux', 'architecture': 'x86_64'},
            }
            with self.assertRaises(RecoveryRequired):
                tools.bind(Mock())

    def test_qa_regressions_ida_os_gate_ssh_injection_sanitization_and_gui_invalidation(self):
        from rea_lab_ida import LabIda, inspect_profile
        from rea_lab_onboarding import scan_ssh_host_keys

        # 1. IDA inspect_profile refuses Linux BEFORE verify_forward / observe_windows_session
        linux_binding = {
            'lab_id': 'a' * 32, 'enrollment_sha256': 'b' * 64,
            'worker': {'worker_id': 'c' * 32, 'machine_id': 'd' * 32, 'manifest_sha256': 'e' * 64,
                       'os': 'Linux', 'architecture': 'x86_64', 'operations': [], 'operations_sha256': 'f' * 64},
        }
        valid_ida_prof = {
            'schema': 'rea.lab-ida-profile/1', 'lab_id': 'a' * 32, 'enrollment_sha256': 'b' * 64,
            'endpoint': 'http://127.0.0.1:18737/mcp', 'unit': 'ida.service', 'remote_port': 8737,
            'operations': ['analysis.ida_pseudocode'],
            'targets': {'1' * 64: {'database': r'C:\isolated\a.i64', 'input_path': r'C:\original\a.exe', 'isolated_copy': True}},
        }
        with patch('rea_lab_ida.verify_forward', side_effect=AssertionError('must not touch tunnel on Linux')), \
             patch('rea_lab_ida.observe_windows_session', side_effect=AssertionError('must not run PS on Linux')):
            res = inspect_profile(Mock(), linux_binding, valid_ida_prof)
            self.assertEqual(res['state'], 'unsupported_guest_os')

        # 2. SSH option injection & known_hosts wildcards blocked before subprocess
        with patch('rea_lab_onboarding.bounded_process', side_effect=AssertionError('must reject before subprocess')):
            with self.assertRaises(ValueError):
                scan_ssh_host_keys(mode='endpoint', host='-f/etc/passwd', port=22)
            with self.assertRaises(ValueError):
                scan_ssh_host_keys(mode='alias', ssh_alias='-oProxyCommand=id')
            kh = self.root / 'kh_bad'
            kh.write_text('192.168.1.104 ssh-ed25519 AAAA\n', encoding='utf-8')
            with self.assertRaises(ValueError):
                lookup_known_host_keys(mode='endpoint', host='-oEvil', port=22, known_hosts_file=str(kh))

        key_b64 = _sample_ssh_key_b64()
        fp = ssh_key_fingerprint(key_b64)
        for bad_lookup in ('*', '*.local', '1.2.3.4,5.6.7.8', '@cert-authority', '!host', '#comment', '-dash'):
            with self.assertRaises(ValueError, msg=bad_lookup):
                record_verified_host_key(
                    self.root / 'kh_wild', host_lookup=bad_lookup,
                    key_type='ssh-ed25519', key_base64=key_b64, expected_fingerprint=fp,
                )

        # 3. _sanitize_discovered_tools falls back to next trusted candidate
        san = _sanitize_discovered_tools([{
            'id': 'x64dbg', 'state': 'available',
            'resolved_path': r'C:\Tools\Temp\x64dbg.exe',
            'discovery_source': 'trusted_path',
            'candidates': [
                {'path': r'C:\Tools\Temp\x64dbg.exe', 'state': 'available', 'source': 'trusted_path'},
                {'path': r'C:\ProgramData\chocolatey\bin\x64dbg.exe', 'state': 'available', 'source': 'catalog_literal', 'version': '0.0.2.5', 'sha256': 'a' * 64},
            ],
        }])
        self.assertEqual(san[0]['state'], 'available')
        self.assertEqual(san[0]['resolved_path'], r'C:\ProgramData\chocolatey\bin\x64dbg.exe')
        self.assertEqual(san[0]['candidates'][0]['state'], 'blocked')

        # 4. verify_worker_matches_association fails closed when pinned build is unverified live
        assoc = build_association_record(
            label='Pinned Build Test',
            endpoint='https://192.168.1.50:8006',
            tls=TlsTrustConfig(mode='pinned_sha256', fingerprint_sha256='AA:' * 31 + 'AA'),
            token_id='audit@pve!ro',
            node='pve1', vmid=116, vm_name='win10',
            worker={
                'enrollment_profile': str(self.root / 'c.json'), 'enrollment_sha256': 'b' * 64,
                'lab_id': 'a' * 32, 'expected_worker_id': 'c' * 32, 'expected_machine_id': 'd' * 32,
                'catalog_sha256': None,
                'verified_os': 'Windows', 'verified_architecture': 'AMD64',
                'verified_build': 19045, 'verified_product_family': 'Windows 10',
            },
        )
        unprobed_reply = {
            'lab_id': 'a' * 32, 'enrollment_sha256': 'b' * 64, 'ready': True,
            'worker': {'worker_id': 'c' * 32, 'machine_id': 'd' * 32, 'os': 'Windows', 'architecture': 'AMD64'},
        }
        with self.assertRaises(ValueError):
            verify_worker_matches_association(assoc, unprobed_reply)

        # 5. WorkerOnboardingDialog invalidates stale discovery on input edits and never sticks buttons
        dlg = WorkerOnboardingDialog(catalog=self.catalog, suggested_label='Race Test')
        self.addCleanup(dlg.close)
        dlg.host_edit.setText('192.168.1.104')
        dlg._busy_op = 'discover'
        dlg._update_buttons()
        self.assertFalse(dlg.discover_button.isEnabled())
        dlg._on_discover_completed(dlg._req_seq, True, {
            'transport': {'mode': 'endpoint', 'host': '192.168.1.104'},
            'host_os': {'architecture': 'AMD64', 'classification': {'product_family': 'Windows 10', 'version_display': '10.0.19045'}},
            'candidates': [{'root': r'C:\ProgramData\REA-Lab-' + 'a' * 32, 'schema': PERMANENT_SCHEMA, 'ready': True, 'can_enroll': True, 'expected_worker_id': 'a' * 32, 'expected_machine_id': 'b' * 32}],
            'guidance': 'ok',
        }, '')
        self.assertTrue(dlg.create_button.isEnabled())
        self.assertIsNotNone(dlg.last_discovery)
        # Edit host -> MUST invalidate discovery & disable create & keep scan/discover enabled!
        dlg.host_edit.setText('192.168.1.200')
        self.assertIsNone(dlg.last_discovery)
        self.assertFalse(dlg.create_button.isEnabled())
        self.assertTrue(dlg.scan_key_btn.isEnabled())
        self.assertTrue(dlg.discover_button.isEnabled())

    def test_qa_regressions_powershell_template_invariants(self):
        from rea_lab_os_context import OS_PROBE_TEMPLATE
        from rea_lab_onboarding import WORKER_DISCOVER_TEMPLATE
        from rea_lab_tools import TEMPLATE as TOOLS_TEMPLATE, _encode_lab_template

        wd_src = WORKER_DISCOVER_TEMPLATE.read_text('utf-8')
        os_src = OS_PROBE_TEMPLATE.read_text('utf-8')
        lt_src = TOOLS_TEMPLATE.read_text('utf-8')

        # Encoded lengths well within OpenSSH Windows command-line budget (<= 7600)
        self.assertLessEqual(len(_encode_lab_template(os_src)), 7600)
        self.assertLessEqual(len(_encode_lab_template(wd_src)), 7600)

        # Worker discovery MUST be SCM-only + owner ACL verified + invariant lowercase (no tr-TR .ToLower() bug)
        self.assertNotIn('Get-ChildItem', wd_src)
        self.assertNotIn('gci ', wd_src)
        self.assertIn('S-1-5-18', wd_src)
        self.assertIn('S-1-5-32-544', wd_src)
        self.assertNotIn('.ToLower()', wd_src)
        self.assertNotIn('.ToLower()', lt_src)
        self.assertIn("Trim(' \"\\')", lt_src)
        self.assertIn('IsNullOrEmpty($env:LOCALAPPDATA)', os_src)
        self.assertIn('IsNullOrEmpty($env:USERPROFILE)', os_src)


if __name__ == '__main__':
    unittest.main()
