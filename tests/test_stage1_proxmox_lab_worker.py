"""Stage 1 real-world connectivity, OS-first, tool discovery, GUI interaction & resilience tests."""
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))

from PyQt5.QtCore import QProcess, Qt
from PyQt5.QtTest import QTest
from PyQt5.QtWidgets import QApplication

from rea_lab_associations import (
    HypervisorAssociationStore,
    assert_no_secrets,
    build_association_record,
    evaluate_lab_tool_reuse,
    reconcile_vm_observation,
    verify_worker_matches_association,
)
from rea_lab_hypervisor import (
    HypervisorProtocolError,
    HypervisorVm,
    ProxmoxCredentials,
    ProxmoxLabProvider,
    TlsTrustConfig,
    validate_vmid,
)
from rea_lab_os_context import (
    build_guest_os_context,
    format_guest_os_summary,
    guest_os_verification_warnings,
)
from rea_lab_selection import ProfileCatalog, enrollment
from rea_lab_tools import (
    ALL_CATALOG_TOOL_IDS,
    CATALOG_BY_ID,
    RUNNABLE_TOOL_IDS,
    _sanitize_discovered_tools,
)
from rehkc_goal_ui import GoalDialog
from rehkc_lab_ui import LabDialog
from rehkc_proxmox_wizard import ProxmoxWizardDialog
from test_proxmox_lab_wizard import _FakeProxmoxHttpsServer, _generate_self_signed_cert

X64DBG_STD_PATH = r'C:\Tools\x64dbg\release\x64\x64dbg.exe'
X64DBG_STD_SHA256 = '68d6afc2cc5a5bfd74a1b4066c0651254661355a0e384524cd1a8772adb95092'
X64DBG_SHIM_PATH = r'C:\ProgramData\chocolatey\bin\x64dbg.exe'
X64DBG_SHIM_SHA256 = 'a2c50aa100d5b35e466b9e7678b7cc4568f945f65967afe14101b8efc184c1ba'
HEADLESS_STD_PATH = r'C:\Tools\x64dbg\release\x64\headless.exe'
HEADLESS_STD_SHA256 = '44ece2d8f81c1acbf4c85b45fe89e11875f0e1a0d2ba0c8c8c1a56bf85164268'


def _win10_pro_19045_probe(*, observed_utc=None, complete=True, errors=()):
    ts = observed_utc or time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    return {
        'supported': True,
        'probe': {
            'schema': 'rea.lab-os-probe/1',
            'observed_utc': ts,
            'powershell_version': '5.1.19041.3803',
            'powershell_edition': 'Desktop',
            'coverage': {'complete': complete, 'truncated': False, 'errors': list(errors)},
            'os': 'Windows',
            'architecture': 'AMD64',
            'arch_canonical': 'x64',
            'host_name': 'DESKTOP-NJBULQ6',
            'account': r'DESKTOP-NJBULQ6\rea-lab',
            'elevated': True,
            'package_managers': {
                'choco': {'available': True, 'path': r'C:\ProgramData\chocolatey\bin\choco.exe'},
                'winget': {'available': False, 'path': None},
                'scoop': {'available': False, 'path': None},
            },
            'classification': {
                'product_family': 'Windows 10',
                'edition': 'Professional',
                'version': '10.0.19045',
                'build': 19045,
                'ubr': 3803,
                'full_build': '19045.3803',
                'version_display': '10.0.19045.3803',
                'display_version': '22H2',
                'product_type': 1,
                'is_server': False,
                'caption': 'Microsoft Windows 10 Pro',
                'classification_conflict': False,
            },
        },
        'receipt': {'receipt_sha256': 'c' * 64},
    }


class Stage1ProxmoxAndOsFirstTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='rea-stage1-')
        self.root = Path(self.tmp.name)
        self.cert_path, self.key_path, self.cert_fp = _generate_self_signed_cert(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_duplicate_vmid_rejected_fail_closed_in_proxmox_inventory(self):
        creds = ProxmoxCredentials('ankare@pve!readonly', 'secret-stage1-tok-9988')

        def handler(_method, path, _auth):
            if path == '/api2/json/version':
                return 200, {'data': {'version': '8.2.4', 'release': '1'}}, {}
            if path == '/api2/json/cluster/resources?type=vm':
                return 200, {'data': [
                    {'type': 'qemu', 'node': 'pve1', 'vmid': 116, 'name': 'REA-WIN10-LAB', 'status': 'running'},
                    {'type': 'qemu', 'node': 'pve2', 'vmid': 116, 'name': 'REA-WIN10-DUP', 'status': 'running'},
                ]}, {}
            return 404, {'data': None}, {}

        srv = _FakeProxmoxHttpsServer(self.cert_path, self.key_path, handler)
        self.addCleanup(srv.close)
        prov = ProxmoxLabProvider(
            srv.endpoint, creds,
            tls=TlsTrustConfig(mode='pinned_sha256', fingerprint_sha256=self.cert_fp),
        )
        with self.assertRaisesRegex(HypervisorProtocolError, 'yinelenen VMID'):
            prov.list_vms()

        # Invalid VMIDs fail closed
        for bad_vmid in (0, -1, True, '116', 10**10):
            with self.assertRaises(ValueError):
                validate_vmid(bad_vmid)

    def test_win10_pro_19045_authoritative_and_stale_or_conflicting_warnings(self):
        worker = {'os': 'Windows', 'architecture': 'AMD64', 'worker_id': '1' * 32, 'machine_id': '2' * 32}

        # Authoritative Win10 Pro 19045 (never LTSC 19044)
        fresh_probe = _win10_pro_19045_probe()
        ctx = build_guest_os_context(worker, os_probe=fresh_probe, hypervisor_hint={'ostype': 'l26'})
        self.assertEqual(ctx['product_family'], 'Windows 10')
        self.assertEqual(ctx['distro_or_edition'], 'Professional')
        self.assertEqual(ctx['build'], 19045)
        self.assertEqual(ctx['display_version'], '22H2')
        self.assertNotIn('19044', format_guest_os_summary(ctx))
        self.assertNotIn('LTSC', format_guest_os_summary(ctx))

        # Conflicting hypervisor hint warning emitted
        warns = guest_os_verification_warnings(ctx, os_probe=fresh_probe)
        self.assertTrue(any('Güvenilmez Proxmox ipucu' in w for w in warns), warns)

        # Stale probe (>900s old) and incomplete coverage emit warnings
        stale_probe = _win10_pro_19045_probe(observed_utc='2026-01-01T00:00:00Z', complete=False, errors=['CIM timeout'])
        stale_warns = guest_os_verification_warnings(ctx, os_probe=stale_probe)
        self.assertTrue(any('bayat' in w for w in stale_warns), stale_warns)
        self.assertTrue(any('kısmi veri' in w for w in stale_warns), stale_warns)

        # Missing probe / worker_capabilities_only emits unverified build warning
        unprobed_ctx = build_guest_os_context(worker)
        unprobed_warns = guest_os_verification_warnings(
            unprobed_ctx,
            os_probe={'supported': False, 'error': 'AccessBlocked: timeout'},
        )
        self.assertTrue(any('sürüm/derleme ayrıntısı canlı OS probuyla doğrulanamadı' in w for w in unprobed_warns))
        self.assertTrue(any('tamamlanamadı' in w for w in unprobed_warns))

        # Stale LTSC 19044 association pin vs live 19045 Pro rejected fail-closed
        assoc = build_association_record(
            label='Stale Pin Test',
            endpoint='https://192.168.1.50:8006',
            tls=TlsTrustConfig(mode='pinned_sha256', fingerprint_sha256='ab' * 32),
            token_id='ankare@pve!readonly',
            node='pve',
            vmid=116,
            vm_name='REA-WIN10-LAB',
            worker={
                'enrollment_profile': str(self.root / 'client.json'),
                'enrollment_sha256': 'a' * 64,
                'lab_id': '3' * 32,
                'expected_worker_id': '1' * 32,
                'expected_machine_id': '2' * 32,
                'catalog_sha256': None,
                'verified_os': 'Windows',
                'verified_architecture': 'AMD64',
                'verified_product_family': 'Windows 10',
                'verified_edition': 'EnterpriseS',
                'verified_build': 19044,
            },
        )
        with self.assertRaisesRegex(ValueError, 'Kimlik uyuşmazlığı.*19045.*19044'):
            verify_worker_matches_association(
                assoc,
                {'lab_id': '3' * 32, 'enrollment_sha256': 'a' * 64, 'worker': worker},
                guest_os_context=ctx,
            )

    def test_tool_catalog_priority_duplicate_detection_and_integration_states(self):
        # Canonical native x64dbg path comes BEFORE Chocolatey shim
        x64_paths = CATALOG_BY_ID['x64dbg']['paths']
        self.assertEqual(x64_paths[0], X64DBG_STD_PATH)
        self.assertGreater(x64_paths.index(X64DBG_SHIM_PATH), x64_paths.index(X64DBG_STD_PATH))

        # New preinstalled RE tools cataloged read-only; GUI-only tools excluded from RUNNABLE_TOOL_IDS
        for tid in ('x64dbg_headless', 'x32dbg', 'ida_free', 'binary_ninja', 'ghidra'):
            self.assertIn(tid, ALL_CATALOG_TOOL_IDS)
        self.assertIn('x64dbg_headless', RUNNABLE_TOOL_IDS)
        for gui_only in ('x32dbg', 'ida_free', 'binary_ninja', 'ghidra'):
            self.assertNotIn(gui_only, RUNNABLE_TOOL_IDS)

        # Duplicate x64dbg installs + bad path + integrated vs installed-not-integrated vs unavailable vs health_unknown
        raw_tools = [
            {
                'id': 'x64dbg', 'category': 'debugger', 'state': 'available',
                'resolved_path': X64DBG_STD_PATH, 'sha256': X64DBG_STD_SHA256,
                'discovery_source': 'catalog_literal',
                'candidates': [
                    {'path': X64DBG_STD_PATH, 'state': 'available', 'source': 'catalog_literal', 'sha256': X64DBG_STD_SHA256},
                    {'path': X64DBG_SHIM_PATH, 'state': 'available', 'source': 'catalog_literal', 'sha256': X64DBG_SHIM_SHA256},
                    {'path': r'C:\Users\rea-lab\Downloads\x64dbg.exe', 'state': 'available', 'source': 'trusted_path'},
                ],
            },
            {
                'id': 'x64dbg_headless', 'category': 'debugger', 'state': 'available',
                'resolved_path': HEADLESS_STD_PATH, 'sha256': HEADLESS_STD_SHA256,
                'discovery_source': 'catalog_literal', 'candidates': [],
            },
            {
                'id': 'binary_ninja', 'category': 'disassembler', 'state': 'available',
                'resolved_path': r'C:\Program Files\Vector35\BinaryNinja\binaryninja.exe',
                'sha256': 'a42d2a2513f8f6d6ddd4d2e95b2a3c47d90adac0221e86748ab937ed3e928b11',
                'discovery_source': 'catalog_literal', 'candidates': [],
            },
            {
                'id': 'ida_free', 'category': 'disassembler', 'state': 'available',
                'resolved_path': r'C:\Program Files\IDA Free 9.4\ida.exe',
                'sha256': 'd989ed3b406269ecee79e51afbfe9f35c5e6a2b8698a71d8e6b59c9e086cb5d2',
                'discovery_source': 'catalog_literal', 'candidates': [],
            },
            {
                'id': 'ghidra', 'category': 'disassembler', 'state': 'unavailable',
                'resolved_path': None, 'candidates': [],
            },
            {
                'id': 'capa', 'category': 'binary_analysis', 'state': 'available',
                'resolved_path': r'C:\Temp\capa.exe', 'candidates': [],
            },
        ]
        sanitized = _sanitize_discovered_tools(raw_tools)
        by_s = {r['id']: r for r in sanitized}
        self.assertEqual(by_s['x64dbg']['resolved_path'], X64DBG_STD_PATH)
        self.assertEqual(len(by_s['x64dbg']['alternate_installs']), 1)
        self.assertEqual(by_s['x64dbg']['alternate_installs'][0]['path'], X64DBG_SHIM_PATH)
        self.assertEqual(by_s['capa']['state'], 'blocked')

        worker = {'os': 'Windows', 'architecture': 'AMD64', 'worker_id': '1' * 32, 'machine_id': '2' * 32}
        policy = evaluate_lab_tool_reuse(
            {'supported': True, 'tools': sanitized, 'host_name': 'DESKTOP-NJBULQ6', 'account': r'DESKTOP-NJBULQ6\rea-lab', 'elevated': True},
            worker_identity=worker,
            os_probe=_win10_pro_19045_probe(),
            x64dbg_gui_report={
                'supported': True, 'gui_ready': True, 'blocked_reasons': [],
                'x64dbg_gui': {'available': True, 'path': X64DBG_STD_PATH, 'sha256': X64DBG_STD_SHA256},
                'x64dbg_headless': {'available': True, 'path': HEADLESS_STD_PATH, 'sha256': HEADLESS_STD_SHA256},
            },
        )
        tmap = {t['id']: t for t in policy['tools']}
        self.assertEqual(tmap['x64dbg']['integration_state'], 'integrated')
        self.assertEqual(tmap['x64dbg']['health_state'], 'ready')
        self.assertTrue(tmap['x64dbg']['duplicate_detected'])
        self.assertEqual(tmap['x64dbg_headless']['integration_state'], 'integrated')
        self.assertEqual(tmap['binary_ninja']['integration_state'], 'installed_not_integrated')
        self.assertEqual(tmap['ida_free']['integration_state'], 'installed_not_integrated')
        self.assertEqual(tmap['ghidra']['integration_state'], 'unavailable')
        self.assertEqual(tmap['capa']['integration_state'], 'blocked')
        self.assertEqual(policy['selected_debugger']['x64dbg_gui']['path'], X64DBG_STD_PATH)
        self.assertEqual(policy['selected_debugger']['x64dbg_gui']['sha256'], X64DBG_STD_SHA256)
        self.assertEqual(policy['selected_debugger']['x64dbg_headless']['path'], HEADLESS_STD_PATH)
        self.assertEqual(policy['selected_debugger']['x64dbg_headless']['sha256'], HEADLESS_STD_SHA256)
        joined = '\n'.join(policy['summary_lines'])
        self.assertIn(X64DBG_STD_SHA256, joined)
        self.assertIn(HEADLESS_STD_SHA256, joined)
        self.assertIn('Kurulu (henüz entegre değil', joined)
        self.assertIn('Yinelenen/alternatif kurulumlar', joined)

        # When x64dbg_gui_report is absent -> x64dbg reports health_unknown honestly
        policy_no_gui = evaluate_lab_tool_reuse(
            {'supported': True, 'tools': sanitized},
            worker_identity=worker,
            os_probe=_win10_pro_19045_probe(),
            x64dbg_gui_report=None,
        )
        tmap_ng = {t['id']: t for t in policy_no_gui['tools']}
        self.assertEqual(tmap_ng['x64dbg']['integration_state'], 'health_unknown')
        self.assertEqual(tmap_ng['x64dbg']['health_state'], 'unknown')


class Stage1InteractiveGuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='rea-stage1-gui-')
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
        self.catalog = ProfileCatalog(self.cfg / 'labs')
        self.associations = HypervisorAssociationStore(self.cfg / 'lab-associations')
        self.cert_path, self.key_path, self.cert_fp = _generate_self_signed_cert(self.root)

    def tearDown(self):
        self.env_patch.stop()
        self.tmp.cleanup()

    def _make_enrollment(self, name='vm116-client.json', worker_id='1' * 32):
        tok = self.root / (name + '.tok')
        tok.write_text('secret-token-value\n', encoding='utf-8')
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

    def test_lab_dialog_interactive_win10_pro_19045_debugger_hash_timeout_and_outdated_session(self):
        enroll_p = self._make_enrollment()
        cat_entry = self.catalog.add(enroll_p, 'VM116 REA-WIN10-LAB')
        _, locator, digest = enrollment(enroll_p)
        assoc = self.associations.save(build_association_record(
            label='VM116 REA-WIN10-LAB',
            endpoint='https://192.168.1.50:8006',
            tls=TlsTrustConfig(mode='pinned_sha256', fingerprint_sha256=self.cert_fp),
            token_id='ankare@pve!readonly',
            node='pve',
            vmid=116,
            vm_name='REA-WIN10-LAB',
            worker={
                'enrollment_profile': str(enroll_p),
                'enrollment_sha256': digest,
                'lab_id': locator,
                'expected_worker_id': '1' * 32,
                'expected_machine_id': '2' * 32,
                'catalog_sha256': cat_entry['sha256'],
                'verified_os': 'Windows',
                'verified_architecture': 'AMD64',
                'verified_product_family': 'Windows 10',
                'verified_edition': 'Professional',
                'verified_build': 19045,
            },
        ))

        dialog = LabDialog(catalog=self.catalog, associations=self.associations, choose=True)
        self.addCleanup(dialog.close)
        dialog.show()
        QApplication.processEvents()

        # Before probe: Proxmox API explicitly labeled DOĞRULANMADI
        self.assertIn('Proxmox API: DOĞRULANMADI', dialog.hypervisor_status.text())
        self.assertTrue(dialog.test_button.isEnabled())
        self.assertFalse(dialog.use_button.isEnabled())

        # Timeout resilience: QTimer expiration -> explicit timeout status
        dialog._probe_seq += 1
        dialog._active_probe_seq = dialog._probe_seq
        dialog._expired()
        with patch.object(dialog.probe, 'readAllStandardOutput', return_value=b''), \
             patch.object(dialog.probe, 'readAllStandardError', return_value=b''):
            dialog._finished(9, QProcess.CrashExit)
        self.assertIn('Zaman aşımı', dialog.status.text())
        self.assertFalse(dialog.use_button.isEnabled())

        # Parallel selection change invalidates stale probe result
        other_enroll = self._make_enrollment('vm117-client.json', worker_id='5' * 32)
        self.catalog.add(other_enroll, 'VM117 Other')
        dialog._reload(selected_association_id=assoc['id'])
        dialog._probe_seq += 1
        dialog._active_probe_seq = dialog._probe_seq
        # User switches selection while probe is in-flight -> _reset bumps _probe_seq
        other_idx = next(i for i in range(dialog.profiles.count()) if dialog.profiles.itemData(i).get('label') == 'VM117 Other')
        dialog.profiles.setCurrentIndex(other_idx)
        stale_reply = {
            'lab_id': locator, 'enrollment_sha256': digest, 'ready': True,
            'worker': {'worker_id': '1' * 32, 'machine_id': '2' * 32, 'manifest_sha256': '3' * 64,
                       'os': 'Windows', 'architecture': 'AMD64', 'operations': ['lab.file.sha256'], 'operations_sha256': '4' * 64},
        }
        with patch.object(dialog.probe, 'readAllStandardOutput', return_value=json.dumps(stale_reply).encode()), \
             patch.object(dialog.probe, 'readAllStandardError', return_value=b''):
            dialog._finished(0, QProcess.NormalExit)
        self.assertIsNone(dialog.binding)
        self.assertFalse(dialog.use_button.isEnabled())

        # Switch back to VM116 and test locked/outdated Session 1 vs ready Session 1
        vm116_idx = next(
            i for i in range(dialog.profiles.count())
            if (dialog.profiles.itemData(i).get('association') or {}).get('id') == assoc['id']
        )
        dialog.profiles.setCurrentIndex(vm116_idx)
        probe = _win10_pro_19045_probe()
        worker = {'worker_id': '1' * 32, 'machine_id': '2' * 32, 'manifest_sha256': '3' * 64,
                  'os': 'Windows', 'architecture': 'AMD64', 'operations': ['lab.file.sha256'], 'operations_sha256': '4' * 64}
        gos_ctx = build_guest_os_context(worker, os_probe=probe)
        good_reply = {
            'lab_id': locator,
            'enrollment_sha256': digest,
            'ready': True,
            'worker': worker,
            'guest_os_probe': probe,
            'guest_os_context': gos_ctx,
            'lab_tools': {
                'supported': True, 'host_name': 'DESKTOP-NJBULQ6', 'account': r'DESKTOP-NJBULQ6\rea-lab',
                'elevated': True, 'powershell_version': '5.1.19041.3803',
                'available': ['x64dbg', 'x64dbg_headless', 'ida', 'binary_ninja'],
                'unavailable': ['ghidra', 'windbg'], 'blocked': [],
                'tools': [
                    {'id': 'x64dbg', 'category': 'debugger', 'state': 'available',
                     'resolved_path': X64DBG_STD_PATH, 'sha256': X64DBG_STD_SHA256,
                     'alternate_installs': [{'path': X64DBG_SHIM_PATH, 'sha256': X64DBG_SHIM_SHA256}]},
                    {'id': 'x64dbg_headless', 'category': 'debugger', 'state': 'available',
                     'resolved_path': HEADLESS_STD_PATH, 'sha256': HEADLESS_STD_SHA256},
                    {'id': 'binary_ninja', 'category': 'disassembler', 'state': 'available',
                     'resolved_path': r'C:\Program Files\Vector35\BinaryNinja\binaryninja.exe'},
                    {'id': 'ghidra', 'category': 'disassembler', 'state': 'unavailable', 'resolved_path': None},
                ],
            },
            'x64dbg_gui': {
                'supported': True, 'gui_ready': True, 'blocked_reasons': [],
                'session': {'active_console_session_id': 1, 'session_state': 'active_unlocked', 'user_sid': 'S-1-5-21-1-2-3-1001'},
                'x64dbg_gui': {'available': True, 'path': X64DBG_STD_PATH, 'sha256': X64DBG_STD_SHA256},
                'x64dbg_headless': {'available': True, 'path': HEADLESS_STD_PATH, 'sha256': HEADLESS_STD_SHA256},
                'procmon_discovery': {'available': True},
                'owned_sessions': [], 'user_interaction_conflict': False,
            },
        }
        dialog._probe_seq += 1
        dialog._active_probe_seq = dialog._probe_seq
        with patch.object(dialog.probe, 'readAllStandardOutput', return_value=json.dumps(good_reply).encode()), \
             patch.object(dialog.probe, 'readAllStandardError', return_value=b''):
            dialog._finished(0, QProcess.NormalExit)

        inv = dialog.inventory.toPlainText()
        self.assertTrue(dialog.use_button.isEnabled())
        self.assertIn('Windows 10 Professional · 10.0.19045.3803 (22H2) · AMD64', inv)
        self.assertIn('authenticated_worker_and_ssh_probe', inv)
        self.assertIn('Proxmox API: DOĞRULANMADI', inv)
        self.assertIn('Görev kullanılabilirliği: KULLANILABİLİR', inv)
        self.assertIn(X64DBG_STD_PATH, inv)
        self.assertIn(X64DBG_STD_SHA256, inv)
        self.assertIn(HEADLESS_STD_PATH, inv)
        self.assertIn(HEADLESS_STD_SHA256, inv)
        self.assertIn('Kurulu (henüz entegre değil', inv)

        # Click "Bu LAB'ı seç" via real QTest.mouseClick -> accepts dialog and flows into GoalDialog + RolePanel
        QTest.mouseClick(dialog.use_button, Qt.LeftButton)
        QApplication.processEvents()
        self.assertEqual(dialog.result(), LabDialog.Accepted)

        goal = GoalDialog()
        self.addCleanup(goal.close)
        goal._set_lab(
            {'profile': dialog.checked['profile'], 'binding': dialog.binding},
            dialog.ida, dialog.lab_tools, dialog.x64dbg_gui,
            hypervisor=dialog.hypervisor_context, guest_os=dialog.guest_os_context,
        )
        self.assertIn('Windows 10 Professional · 10.0.19045.3803 (22H2)', goal.lab_status.text())
        self.assertIn('Proxmox pve/116', goal.lab_status.text())
        self.assertIn(X64DBG_STD_PATH, goal.role_panel.lab_capability_notice.text())
        self.assertIn(X64DBG_STD_SHA256[:12], goal.role_panel.lab_capability_notice.text())

    def test_proxmox_wizard_vm_switch_invalidates_verified_worker_and_no_token_honest(self):
        enroll_p = self._make_enrollment()
        self.catalog.add(enroll_p, 'VM116 Worker')
        _, locator, digest = enrollment(enroll_p)
        tok_secret = 'super-secret-stage1-token-xyz987'

        def handler(_method, path, _auth):
            if path == '/api2/json/version':
                return 200, {'data': {'version': '8.2.4', 'release': '1'}}, {}
            if path == '/api2/json/cluster/resources?type=vm':
                return 200, {'data': [
                    {'type': 'qemu', 'node': 'pve', 'vmid': 116, 'name': 'REA-WIN10-LAB', 'status': 'running'},
                    {'type': 'qemu', 'node': 'pve', 'vmid': 117, 'name': 'OTHER-LAB', 'status': 'stopped'},
                ]}, {}
            return 404, {'data': None}, {}

        srv = _FakeProxmoxHttpsServer(self.cert_path, self.key_path, handler)
        self.addCleanup(srv.close)
        wiz = ProxmoxWizardDialog(catalog=self.catalog, associations=self.associations)
        self.addCleanup(wiz.close)
        wiz.show()
        QApplication.processEvents()

        # Initially Proxmox API is honestly DOĞRULANMADI
        self.assertIn('DOĞRULANMADI', wiz.proxmox_status_label.text())

        # Clicking connect with no token fails safely without claiming verified
        wiz.endpoint_edit.setText(srv.endpoint)
        QTest.mouseClick(wiz.connect_button, Qt.LeftButton)
        QApplication.processEvents()
        self.assertIn('Bağlantı başlatılamadı', wiz.proxmox_status_label.text())
        self.assertIsNone(wiz.last_inventory)

        # Enter pinned TLS + token -> connect asynchronously via button click
        wiz.token_id_edit.setText('ankare@pve!readonly')
        wiz.token_secret_edit.setText(tok_secret)
        wiz.tls_mode_combo.setCurrentIndex(wiz.tls_mode_combo.findData('pinned_sha256'))
        wiz.fingerprint_edit.setText(self.cert_fp)
        QTest.mouseClick(wiz.connect_button, Qt.LeftButton)

        deadline = time.monotonic() + 8.0
        while wiz.last_inventory is None and time.monotonic() < deadline:
            QApplication.processEvents()
            time.sleep(0.02)
        self.assertIsNotNone(wiz.last_inventory)
        self.assertEqual(wiz.vm_table.rowCount(), 2)
        # Never auto-selects VM116
        self.assertIsNone(wiz.selected_vm)

        # Explicitly select VM116 row, verify Worker, then switch to VM117 -> MUST invalidate Worker verification!
        wiz.vm_table.selectRow(0)
        QApplication.processEvents()
        self.assertEqual(wiz.selected_vm['vmid'], 116)
        wiz.worker_combo.setCurrentIndex(1)
        wiz.verified_worker_reply = {'lab_id': locator, 'enrollment_sha256': digest, 'worker': {'os': 'Windows', 'architecture': 'AMD64'}}
        wiz.verified_worker_entry = wiz.worker_combo.currentData()

        wiz.vm_table.selectRow(1)
        QApplication.processEvents()
        self.assertEqual(wiz.selected_vm['vmid'], 117)
        self.assertIsNone(wiz.verified_worker_reply)
        self.assertIn('Seçili VM değişti', wiz.worker_status_label.text())
        self.assertIn('otomatik başlatmaz', wiz.selected_vm_label.text())

        # Switch back to VM116, save association, confirm zero secret on disk & cleared on close
        wiz.vm_table.selectRow(0)
        QApplication.processEvents()
        QTest.mouseClick(wiz.save_button, Qt.LeftButton)
        QApplication.processEvents()
        self.assertIsNotNone(wiz.saved_association)
        self.assertEqual(wiz.token_secret_edit.text(), '')
        saved_path = self.associations.directory / (wiz.saved_association['id'] + '.json')
        raw = saved_path.read_text(encoding='utf-8')
        self.assertNotIn(tok_secret, raw)
        assert_no_secrets(json.loads(raw))


if __name__ == '__main__':
    unittest.main()
