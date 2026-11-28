"""Comprehensive tests for Live GUI Acceptance Fixes R1 (FIND-LIVE-01..04).

Covers:
  - FIND-LIVE-01: 4 active static roles (`planner`, `analyst`, `analyst-review`, `critic`)
    without requiring inactive legacy roles (`semantic`, `critic-final`); full save/reopen,
    active-role fail-closed blockers, legacy 6-role compatibility, Cancel/[X]/active-run lock,
    and zero implicit local model loading.
  - FIND-LIVE-02: Shared typed severity contract (`error` vs `warn`) across
    `rea_role_policy`, `RolePanel`, `RoleAssignmentsWindow`, and `WorkspaceWarningsDialog`;
    advisory warnings never block Apply/Tamam or run admission, genuine blockers stay
    fail-closed (no blanket string filtering), no spurious LM Studio empty warning,
    exact warning badge/dialog parity, plus synthetic end-to-end static run with
    `RunCoordinator` + `LlmAnalysis` over loopback HTTPS TLS with exact usage & micro-USD
    cost receipts.
  - FIND-LIVE-03: Isolated connection-test admission waiving ONLY `model_not_enabled_for_roles`
    with explicit Qt confirmation dialog (default No -> 0 sends),
    `max_calls=1`, honest `actual_model_verified=False`, zero implicit role promotion,
    stale selection discard, and fail-closed enforcement for all other blockers & normal runs.
  - FIND-LIVE-04: Direct USD/1M decimal inputs supporting Turkish `,` and `.` via exact
    `Decimal` parsing (zero float rounding), strict rejection of malformed/over-precision/
    negative/mixed-separator inputs, strict `unknown` vs explicit `0` (`0,00`) distinction,
    exact legacy micro-USD storage & round-trip, Cancel preservation, and unchanged cost math.
"""
from __future__ import annotations

import hashlib
import http.server
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
APP_DIR = ROOT / 'app'
for _p in (str(ROOT), str(APP_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PyQt5.QtCore import QTimer
from PyQt5.QtCore import QTimer
from PyQt5.QtWidgets import QApplication, QDialogButtonBox, QPlainTextEdit

from rea_claims import SYSV_ABI, collect as collect_claims
from rea_durable_analysis import configuration_for, local_authority, registry_for, static_tasks
from rea_inference_receipts import negative_tasks, usage_summary
from rea_llm_orchestration import LlmAnalysis
from rea_orchestrator import EvidenceStore
from rea_quality_routing import register_routing_operations
from rea_run_coordinator import RunCoordinator
from rea_api_provider_registry import (
    ApiProviderRegistry,
    ModelCapabilities,
    ModelPricing,
    evaluate_connection_test_admission,
    evaluate_production_run_admission,
)
from rea_api_provider_runtime import (
    ApiProviderRuntimeContext,
    SqliteSecretReferenceGuard,
    api_provider_runtime_scope,
    build_api_provider_connection_test_profile,
    build_api_provider_profile,
)
from rea_api_secrets import (
    BACKEND_OS_KEYRING_LIBSECRET,
    BackendAvailability,
    SecretBackend,
    SecretNotFoundError,
    SecretStore,
)
from rea_api_transport import HardenedApiTransport, HttpTransportResponse
from rea_api_url_policy import LOCAL_ACCESS_SCOPE_LOOPBACK, NetworkPolicy
from rea_role_policy import (
    ACTIVE_STATIC_ROLES,
    OPTIONAL_LEGACY_ROLES,
    build_role_adapter,
    evaluate_role_map_diagnostics,
    make_roles,
    profile_capability_summary,
    validate_policy,
)
from rea_antigravity_accounts import AntigravityAccountStore
from rehkc_api_provider_panel import (
    ApiModelDialog,
    format_micros_to_usd_per_million,
    parse_usd_per_million_to_micros,
)
from rehkc_goal_ui import GoalDialog


SYNTH_KEY_PRIMARY = 'sk-synth-r1-primary-0123456789abcdef'
SYNTH_KEY_SECOND = 'sk-synth-r1-second-fedcba9876543210'


class _InMemorySecretBackend(SecretBackend):
    def __init__(self) -> None:
        self._items: dict[tuple, str] = {}
        self.calls: list[str] = []

    @property
    def backend_id(self) -> str:
        return BACKEND_OS_KEYRING_LIBSECRET

    def check_availability(self) -> BackendAvailability:
        self.calls.append('check_availability')
        return BackendAvailability(available=True, backend_id=self.backend_id, reason='synthetic_ready')

    def _key(self, *, service_name, secret_id, version, instance_id, account_id, bound_origin, bound_endpoint_sha256):
        return (service_name, secret_id, version, instance_id, account_id, bound_origin, bound_endpoint_sha256)

    def store(self, **kw) -> None:
        self.calls.append(f"store:{kw['secret_id']}:v{kw['version']}")
        raw = kw.pop('raw_secret')
        kw.pop('label', None)
        kw.pop('cancel_event', None)
        self._items[self._key(**kw)] = raw

    def lookup(self, **kw) -> str:
        self.calls.append(f"lookup:{kw['secret_id']}:v{kw['version']}")
        kw.pop('cancel_event', None)
        k = self._key(**kw)
        if k not in self._items:
            raise SecretNotFoundError('synthetic_not_found', 'Secret not found in memory backend')
        return self._items[k]

    def delete(self, **kw) -> None:
        self.calls.append(f"delete:{kw['secret_id']}:v{kw['version']}")
        kw.pop('cancel_event', None)
        self._items.pop(self._key(**kw), None)


class _FakeTransport:
    def __init__(self, payloads: list[dict] | None = None, *, delay_seconds: float = 0.0) -> None:
        self.payloads = list(payloads or [])
        self.delay_seconds = float(delay_seconds)
        self.requests: list[dict] = []

    def request(
        self,
        *,
        method,
        binding,
        endpoint_path,
        body_bytes=None,
        query_params=None,
        secret_resolver=None,
        max_response_bytes=1024 * 1024,
        timeout_seconds=10.0,
        check=lambda: None,
        **_extra,
    ):
        self.requests.append(
            {
                'method': method,
                'origin': binding.canonical_origin,
                'path': endpoint_path,
                'body': json.loads(body_bytes.decode('utf-8')) if body_bytes else None,
            }
        )
        if self.delay_seconds > 0:
            deadline = time.monotonic() + self.delay_seconds
            while time.monotonic() < deadline:
                check()
                time.sleep(0.01)
        check()
        payload = self.payloads.pop(0) if self.payloads else {
            'id': 'chatcmpl-r1-ok',
            'model': 'org/Synth-Model:v1',
            'choices': [
                {
                    'index': 0,
                    'message': {'role': 'assistant', 'content': '{"ready": true}'},
                    'finish_reason': 'stop',
                }
            ],
            'usage': {'prompt_tokens': 12, 'completion_tokens': 4, 'total_tokens': 16},
        }
        body = json.dumps(payload).encode('utf-8')
        return HttpTransportResponse(
            status=200,
            content_type='application/json',
            body_bytes=body,
            body_sha256=hashlib.sha256(body).hexdigest(),
            retry_after_seconds=None,
            pinned_ip='127.0.0.1',
            peer_port=443,
            elapsed_seconds=0.01,
        )


def _mock_lm_entry(model_id: str) -> dict:
    from rea_model_capabilities import enrich_profile
    from rea_operations import fingerprint
    prof = enrich_profile({
        'provider': 'lmstudio',
        'base': 'http://127.0.0.1:1234',
        'model': model_id,
        'context': 16384,
        'runtime': {'id': model_id, 'config': {'context_length': 16384}},
    })
    return {
        'id': fingerprint(prof),
        'label': f'{model_id} — yüklü (sentetik)',
        'profile': prof,
    }


def _make_ephemeral_tls(work: Path) -> tuple[Path, Path, Path]:
    ca_key = work / 'ca.key'
    ca_pem = work / 'ca.pem'
    srv_key = work / 'srv.key'
    srv_csr = work / 'srv.csr'
    srv_pem = work / 'srv.pem'
    ext = work / 'ext.cnf'
    ext.write_text('subjectAltName=IP:127.0.0.1,DNS:localhost\n', encoding='utf-8')
    subprocess.run(
        ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(ca_key),
         '-out', str(ca_pem), '-days', '1', '-subj', '/CN=AnkaRe-R1-CA'],
        check=True, capture_output=True,
    )
    subprocess.run(
        ['openssl', 'req', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(srv_key),
         '-out', str(srv_csr), '-subj', '/CN=127.0.0.1'],
        check=True, capture_output=True,
    )
    subprocess.run(
        ['openssl', 'x509', '-req', '-in', str(srv_csr), '-CA', str(ca_pem), '-CAkey', str(ca_key),
         '-CAcreateserial', '-out', str(srv_pem), '-days', '1', '-extfile', str(ext)],
        check=True, capture_output=True,
    )
    return ca_pem, srv_pem, srv_key


def _make_tls_factory(ca_pem: Path):
    def _factory(_policy=None):
        ctx = ssl.create_default_context(cafile=str(ca_pem))
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx
    return _factory


def _compile_elf(work: Path, name: str = 'r1_fixture.elf') -> tuple[Path, str]:
    c_src = work / 'r1_fixture.c'
    c_src.write_text(
        'int r1_calc(int x) { return x * 5 + 2; }\n'
        'int main(void) { return r1_calc(3) - 17; }\n',
        encoding='utf-8',
    )
    out = work / name
    subprocess.run(['cc', '-O1', '-fno-pie', '-no-pie', '-o', str(out), str(c_src)], check=True, capture_output=True)
    return out, hashlib.sha256(out.read_bytes()).hexdigest()


class _LoopbackTLSServer:
    def __init__(self, responder, cert_pem: Path, key_pem: Path) -> None:
        self.responder = responder
        self.cert_pem = cert_pem
        self.key_pem = key_pem
        self.requests: list[dict] = []
        self._server = None
        self._thread = None
        self.port = 0

    @property
    def base_url(self) -> str:
        return f'https://127.0.0.1:{self.port}/v1'

    def start(self) -> '_LoopbackTLSServer':
        outer = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def log_message(self, fmt, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get('Content-Length') or '0')
                raw = self.rfile.read(length) if length else b''
                rec = {
                    'path': self.path,
                    'auth': self.headers.get('Authorization', ''),
                    'body': json.loads(raw.decode('utf-8')) if raw else None,
                }
                idx = len(outer.requests)
                outer.requests.append(rec)
                status, payload = outer.responder(rec, idx)
                out = json.dumps(payload).encode('utf-8')
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(out)))
                self.send_header('Connection', 'close')
                self.end_headers()
                self.wfile.write(out)

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(('127.0.0.1', 0))
        self.port = sock.getsockname()[1]
        sock.close()

        httpd = http.server.ThreadingHTTPServer(('127.0.0.1', self.port), _Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(self.cert_pem), keyfile=str(self.key_pem))
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        self._server = httpd
        self._thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def close(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None


class LiveGuiAcceptanceFixesR1Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self._tmp = tempfile.mkdtemp(prefix='r1fix_')
        self.root = Path(self._tmp)
        self.cfg = self.root / 'cfg'
        self.data = self.root / 'data'
        self.cfg.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.data.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.reg_dir = self.cfg / 'api_providers'
        self.state_dir = self.data / 'goal-runs'
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.env = mock.patch.dict(
            os.environ,
            {
                'REHKC_CONFIG_DIR': str(self.cfg),
                'REHKC_DATA_DIR': str(self.data),
                'XDG_CONFIG_HOME': str(self.cfg),
                'XDG_DATA_HOME': str(self.data),
                'REHKC_DISABLE_AUTO_TOOL_UPDATES': '1',
            },
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        self.mem_backend = _InMemorySecretBackend()
        self.secret_store = SecretStore(
            backend=self.mem_backend,
            service_name='ankare-test-r1-fixes',
        )
        self.dialogs: list[GoalDialog] = []

    def tearDown(self):
        for dlg in self.dialogs:
            try:
                dlg.close()
                dlg.deleteLater()
            except Exception:
                pass
        self.app.processEvents()
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _make_registry(self) -> ApiProviderRegistry:
        guard = SqliteSecretReferenceGuard(
            [self.state_dir / '_no_runs.sqlite'],
            registry_dir=self.reg_dir,
            scope_complete=True,
            allow_nonexistent_db=True,
        )
        return ApiProviderRegistry(
            directory=self.reg_dir,
            secret_store=self.secret_store,
            reference_guard=guard,
        )

    def _make_dialog(self, *, transport=None) -> GoalDialog:
        with mock.patch.object(GoalDialog, '_schedule_startup_catalog_refresh'):
            dlg = GoalDialog()
        self.dialogs.append(dlg)
        dlg.role_panel.antigravity_account_store = AntigravityAccountStore(self.root / 'ag_accounts')
        dlg.role_panel.reload_antigravity_accounts()
        dlg.provider_accounts_window.api_provider_panel.set_registry_overrides(
            registry_dir=self.reg_dir,
            secret_store=self.secret_store,
            transport=transport,
        )
        dlg.role_panel.set_api_provider_registry(registry_dir=self.reg_dir)
        dlg._on_api_provider_registry_changed()
        self.app.processEvents()
        return dlg

    def _seed_external_model(
        self,
        reg: ApiProviderRegistry,
        *,
        display_name: str = 'Test Sağlayıcı',
        base_url: str = 'https://api.example.invalid/v1',
        account_label: str = 'Birincil Hesap',
        raw_secret: str = SYNTH_KEY_PRIMARY,
        raw_model_id: str = 'org/Synth-Model:v1',
        enabled_for_roles: bool = True,
        pricing: ModelPricing | None = None,
        network_policy: NetworkPolicy | None = None,
        capabilities: ModelCapabilities | None = None,
    ):
        inst, _ = reg.create_provider_instance(
            display_name=display_name,
            base_url=base_url,
            network_policy=network_policy,
        )
        acct, _ = reg.create_account(
            instance_id=inst.instance_id,
            display_label=account_label,
            raw_secret=raw_secret,
        )
        caps = capabilities or ModelCapabilities(
            context_window_tokens=32768,
            context_window_provenance='user_declared',
            max_output_tokens=2048,
            max_output_provenance='user_declared',
            structured_output_mode='json_schema_strict',
            structured_output_provenance='user_declared',
            reasoning_mode='openai_reasoning_effort',
            reasoning_provenance='user_declared',
            reasoning_allowed_efforts=('low', 'medium', 'high'),
            usage_reporting='reported',
        )
        entry, snap = reg.add_manual_model(
            instance_id=inst.instance_id,
            account_id=acct.account_id,
            raw_model_id=raw_model_id,
            enabled_for_roles=enabled_for_roles,
            capabilities=caps,
            pricing=pricing or ModelPricing(pricing_provenance='unknown'),
        )
        return inst, acct, entry, snap

    def _assign_four_active_roles_to_api(self, dlg: GoalDialog, *, effort: str = 'low') -> None:
        rp = dlg.role_panel
        rp.enabled_box.setChecked(True)
        rp.goal_grant.setChecked(True)
        rp.scope_grant.setChecked(True)
        for role in ACTIVE_STATIC_ROLES:
            row = rp.rows[role]
            row['mode'].setCurrentIndex(row['mode'].findData('manual'))
            row['provider'].setCurrentIndex(row['provider'].findData('api_provider'))
            if row['model'].count() > 0:
                row['model'].setCurrentIndex(0)
            if row['thinking'].isEnabled() and row['thinking'].findData(effort) >= 0:
                row['thinking'].setCurrentIndex(row['thinking'].findData(effort))
        self.app.processEvents()

    # ------------------------------------------------------------------
    # FIND-LIVE-01: 4 active roles only, optional legacy roles, blockers
    # ------------------------------------------------------------------

    def test_01_find_live_01_four_active_roles_save_reopen_legacy_and_blockers(self):
        reg = self._make_registry()
        self._seed_external_model(reg, raw_model_id='org/Unified-Active-Model')

        dlg = self._make_dialog()
        rp = dlg.role_panel
        w_rol = dlg.role_assignments_window
        w_rol.show_and_focus()
        self.app.processEvents()

        # Empty local LM Studio catalog; assign ONLY the 4 active static roles to external API model
        self.assertEqual([e for e in rp.catalog.values() if e['profile']['provider'] == 'lmstudio'], [])
        self._assign_four_active_roles_to_api(dlg, effort='low')

        # Inactive legacy roles (semantic, critic-final) are clearly marked optional & unassigned
        for opt_role in OPTIONAL_LEGACY_ROLES:
            self.assertIn('Opsiyonel', rp.rows[opt_role]['capability'].text())

        # Apply & Tamam MUST succeed cleanly (no red 'semantic: kullanılabilir model seçilmedi' error!)
        self.assertTrue(w_rol.apply_changes())
        self.assertNotEqual(w_rol.validation_frame.property('banner'), 'error')
        self.assertNotIn('semantic', w_rol.validation_label.text().lower())

        # Document contains ONLY the 4 active roles, validates cleanly via shared validate_policy()
        target_sha = 'a' * 64
        doc = rp.document(target_sha)
        validated = validate_policy(doc, target=target_sha)
        self.assertEqual(set(validated['roles'].keys()), set(ACTIVE_STATIC_ROLES))
        for role in ACTIVE_STATIC_ROLES:
            prof = validated['profiles'][validated['roles'][role]['profile']]
            self.assertEqual(prof['provider'], 'api_provider')
            self.assertEqual(prof['reasoning_effort'], 'low')
        for opt_role in OPTIONAL_LEGACY_ROLES:
            self.assertNotIn(opt_role, validated['roles'])

        # Close via Tamam, reopen RoleAssignmentsWindow, and restore policy in a fresh GoalDialog -> exact 4 active roles restored cleanly
        w_rol.ok_button.click()
        self.app.processEvents()
        self.assertFalse(w_rol.isVisible())
        w_rol.show_and_focus()
        self.app.processEvents()
        for role in ACTIVE_STATIC_ROLES:
            self.assertEqual(rp.rows[role]['provider'].currentData(), 'api_provider')
            self.assertEqual(rp.rows[role]['thinking'].currentData(), 'low')

        dlg2 = self._make_dialog()
        rp2 = dlg2.role_panel
        rp2.set_document(validated)
        self.app.processEvents()
        self.assertTrue(rp2.enabled_box.isChecked())
        for role in ACTIVE_STATIC_ROLES:
            self.assertEqual(rp2.rows[role]['provider'].currentData(), 'api_provider')
            self.assertEqual(rp2.rows[role]['thinking'].currentData(), 'low')
        ok_reopen, issues_reopen = rp2.validate_local_setup()
        self.assertTrue(ok_reopen, issues_reopen)
        self.assertEqual(issues_reopen, [])

        # Missing an ACTIVE role MUST still hard-block!
        bad_doc = json.loads(json.dumps(validated))
        del bad_doc['roles']['critic']
        with self.assertRaises(ValueError):
            validate_policy(bad_doc, target=target_sha)

        # Unassigning an active role in GUI (switching critic to lmstudio with empty catalog) MUST hard-block Apply!
        w2 = dlg2.role_assignments_window
        w2.show_and_focus()
        rp2.rows['critic']['provider'].setCurrentIndex(rp2.rows['critic']['provider'].findData('lmstudio'))
        self.app.processEvents()
        self.assertFalse(w2.apply_changes())
        self.assertTrue(w2.validation_frame.isVisible())
        self.assertIn('critic', w2.validation_label.text().lower())

        # Cancel reverts uncommitted invalid change cleanly!
        w2.cancel_button.click()
        self.app.processEvents()
        self.assertEqual(rp2.rows['critic']['provider'].currentData(), 'api_provider')

        # Explicitly assigned legacy 6-role policy still round-trips & validates cleanly!
        rp2.set_catalog([_mock_lm_entry('local-legacy-opt')])
        dlg2._on_api_provider_registry_changed()
        for opt_role in OPTIONAL_LEGACY_ROLES:
            rp2.rows[opt_role]['mode'].setCurrentIndex(rp2.rows[opt_role]['mode'].findData('manual'))
            rp2.rows[opt_role]['provider'].setCurrentIndex(rp2.rows[opt_role]['provider'].findData('lmstudio'))
            rp2.rows[opt_role]['model'].setCurrentIndex(0)
        doc6 = rp2.document(target_sha)
        val6 = validate_policy(doc6, target=target_sha)
        self.assertEqual(set(val6['roles'].keys()), set(ACTIVE_STATIC_ROLES) | set(OPTIONAL_LEGACY_ROLES))
        dlg3 = self._make_dialog()
        dlg3.role_panel.set_catalog([_mock_lm_entry('local-legacy-opt')])
        dlg3._on_api_provider_registry_changed()
        dlg3.role_panel.set_document(val6)
        self.assertEqual(dlg3.role_panel.rows['semantic']['provider'].currentData(), 'lmstudio')
        self.assertEqual(dlg3.role_panel.rows['critic-final']['provider'].currentData(), 'lmstudio')

    # ------------------------------------------------------------------
    # FIND-LIVE-02: Shared typed severity contract & warning parity
    # ------------------------------------------------------------------

    def test_02_find_live_02_shared_severity_warnings_dialog_and_fail_closed_blockers(self):
        reg = self._make_registry()
        inst, acct, entry, snap = self._seed_external_model(
            reg,
            raw_model_id='org/Advisory-Only-Model',
            pricing=ModelPricing(pricing_provenance='unknown'),
        )
        dlg = self._make_dialog()
        rp = dlg.role_panel
        w_rol = dlg.role_assignments_window
        self._assign_four_active_roles_to_api(dlg, effort='low')

        # 1. Shared policy contract emits typed advisory findings, ZERO blocking issues, actual_model_verified=False
        prof = build_api_provider_profile(
            snap,
            registry_dir=self.reg_dir,
            instance_id=inst.instance_id,
            account_id=acct.account_id,
            raw_model_id=entry.raw_model_id,
            enrich=True,
        )
        cap_summary = profile_capability_summary(prof)
        self.assertTrue(cap_summary['supported'])
        self.assertEqual(cap_summary['blocking_issues'], [])
        self.assertTrue(len(cap_summary['advisory_warnings']) >= 1)
        self.assertTrue(all(f['severity'] == 'warn' for f in cap_summary['findings']))

        diag = rp.validate_local_setup_detailed()
        self.assertTrue(diag['ok'])
        self.assertEqual(diag['blocking_issues'], [])
        # Pricing=unknown -> 2 advisory warnings per active role (actual_model_verified=False + pricing_unknown) = 8 total
        self.assertEqual(len(diag['advisory_warnings']), 8)
        self.assertTrue(all(f['role'] in ACTIVE_STATIC_ROLES for f in diag['findings']))
        self.assertTrue(all(f['severity'] == 'warn' for f in diag['findings']))

        # 2. Apply/Tamam SUCCEED while advisory warnings stay clearly visible (non-blocking)
        w_rol.show_and_focus()
        self.assertTrue(w_rol.apply_changes())
        self.assertNotEqual(w_rol.validation_frame.property('banner'), 'error')
        self.assertTrue(rp.validation_notice.isVisible())
        self.assertIn('bilgilendirme uyarısı; engel yok', rp.validation_notice.text())

        # 3. WorkspaceWarningsDialog & badge show EXACT 8 yellow warnings for unknown pricing (and 4 for known pricing),
        #    ZERO LM Studio empty warnings, ZERO inactive-role warnings!
        warnings = dlg.collect_workspace_warnings()
        self.assertEqual(len(warnings), 8, warnings)
        self.assertTrue(all(w['severity'] == 'warn' for w in warnings))
        self.assertTrue(all(w['id'].startswith('role_issue_') for w in warnings))
        self.assertTrue(all(w['title'] == 'Rol / model bilgilendirme uyarısı' for w in warnings))
        self.assertFalse(any(w['id'] == 'lmstudio_empty' for w in warnings))
        self.assertFalse(any('semantic' in w.get('reason', '') or 'critic-final' in w.get('reason', '') for w in warnings))
        dlg._sync_workspace_views()
        self.assertEqual(dlg._workspace_warnings, warnings)
        self.assertIn('8', dlg.summary_readiness_pill.text())
        self.assertEqual(dlg.summary_readiness_pill.property('pill'), 'warn')

        # Switching model to known pricing drops pricing_unknown -> EXACT 4 yellow warnings (1 per active role)!
        reg.update_catalog_entry(
            entry.catalog_entry_id,
            pricing=ModelPricing(
                pricing_provenance='user_declared',
                input_per_million_micros=120_000,
                output_per_million_micros=500_000,
            ),
        )
        dlg._on_api_provider_registry_changed()
        self.app.processEvents()
        warnings_4 = dlg.collect_workspace_warnings()
        self.assertEqual(len(warnings_4), 4, warnings_4)
        self.assertTrue(all(w['severity'] == 'warn' for w in warnings_4))
        self.assertIn('4', dlg.summary_readiness_pill.text())
        self.assertEqual(dlg.summary_readiness_pill.property('pill'), 'warn')

        # 4. Mixed warning + genuine blocker MUST remain fail-closed (no blanket string filtering!)
        # 4a. Cloud consent revoked -> hard block
        rp.goal_grant.setChecked(False)
        self.app.processEvents()
        self.assertFalse(w_rol.apply_changes())
        self.assertTrue(w_rol.validation_frame.isVisible())
        rp.goal_grant.setChecked(True)
        self.app.processEvents()
        self.assertTrue(w_rol.apply_changes())

        # 4b. Disabling the external model -> hard block even though advisory warnings also exist
        reg.update_catalog_entry(entry.catalog_entry_id, enabled_for_roles=False)
        dlg._on_api_provider_registry_changed()
        self.app.processEvents()
        diag_dis = rp.validate_local_setup_detailed()
        self.assertFalse(diag_dis['ok'])
        self.assertTrue(len(diag_dis['blocking_issues']) >= 1)
        self.assertFalse(w_rol.apply_changes())
        self.assertTrue(w_rol.validation_frame.isVisible())
        self.assertEqual(w_rol.validation_frame.property('banner'), 'error')

        # Re-enable model -> recovers cleanly!
        reg.update_catalog_entry(entry.catalog_entry_id, enabled_for_roles=True)
        dlg._on_api_provider_registry_changed()
        self.app.processEvents()
        self.assertTrue(w_rol.apply_changes())

        # 4c. Unknown / invalid provider profile in evaluate_role_map_diagnostics -> fail-closed error
        bad_doc = json.loads(json.dumps(rp.document('0' * 64)))
        bad_pid = bad_doc['roles']['planner']['profile']
        bad_doc['profiles']['bad_untrusted'] = {'provider': 'mystery_untrusted', 'model': 'x'}
        bad_doc['roles']['planner']['profile'] = 'bad_untrusted'
        bad_diag = evaluate_role_map_diagnostics(bad_doc, target_sha256='0' * 64)
        self.assertFalse(bad_diag['ok'])
        self.assertTrue(any(f['severity'] == 'error' for f in bad_diag['findings']))

    # ------------------------------------------------------------------
    # FIND-LIVE-01 + 02 + 04: Synthetic end-to-end static run with receipts
    # ------------------------------------------------------------------

    def test_03_synthetic_end_to_end_four_active_role_static_run_with_exact_cost_receipts(self):
        target, sha = _compile_elf(self.root)
        ca_pem, cert_pem, key_pem = _make_ephemeral_tls(self.root)
        seen_roles: list[str] = []

        def _responder(req_rec, idx):
            body = req_rec['body']
            self.assertEqual(req_rec['auth'], f'Bearer {SYNTH_KEY_PRIMARY}')
            self.assertEqual(body['model'], 'org/R1-Static-Model:v1')
            self.assertEqual(body.get('reasoning_effort'), 'low')
            user_obj = json.loads(body['messages'][1]['content'])
            role = user_obj['role']
            seen_roles.append(role)
            ev_ids = [e['id'] for e in user_obj['evidence']]
            req_refs = (user_obj.get('decision_constraints') or {}).get('required_evidence_refs') or []
            refs = sorted(set(req_refs) | {ev_ids[0]})
            claims = []
            if role == 'critic':
                # r1_calc(3) == 3 * 5 + 2 == 17
                claims = [
                    {
                        'kind': 'function_return',
                        'procedure': 'r1_calc',
                        'abi': SYSV_ABI,
                        'arguments': [3],
                        'expected_return': 17,
                        'evidence_refs': refs,
                    }
                ]
            dec = {
                'assessment': 'insufficient',
                'rationale': f'Synthetic R1 static decision for {role}',
                'hypotheses': [f'Scoped hypothesis for {role}'],
                'actions': [],
                'claims': claims,
                'missing_requirements': ['more observations'],
                'evidence_refs': refs,
            }
            payload = {
                'id': f'chatcmpl-r1-{idx}',
                'model': body['model'],
                'choices': [
                    {
                        'index': 0,
                        'message': {'role': 'assistant', 'content': json.dumps(dec)},
                        'finish_reason': 'stop',
                    }
                ],
                'usage': {'prompt_tokens': 1000, 'completion_tokens': 500, 'total_tokens': 1500},
            }
            return (200, payload)

        srv = _LoopbackTLSServer(_responder, cert_pem, key_pem).start()
        try:
            reg = self._make_registry()
            # Store exact USD pricing 0,12 input / 0,50 output via parse_usd_per_million_to_micros!
            in_micros = parse_usd_per_million_to_micros('0,12')
            out_micros = parse_usd_per_million_to_micros('0,50')
            self.assertEqual(in_micros, 120_000)
            self.assertEqual(out_micros, 500_000)
            self._seed_external_model(
                reg,
                display_name='Loopback TLS Sağlayıcı',
                base_url=srv.base_url,
                raw_model_id='org/R1-Static-Model:v1',
                pricing=ModelPricing(
                    pricing_provenance='user_declared',
                    input_per_million_micros=in_micros,
                    output_per_million_micros=out_micros,
                ),
                network_policy=NetworkPolicy(
                    require_https=True,
                    local_http_opt_in=False,
                    local_access_scope=LOCAL_ACCESS_SCOPE_LOOPBACK,
                ),
            )
            dlg = self._make_dialog()
            self._assign_four_active_roles_to_api(dlg, effort='low')
            self.assertTrue(dlg.role_assignments_window.apply_changes())
            pol = dlg.role_panel.document(sha)
            validated = validate_policy(pol, target=sha)
            self.assertEqual(set(validated['roles'].keys()), set(ACTIVE_STATIC_ROLES))

            transport = HardenedApiTransport(tls_context_factory=_make_tls_factory(ca_pem))
            rt_ctx = ApiProviderRuntimeContext(registries={self.reg_dir: reg}, transport=transport, receipt_v2=True)
            db_path = self.root / 'r1_e2e_state.sqlite'

            with api_provider_runtime_scope(rt_ctx):
                roles, prepare = make_roles(validated, sha)
                op_reg = registry_for(model=roles)
                register_routing_operations(op_reg, receipt_version=2)
                cfg = dict(
                    configuration_for(model=roles, goal='Verify r1_calc(3)'),
                    role_policy=validated,
                    role_models=roles.pin,
                )
                es = EvidenceStore(db_path)
                try:
                    with RunCoordinator(
                        target,
                        es,
                        op_reg,
                        local_authority(op_reg),
                        configuration=cfg,
                        budgets={'model_calls': 12, 'tokens': 500_000},
                    ) as coord:
                        roles.bind(coord, prepare)
                        coord.master.run(static_tasks())
                        loop = LlmAnalysis(coord.master, roles, None, 'Verify r1_calc(3)')
                        p_val, p_id = loop.decide('planner', 'Plan static check', allowed_actions=[])
                        a_val, a_id = loop.decide('analyst', 'Analyze r1_calc', allowed_actions=[], required_refs=(p_id,))
                        ar_val, ar_id = loop.decide('analyst-review', 'Review analysis', allowed_actions=[], required_refs=(a_id,))
                        c_val, c_id = loop.decide('critic', 'Emit claim', allowed_actions=[], required_refs=(ar_id,))
                        self.assertIsNotNone(p_val)
                        self.assertIsNotNone(a_val)
                        self.assertIsNotNone(ar_val)
                        self.assertIsNotNone(c_val)
                        claim_report = collect_claims(loop)
                        self.assertEqual(len(claim_report['verdicts']), 1)
                        self.assertEqual(claim_report['verdicts'][0]['status'], 'verified')
                        self.assertEqual(claim_report['verdicts'][0]['observed_return'], 17)
                        us = usage_summary(coord.journal, coord.run_id)
                        self.assertEqual(us['verified_terminal_count'], 4)
                        self.assertEqual(us['actual_usage']['input_tokens'], 4000)
                        self.assertEqual(us['actual_usage']['output_tokens'], 2000)
                        self.assertEqual(us['api_provider_accounting']['cost_status'], 'computed')
                        # Per call: (1000 * 120_000 + 500 * 500_000) / 1_000_000 = 120 + 250 = 370 micros
                        # 4 calls = 1480 micro-USD exact!
                        self.assertEqual(us['api_provider_accounting']['cost_usd_micros'], 1480)
                        self.assertFalse(negative_tasks(coord.journal, coord.run_id))
                finally:
                    es.close()

            self.assertEqual(seen_roles, ['planner', 'analyst', 'analyst-review', 'critic'])
            self.assertEqual(len(srv.requests), 4)
            # Zero plaintext secret leakage into SQLite DB
            self.assertNotIn(SYNTH_KEY_PRIMARY.encode(), db_path.read_bytes())
        finally:
            srv.close()

    # ------------------------------------------------------------------
    # FIND-LIVE-03: Connection test for disabled-for-roles + confirmation
    # ------------------------------------------------------------------

    def test_04_find_live_03_connection_test_disabled_for_roles_confirmation_and_safeguards(self):
        transport = _FakeTransport(
            [
                {
                    'id': 'chatcmpl-r1-disabled-test',
                    'model': 'org/Disabled-For-Roles:v1',
                    'choices': [
                        {
                            'index': 0,
                            'message': {'role': 'assistant', 'content': '{"ready": true}'},
                            'finish_reason': 'stop',
                        }
                    ],
                    'usage': {'prompt_tokens': 9, 'completion_tokens': 4, 'total_tokens': 13},
                }
            ]
        )
        reg = self._make_registry()
        inst, acct, entry, snap = self._seed_external_model(
            reg,
            raw_model_id='org/Disabled-For-Roles:v1',
            enabled_for_roles=False,
            pricing=ModelPricing(
                pricing_provenance='user_declared',
                input_per_million_micros=120_000,
                output_per_million_micros=500_000,
            ),
        )

        # 1. Production admission MUST still reject model_not_enabled_for_roles; connection-test admission waives ONLY that!
        prod_adm = evaluate_production_run_admission(entry, inst, acct, safety_reserve_tokens=512)
        self.assertFalse(prod_adm.admissible)
        self.assertEqual(prod_adm.blocking_reasons, ('model_not_enabled_for_roles',))

        test_adm = evaluate_connection_test_admission(entry, inst, acct, safety_reserve_tokens=512)
        self.assertTrue(test_adm.admissible)
        self.assertEqual(test_adm.blocking_reasons, ())
        self.assertIn('model_disabled_for_roles_test_only', test_adm.warnings)

        # Normal production profile & adapter builders MUST STILL fail closed on enabled_for_roles=False!
        with self.assertRaises(ValueError):
            build_api_provider_profile(
                snap,
                registry_dir=self.reg_dir,
                instance_id=inst.instance_id,
                account_id=acct.account_id,
                raw_model_id=entry.raw_model_id,
            )
        conn_prof = build_api_provider_connection_test_profile(
            snap,
            registry_dir=self.reg_dir,
            instance_id=inst.instance_id,
            account_id=acct.account_id,
            raw_model_id=entry.raw_model_id,
            enrich=True,
        )
        self.assertEqual(conn_prof['model'], 'org/Disabled-For-Roles:v1')
        rt_ctx = ApiProviderRuntimeContext(registries={self.reg_dir: reg}, transport=transport)
        with api_provider_runtime_scope(rt_ctx):
            with self.assertRaises(Exception):
                adp_dis = build_role_adapter(
                    conn_prof,
                    target='0' * 64,
                    transfer={'allow_goal': True, 'allow_task_scope': True},
                    connection_test_only=False,
                )
                adp_dis.prepare()
            with self.assertRaises(ValueError):
                build_role_adapter(
                    conn_prof,
                    target='0' * 64,
                    transfer={'allow_goal': True, 'allow_task_scope': True},
                    max_calls=2,
                    connection_test_only=True,
                )

        # 2. GUI panel tests
        dlg = self._make_dialog(transport=transport)
        panel = dlg.provider_accounts_window.api_provider_panel
        rp = dlg.role_panel
        # RolePanel MUST NOT offer enabled_for_roles=False model as selectable candidate!
        self.assertEqual([e for e in rp.catalog.values() if e['profile']['provider'] == 'api_provider'], [])

        # Cloud consent OFF -> 0 sends, no confirmation dialog
        with mock.patch('rehkc_api_provider_panel.confirm_api_connection_test') as mock_q:
            panel.btn_test_model.click()
            self.app.processEvents()
            mock_q.assert_not_called()
        self.assertEqual(transport.requests, [])

        # Enable cloud consent -> confirmation dialog shown; Cancel (No) -> 0 sends!
        rp.goal_grant.setChecked(True)
        rp.scope_grant.setChecked(True)
        captured_prompts: list[str] = []

        default_no = []

        def _cancel_confirm():
            dialog = self.app.activeModalWidget()
            captured_prompts.append(dialog.findChild(QPlainTextEdit).toPlainText())
            button = dialog.findChild(QDialogButtonBox).button(QDialogButtonBox.No)
            default_no.append(button.isDefault())
            button.click()

        QTimer.singleShot(0, _cancel_confirm)
        panel.btn_test_model.click()
        self.app.processEvents()
        self.assertEqual(default_no, [True])
        self.assertEqual(len(captured_prompts), 1)
        prompt_text = captured_prompts[0]
        self.assertIn(inst.base_url, prompt_text)
        self.assertIn(acct.secret_ref.masked_hint, prompt_text)
        self.assertIn('org/Disabled-For-Roles:v1', prompt_text)
        self.assertIn('max_calls=1', prompt_text)
        self.assertIn('0,12', prompt_text)
        self.assertIn('enabled_for_roles=False', prompt_text)
        self.assertNotIn(SYNTH_KEY_PRIMARY, prompt_text)
        self.assertEqual(transport.requests, [])

        # Confirm (Yes) -> exactly 1 bounded JSON probe request; enabled_for_roles STAYS False!
        with mock.patch('rehkc_api_provider_panel.confirm_api_connection_test', return_value=True):
            panel.btn_test_model.click()
            deadline = time.monotonic() + 3.0
            while panel._test_worker is not None and time.monotonic() < deadline:
                self.app.processEvents()
                time.sleep(0.01)
            self.app.processEvents()
        self.assertEqual(len(transport.requests), 1)
        self.assertIn('DOĞRULANDI', panel.status_label.text())
        self.assertIn('model ağırlığı bağımsız doğrulanmaz', panel.status_label.text())
        self.assertIn('kapalı kaldı', panel.status_label.text())
        self.assertIsNotNone(panel._last_test_result)
        self.assertFalse(panel._last_test_result['actual_model_verified'])
        self.assertTrue(panel._last_test_result['enabled_for_roles_unchanged'])
        reloaded = reg.load_snapshot().get_catalog_entry(entry.catalog_entry_id)
        self.assertFalse(reloaded.enabled_for_roles)

        # 3. Stale selection change during slow test discards late completion cleanly!
        entry2, _ = reg.add_manual_model(
            instance_id=inst.instance_id,
            account_id=acct.account_id,
            raw_model_id='org/Second-Model:v1',
            enabled_for_roles=False,
            capabilities=entry.capabilities,
        )
        slow_transport = _FakeTransport(delay_seconds=0.18)
        panel.set_registry_overrides(transport=slow_transport)
        panel.refresh_from_registry()
        panel._selected_catalog_entry_id = entry.catalog_entry_id
        panel._render_catalog_table()
        panel._last_test_result = None
        with mock.patch('rehkc_api_provider_panel.confirm_api_connection_test', return_value=True):
            panel.btn_test_model.click()
            self.app.processEvents()
            # Switch selection to second model while test is in flight
            panel._selected_catalog_entry_id = entry2.catalog_entry_id
            panel._render_catalog_table()
            deadline = time.monotonic() + 3.0
            while panel._test_worker is not None and time.monotonic() < deadline:
                self.app.processEvents()
                time.sleep(0.01)
            self.app.processEvents()
        self.assertIsNone(panel._last_test_result, 'Stale completion must be discarded after selection change')

        # 4. Real blockers MUST still refuse connection test with 0 sends!
        panel.set_registry_overrides(transport=transport)
        before_count = len(transport.requests)
        # 4a. disabled_by_user
        reg.update_catalog_entry(entry.catalog_entry_id, availability_state='disabled_by_user')
        panel.refresh_from_registry()
        panel._selected_catalog_entry_id = entry.catalog_entry_id
        panel._render_catalog_table()
        with mock.patch('rehkc_api_provider_panel.confirm_api_connection_test') as mock_q:
            panel.btn_test_model.click()
            self.app.processEvents()
            mock_q.assert_not_called()
        self.assertEqual(len(transport.requests), before_count)
        self.assertIn('model_disabled_by_user', panel.status_label.text())

        # 4b. disabled provider
        reg.update_catalog_entry(entry.catalog_entry_id, availability_state='manual_unverified')
        reg.update_provider_instance(inst.instance_id, enabled=False)
        panel.refresh_from_registry()
        with mock.patch('rehkc_api_provider_panel.confirm_api_connection_test') as mock_q:
            panel.btn_test_model.click()
            self.app.processEvents()
            mock_q.assert_not_called()
        self.assertEqual(len(transport.requests), before_count)
        self.assertIn('provider_instance_disabled', panel.status_label.text())

        # 4c. active-run lock blocks btn_test_model completely
        reg.update_provider_instance(inst.instance_id, enabled=True)
        panel.refresh_from_registry()
        panel.set_locked(True)
        self.assertFalse(panel.btn_test_model.isEnabled())
        with mock.patch('rehkc_api_provider_panel.confirm_api_connection_test') as mock_q:
            panel._on_test_model()
            mock_q.assert_not_called()
        self.assertEqual(len(transport.requests), before_count)

    # ------------------------------------------------------------------
    # FIND-LIVE-04: Direct USD/1M decimal pricing & exact micro-USD storage
    # ------------------------------------------------------------------

    def test_05_find_live_04_usd_decimal_parsing_formatting_and_dialog_roundtrip(self):
        # 1. Exact parser acceptance matrix (Turkish comma, dot, explicit zero, 6 decimals, bounds)
        valid_cases = [
            ('0', 0),
            ('0,00', 0),
            ('0.00', 0),
            ('0.12', 120_000),
            ('0,12', 120_000),
            ('0.50', 500_000),
            ('0,50', 500_000),
            ('1', 1_000_000),
            ('0,000001', 1),
            ('0.000001', 1),
            ('12,345678', 12_345_678),
            ('99999,999999', 99_999_999_999),
            ('100000', 100_000_000_000),
            ('  0,12  ', 120_000),
        ]
        for raw, expected in valid_cases:
            self.assertEqual(parse_usd_per_million_to_micros(raw), expected, raw)

        # 2. Strict rejection matrix (zero silent rounding, zero mixed/malformed separators)
        invalid_cases = [
            '',
            '   ',
            '-0,12',
            '-1',
            '+0,12',
            '1,234.56',
            '1.234,56',
            '0,1,2',
            '0.1.2',
            '0,1234567',
            '0.0000001',
            '100000,000001',
            'abc',
            'NaN',
            'inf',
            '0,',
            ',5',
            '.5',
        ]
        for bad in invalid_cases:
            with self.assertRaises(ValueError, msg=f'expected ValueError for {bad!r}'):
                parse_usd_per_million_to_micros(bad)

        # 3. Exact formatting matrix
        self.assertEqual(format_micros_to_usd_per_million(None), '')
        self.assertEqual(format_micros_to_usd_per_million(0), '0,00')
        self.assertEqual(format_micros_to_usd_per_million(120_000), '0,12')
        self.assertEqual(format_micros_to_usd_per_million(500_000), '0,50')
        self.assertEqual(format_micros_to_usd_per_million(1), '0,000001')
        self.assertEqual(format_micros_to_usd_per_million(12_345_678), '12,345678')

        # 4. Qt ApiModelDialog round-trip: unknown vs explicit zero vs Turkish comma vs dot vs legacy micro-USD vs Cancel
        reg = self._make_registry()
        inst, acct, entry, _ = self._seed_external_model(
            reg,
            raw_model_id='org/Price-Roundtrip:v1',
            pricing=ModelPricing(pricing_provenance='unknown'),
        )
        dlg = self._make_dialog()
        panel = dlg.provider_accounts_window.api_provider_panel

        # 4a. Unknown keeps inputs disabled & empty; saving preserves unknown (None micros, never 0!)
        d_unk = ApiModelDialog(panel, instance=inst, account=acct, entry=entry)
        self.assertFalse(d_unk.prc_in_edit.isEnabled())
        self.assertFalse(d_unk.prc_out_edit.isEnabled())
        self.assertEqual(d_unk.prc_in_edit.text(), '')
        self.assertEqual(d_unk.prc_out_edit.text(), '')
        _, _, prc_unk = d_unk.build_model_objects()
        self.assertEqual(prc_unk.pricing_provenance, 'unknown')
        self.assertIsNone(prc_unk.input_per_million_micros)
        self.assertIsNone(prc_unk.output_per_million_micros)
        d_unk.deleteLater()

        # 4b. Edit dialog with Turkish comma (0,12 / 0,50) -> stores exact 120_000 / 500_000 micros in registry.json
        def _drive_comma():
            d = next(w for w in self.app.topLevelWidgets() if isinstance(w, ApiModelDialog) and w.isVisible())
            d.prc_prov_combo.setCurrentIndex(d.prc_prov_combo.findData('user_declared'))
            d.prc_in_edit.setText('0,12')
            d.prc_out_edit.setText('0,50')
            self.assertIn('120,000', d.prc_micros_hint_label.text())
            self.assertIn('500,000', d.prc_micros_hint_label.text())
            d.accept()

        QTimer.singleShot(15, _drive_comma)
        panel.btn_edit_model.click()
        self.app.processEvents()
        saved = reg.load_snapshot().get_catalog_entry(entry.catalog_entry_id)
        self.assertEqual(saved.pricing.pricing_provenance, 'user_declared')
        self.assertEqual(saved.pricing.input_per_million_micros, 120_000)
        self.assertEqual(saved.pricing.output_per_million_micros, 500_000)

        # Verify raw JSON on disk uses exact legacy integer micro-USD fields unchanged!
        raw_reg = json.loads((self.reg_dir / 'registry.json').read_text(encoding='utf-8'))
        raw_prc = raw_reg['catalog'][0]['pricing']
        self.assertEqual(raw_prc['input_per_million_micros'], 120_000)
        self.assertEqual(raw_prc['output_per_million_micros'], 500_000)

        # 4c. Reopen legacy micro-USD record -> displays '0,12' and '0,50' directly!
        d_reopen = ApiModelDialog(panel, instance=inst, account=acct, entry=saved)
        self.assertEqual(d_reopen.prc_in_edit.text(), '0,12')
        self.assertEqual(d_reopen.prc_out_edit.text(), '0,50')
        d_reopen.deleteLater()

        # 4d. Explicit zero (0,00 / 0) stored as exact 0 (distinct from unknown!)
        def _drive_zero():
            d = next(w for w in self.app.topLevelWidgets() if isinstance(w, ApiModelDialog) and w.isVisible())
            d.prc_prov_combo.setCurrentIndex(d.prc_prov_combo.findData('user_declared'))
            d.prc_in_edit.setText('0,00')
            d.prc_out_edit.setText('0')
            d.accept()

        QTimer.singleShot(15, _drive_zero)
        panel.btn_edit_model.click()
        self.app.processEvents()
        saved_zero = reg.load_snapshot().get_catalog_entry(entry.catalog_entry_id)
        self.assertEqual(saved_zero.pricing.pricing_provenance, 'user_declared')
        self.assertEqual(saved_zero.pricing.input_per_million_micros, 0)
        self.assertEqual(saved_zero.pricing.output_per_million_micros, 0)

        # 4e. Invalid >6 decimal input stays open with visible error; Cancel preserves previously committed values!
        attempts = {'n': 0}

        def _drive_invalid_then_cancel():
            d = next(w for w in self.app.topLevelWidgets() if isinstance(w, ApiModelDialog) and w.isVisible())
            if attempts['n'] == 0:
                attempts['n'] += 1
                d.prc_in_edit.setText('0,1234567')
                d.prc_out_edit.setText('0.50')
                QTimer.singleShot(25, _drive_invalid_then_cancel)
                d.accept()
            else:
                self.assertTrue(d.error_label.isVisible())
                self.assertIn('6 ondalık', d.error_label.text())
                d.reject()

        QTimer.singleShot(15, _drive_invalid_then_cancel)
        panel.btn_edit_model.click()
        self.app.processEvents()
        after_cancel = reg.load_snapshot().get_catalog_entry(entry.catalog_entry_id)
        self.assertEqual(after_cancel.pricing.input_per_million_micros, 0)
        self.assertEqual(after_cancel.pricing.output_per_million_micros, 0)

        # 4f. Dot separator (0.12 / 0.50) also parses identically to 120_000 / 500_000
        def _drive_dot():
            d = next(w for w in self.app.topLevelWidgets() if isinstance(w, ApiModelDialog) and w.isVisible())
            d.prc_in_edit.setText('0.12')
            d.prc_out_edit.setText('0.50')
            d.accept()

        QTimer.singleShot(15, _drive_dot)
        panel.btn_edit_model.click()
        self.app.processEvents()
        after_dot = reg.load_snapshot().get_catalog_entry(entry.catalog_entry_id)
        self.assertEqual(after_dot.pricing.input_per_million_micros, 120_000)
        self.assertEqual(after_dot.pricing.output_per_million_micros, 500_000)


if __name__ == '__main__':
    unittest.main(verbosity=2)
