"""Qt GUI panel for Stage 6C's two independent default-OFF run-bound privilege grants.

Controls:
  (A) `Seçili LAB'da Tam Yetki` (`lab_full_authority`)
  (B) `AnkaRe'yi Geliştirme Yetkisi` (`ankare_self_development`)

Design invariants (Stage 6C + Stage 6C-R1):
- BOTH checkboxes default OFF on every new task, fresh process, reload, and restored/reopened run.
- NO draft-run approval migration: live privileges require an actual durable `run_id` in an active
  run state derived from `state.sqlite` (never hardcoded `run_state='active'`, never carried from
  a pre-run draft into a new durable run).
- DURABLE 0o600 run-bound audit store (`<job_dir>/privilege-audit.sqlite`): historical events and
  Yardımcı Mühendis development requests survive process exit/relaunch/reopen while LIVE grants
  NEVER persist across startup/reopen/resume.
- Strictly independent: enabling/revoking one NEVER enables, disables, or infers the other.
- Model switches (local/cloud) NEVER alter grant state or scope.
- Changing/clearing selected LAB immediately revokes any active `Seçili LAB'da Tam Yetki`.
- Revocation immediately blocks new/queued/retry operations and triggers attached Worker RPC hooks.
- Yardımcı Mühendis can propose a development need (`engineer_dev_request`), rendered in an
  actionable banner, but can NEVER self-approve or flip the checkbox.
"""
import copy
from pathlib import Path

from PyQt5.QtCore import Qt, pyqtSignal
from PyQt5.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from rea_lab_isolation_verifier import (
    ATTESTATION_CLASS_FIXTURE,
    ATTESTATION_CLASS_LIVE,
    ATTESTATION_CLASS_UNVERIFIED,
    DurableReceiptLedger,
    InMemoryReceiptLedger,
    verify_isolation_trust_files,
)
from rea_privilege_grants import (
    ACTIVE_RUN_STATES,
    GRANT_TYPE_LAB_FULL,
    GRANT_TYPE_SELF_DEV,
    GRANT_UI_TITLES,
    INACTIVE_RUN_STATES,
    LAB_AUTHORITY_MODE_ADVANCED_ATTESTED,
    LAB_AUTHORITY_MODE_DISPOSABLE_FULL,
    PrivilegeDenied,
    PrivilegeGrantManager,
    TRUSTED_LAB_POLICY_MODE,
    TrustedLabPolicyStore,
    assess_lab_transport_support,
    durable_privilege_audit_path,
    guest_identity_from_lab_selection,
    redact_secrets_in_text,
    validate_isolated_dev_workspace,
)
from rea_privilege_runtime import read_authoritative_run_context
from rea_self_dev_executor import probe_os_sandbox_capability
from rehkc_goal_state import read_privilege_audit_summary


class PrivilegeConsentDialog(QDialog):
    """Explicit operator-only consent confirmation modal for a single run-bound privilege grant."""

    def __init__(self, parent, *, title: str, summary_lines: list, consent_text: str, default_reason: str):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.resize(680, 440)
        layout = QVBoxLayout(self)
        body = QLabel('\n'.join(summary_lines))
        body.setWordWrap(True)
        body.setTextFormat(Qt.PlainText)
        layout.addWidget(body)

        form = QFormLayout()
        self.reason_edit = QLineEdit(default_reason)
        self.reason_edit.setMaxLength(300)
        form.addRow('Operatör gerekçesi:', self.reason_edit)
        layout.addLayout(form)

        self.consent_box = QCheckBox(consent_text)
        self.consent_box.setChecked(False)
        layout.addWidget(self.consent_box)

        self.buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        self.ok_button = self.buttons.button(QDialogButtonBox.Ok)
        self.ok_button.setText('Açıkça Yetkilendir')
        self.ok_button.setEnabled(False)
        self.buttons.button(QDialogButtonBox.Cancel).setText('Vazgeç')
        self.consent_box.toggled.connect(self._update_ok)
        self.reason_edit.textChanged.connect(lambda _: self._update_ok())
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        layout.addWidget(self.buttons)

    def _update_ok(self):
        ok = self.consent_box.isChecked() and len(self.reason_edit.text().strip()) >= 3
        self.ok_button.setEnabled(ok)

    def confirmation_result(self) -> dict:
        return {
            'confirmed': True,
            'consent_acknowledged': self.consent_box.isChecked(),
            'reason': self.reason_edit.text().strip(),
        }


class PrivilegeGrantsPanel(QGroupBox):
    """Two strictly independent, default-OFF, run-bound privilege controls backed by durable PrivilegeGrantManager."""

    grantsChanged = pyqtSignal()

    def __init__(self, parent=None, *, audit_db_path=None, sandbox_probe_override=None,
                 protected_main_roots=(), confirm_callback=None, trust_store=None):
        super().__init__('Görev İçi Ayrı Yetki İzinleri (Varsayılan KAPALI · Birbirinden Bağımsız)', parent)
        self.audit_db_path = durable_privilege_audit_path(audit_db_path) if audit_db_path is not None else None
        self.manager = PrivilegeGrantManager(self.audit_db_path) if self.audit_db_path is not None else None
        self.trust_store = TrustedLabPolicyStore() if trust_store is None else trust_store
        self.protected_main_roots = tuple(protected_main_roots or ())
        self._confirm_callback = confirm_callback
        self._sandbox_probe_override = copy.deepcopy(sandbox_probe_override) if isinstance(sandbox_probe_override, dict) else None
        self._sandbox_status = (
            copy.deepcopy(sandbox_probe_override)
            if isinstance(sandbox_probe_override, dict)
            else probe_os_sandbox_capability()
        )
        self._programmatic = False
        self._job_dir = None
        self._state_path = None
        self._run_id = None
        self._target_sha256 = None
        self._run_state = 'unstarted'
        self._run_fence = 1
        self._lab_selection = None
        self._lab_guest_os = None
        self._lab_hypervisor = None
        self._lab_guest_identity = None
        self._lab_transport_support = None
        self._lab_transport_kind = 'worker_hmac_rpc'
        self._lab_ssh_host_key_sha256 = None
        self._lab_worker_authenticated = True
        self._lab_require_live_probe = True
        self._lab_authority_mode = LAB_AUTHORITY_MODE_DISPOSABLE_FULL
        self._user_opted_advanced_attestation = False
        self._attached_lab_client = None
        self._lab_isolation_state = None
        self._lab_isolation_last_error = None
        self._lab_enrolled_trust_pins = {}
        self._worker_capability_trust_pins = {}
        self._receipt_ledger = (
            DurableReceiptLedger(self.audit_db_path.parent / 'isolation-receipt-ledger.sqlite')
            if self.audit_db_path is not None
            else InMemoryReceiptLedger()
        )
        self._pending_dev_request = None
        self._historical_audit_events = []
        self._lab_revoke_hooks = []

        root_lay = QVBoxLayout(self)

        intro = QLabel(
            'Her iki yetki de varsayılan KAPALIDIR, birbirinden tamamen bağımsızdır ve yalnız başlatılmış gerçek bir '
            'kalıcı görev (RUN) için operatörün açık onayıyla etkinleşir. Taslak görevden gerçek RUN’a yetki taşınmaz; '
            'yeni görevde, yeniden başlatmada, yeniden açmada veya model değişiminde canlı yetki devralınmaz '
            '(kalıcı 0600 denetim kaydı korunur).'
        )
        intro.setWordWrap(True)
        intro.setTextFormat(Qt.PlainText)
        root_lay.addWidget(intro)

        # --- Grant A: Seçili LAB'da Tam Yetki ---
        lab_box = QGroupBox("A) Seçili LAB'da Tam Yetki (Yalnız Seçili Konuk VM İçi · Hipervizör/Host Hariç)")
        lab_lay = QVBoxLayout(lab_box)
        lab_row = QHBoxLayout()
        self.lab_full_checkbox = QCheckBox(GRANT_UI_TITLES[GRANT_TYPE_LAB_FULL])
        self.lab_full_checkbox.setObjectName('lab_full_authority_checkbox')
        self.lab_full_checkbox.setChecked(False)
        self.lab_full_checkbox.toggled.connect(self._on_lab_checkbox_toggled)
        self.lab_revoke_button = QPushButton('LAB Yetkisini İptal Et')
        self.lab_revoke_button.setObjectName('lab_full_revoke_button')
        self.lab_revoke_button.setEnabled(False)
        self.lab_revoke_button.clicked.connect(lambda: self.revoke_lab_grant(reason='operator_gui_one_step_revoke'))
        self.lab_revoke_trust_button = QPushButton('Bu LAB güvenini kaldır')
        self.lab_revoke_trust_button.setObjectName('lab_trusted_policy_revoke_button')
        self.lab_revoke_trust_button.setVisible(False)
        self.lab_revoke_trust_button.clicked.connect(lambda: self.revoke_trusted_lab_policy(reason='operator_gui_privilege_panel_revoke_trust'))
        lab_row.addWidget(self.lab_full_checkbox, 1)
        lab_row.addWidget(self.lab_revoke_button)
        lab_row.addWidget(self.lab_revoke_trust_button)
        lab_lay.addLayout(lab_row)
        self.lab_scope_label = QLabel()
        self.lab_scope_label.setObjectName('lab_full_scope_label')
        self.lab_scope_label.setWordWrap(True)
        self.lab_scope_label.setTextFormat(Qt.PlainText)
        lab_lay.addWidget(self.lab_scope_label)

        # Stage 6E-R2: Simple disposable-LAB full-guest mode is the default; external cryptographic
        # receipt attestation stays strictly OPTIONAL and collapsed unless explicitly enabled.
        self.lab_advanced_attestation_checkbox = QCheckBox(
            'Gelişmiş (isteğe bağlı): Harici imzalı ağ izolasyonu makbuzu doğrulaması'
        )
        self.lab_advanced_attestation_checkbox.setObjectName('lab_advanced_attestation_checkbox')
        self.lab_advanced_attestation_checkbox.setChecked(False)
        self.lab_advanced_attestation_checkbox.toggled.connect(self._on_advanced_attestation_toggled)
        lab_lay.addWidget(self.lab_advanced_attestation_checkbox)

        # Optional advanced mode: Read-only opt-in independent verifier trust root (Ed25519 PEM) & signed receipt loader.
        # NEVER auto-enables lab_full_checkbox; validates file safety, pins, and schema fail-closed.
        iso_box = QGroupBox('Gelişmiş (İsteğe Bağlı) Ağ İzolasyonu Güven Kökü ve İmzalı Makbuz (Salt Okunur · Yetkiyi Otomatik Açmaz)')
        self.lab_isolation_box = iso_box
        iso_lay = QVBoxLayout(iso_box)
        pub_row = QHBoxLayout()
        pub_row.addWidget(QLabel('Doğrulayıcı genel anahtar (PEM):'))
        self.lab_verifier_pubkey_edit = QLineEdit()
        self.lab_verifier_pubkey_edit.setObjectName('lab_verifier_pubkey_edit')
        self.lab_verifier_pubkey_edit.setPlaceholderText('Operatör sabitli Ed25519 PUBLIC KEY PEM yolu (0600 · symlink yasak)')
        self.lab_verifier_pubkey_browse = QPushButton('PEM seç…')
        self.lab_verifier_pubkey_browse.setObjectName('lab_verifier_pubkey_browse')
        self.lab_verifier_pubkey_browse.clicked.connect(self._browse_verifier_pubkey)
        pub_row.addWidget(self.lab_verifier_pubkey_edit, 1)
        pub_row.addWidget(self.lab_verifier_pubkey_browse)
        iso_lay.addLayout(pub_row)

        pin_row = QHBoxLayout()
        pin_row.addWidget(QLabel('Genel anahtar SHA-256 pini:'))
        self.lab_verifier_pubkey_pin_edit = QLineEdit()
        self.lab_verifier_pubkey_pin_edit.setObjectName('lab_verifier_pubkey_pin_edit')
        self.lab_verifier_pubkey_pin_edit.setPlaceholderText('Canlı modda ZORUNLU: 64-hex sabitli Ed25519 genel anahtar SHA-256 pini')
        pin_row.addWidget(self.lab_verifier_pubkey_pin_edit, 1)
        iso_lay.addLayout(pin_row)

        rec_row = QHBoxLayout()
        rec_row.addWidget(QLabel('İmzalı ağ makbuzu (JSON):'))
        self.lab_isolation_receipt_edit = QLineEdit()
        self.lab_isolation_receipt_edit.setObjectName('lab_isolation_receipt_edit')
        self.lab_isolation_receipt_edit.setPlaceholderText('İmzalı rea.network-isolation-receipt/1 JSON yolu (symlink/yazılabilir dosya yasak)')
        self.lab_isolation_receipt_browse = QPushButton('Makbuz seç…')
        self.lab_isolation_receipt_browse.setObjectName('lab_isolation_receipt_browse')
        self.lab_isolation_receipt_browse.clicked.connect(self._browse_isolation_receipt)
        rec_row.addWidget(self.lab_isolation_receipt_edit, 1)
        rec_row.addWidget(self.lab_isolation_receipt_browse)
        iso_lay.addLayout(rec_row)

        net_row = QHBoxLayout()
        net_row.addWidget(QLabel('Ağ çevresi / CIDR:'))
        self.lab_perimeter_id_edit = QLineEdit()
        self.lab_perimeter_id_edit.setObjectName('lab_perimeter_id_edit')
        self.lab_perimeter_id_edit.setPlaceholderText('Canlı modda ZORUNLU: sabitli network_perimeter_id')
        self.lab_mgmt_cidr_edit = QLineEdit()
        self.lab_mgmt_cidr_edit.setObjectName('lab_mgmt_cidr_edit')
        self.lab_mgmt_cidr_edit.setPlaceholderText('Canlı modda ZORUNLU: sabitli proxmox_mgmt_cidr (ör. 10.x.y.0/24)')
        net_row.addWidget(self.lab_perimeter_id_edit, 1)
        net_row.addWidget(self.lab_mgmt_cidr_edit, 1)
        iso_lay.addLayout(net_row)

        iso_btns = QHBoxLayout()
        self.lab_isolation_load_button = QPushButton('Makbuzu Doğrula ve Yükle')
        self.lab_isolation_load_button.setObjectName('lab_isolation_load_button')
        self.lab_isolation_load_button.clicked.connect(self._on_load_isolation_artifacts_clicked)
        self.lab_isolation_clear_button = QPushButton('Makbuzu Temizle')
        self.lab_isolation_clear_button.setObjectName('lab_isolation_clear_button')
        self.lab_isolation_clear_button.clicked.connect(self.clear_network_isolation_trust_artifacts)
        iso_btns.addWidget(self.lab_isolation_load_button)
        iso_btns.addWidget(self.lab_isolation_clear_button)
        iso_btns.addStretch(1)
        iso_lay.addLayout(iso_btns)

        self.lab_isolation_status_label = QLabel()
        self.lab_isolation_status_label.setObjectName('lab_isolation_status_label')
        self.lab_isolation_status_label.setWordWrap(True)
        self.lab_isolation_status_label.setTextFormat(Qt.PlainText)
        iso_lay.addWidget(self.lab_isolation_status_label)
        self.lab_isolation_box.setVisible(False)
        lab_lay.addWidget(iso_box)

        root_lay.addWidget(lab_box)

        # --- Grant B: AnkaRe'yi Geliştirme Yetkisi ---
        dev_box = QGroupBox("B) AnkaRe'yi Geliştirme Yetkisi (Yalnız Onaylı İzole Worktree/Kopya · Terfi Ayrı Onaylı)")
        dev_lay = QVBoxLayout(dev_box)
        dev_row = QHBoxLayout()
        self.self_dev_checkbox = QCheckBox(GRANT_UI_TITLES[GRANT_TYPE_SELF_DEV])
        self.self_dev_checkbox.setObjectName('self_dev_authority_checkbox')
        self.self_dev_checkbox.setChecked(False)
        self.self_dev_checkbox.toggled.connect(self._on_self_dev_checkbox_toggled)
        self.self_dev_revoke_button = QPushButton('Geliştirme Yetkisini İptal Et')
        self.self_dev_revoke_button.setObjectName('self_dev_revoke_button')
        self.self_dev_revoke_button.setEnabled(False)
        self.self_dev_revoke_button.clicked.connect(lambda: self.revoke_self_dev_grant(reason='operator_gui_one_step_revoke'))
        dev_row.addWidget(self.self_dev_checkbox, 1)
        dev_row.addWidget(self.self_dev_revoke_button)
        dev_lay.addLayout(dev_row)

        ws_row = QHBoxLayout()
        ws_row.addWidget(QLabel('İzole çalışma alanı:'))
        self.self_dev_workspace_edit = QLineEdit()
        self.self_dev_workspace_edit.setObjectName('self_dev_workspace_edit')
        self.self_dev_workspace_edit.setPlaceholderText(
            'Onaylı izole worktree veya geliştirme kopyası (ana main, kararlı 0.4.0, arşiv ve ~/.codex yasak)'
        )
        self.self_dev_workspace_edit.textChanged.connect(lambda _: self._refresh_ui())
        self.self_dev_workspace_browse = QPushButton('Dizin seç…')
        self.self_dev_workspace_browse.clicked.connect(self._browse_self_dev_workspace)
        ws_row.addWidget(self.self_dev_workspace_edit, 1)
        ws_row.addWidget(self.self_dev_workspace_browse)
        dev_lay.addLayout(ws_row)

        self.self_dev_scope_label = QLabel()
        self.self_dev_scope_label.setObjectName('self_dev_scope_label')
        self.self_dev_scope_label.setWordWrap(True)
        self.self_dev_scope_label.setTextFormat(Qt.PlainText)
        dev_lay.addWidget(self.self_dev_scope_label)

        # Actionable Yardımcı Mühendis development-need request banner (NEVER self-approves).
        self.dev_request_container = QWidget()
        self.dev_request_container.setObjectName('engineer_dev_request_banner')
        req_lay = QVBoxLayout(self.dev_request_container)
        req_lay.setContentsMargins(6, 6, 6, 6)
        self.dev_request_label = QLabel()
        self.dev_request_label.setWordWrap(True)
        self.dev_request_label.setTextFormat(Qt.PlainText)
        req_lay.addWidget(self.dev_request_label)
        req_btns = QHBoxLayout()
        self.dev_request_review_btn = QPushButton('Öneriyi İncele ve Operatör Onayına Aç…')
        self.dev_request_review_btn.clicked.connect(self._review_pending_dev_request)
        self.dev_request_reject_btn = QPushButton('Geliştirme İsteğini Reddet')
        self.dev_request_reject_btn.clicked.connect(self._reject_pending_dev_request)
        req_btns.addWidget(self.dev_request_review_btn)
        req_btns.addWidget(self.dev_request_reject_btn)
        req_btns.addStretch(1)
        req_lay.addLayout(req_btns)
        self.dev_request_container.setVisible(False)
        dev_lay.addWidget(self.dev_request_container)
        root_lay.addWidget(dev_box)

        self.audit_status_label = QLabel('Yetki denetimi: her iki yetki de KAPALI (varsayılan · kalıcı RUN bekleniyor).')
        self.audit_status_label.setObjectName('privilege_audit_status_label')
        self.audit_status_label.setWordWrap(True)
        self.audit_status_label.setTextFormat(Qt.PlainText)
        root_lay.addWidget(self.audit_status_label)

        self._refresh_ui()

    def register_lab_revoke_hook(self, callback):
        if callable(callback) and callback not in self._lab_revoke_hooks:
            self._lab_revoke_hooks.append(callback)

    def _open_manager_for_path(self, db_path: Path):
        resolved = durable_privilege_audit_path(db_path)
        if self.manager is not None and self.audit_db_path == resolved:
            return self.manager
        if self.manager is not None:
            try:
                if self._run_id:
                    self.manager.revoke_all_for_run(self._run_id, reason='audit_store_rebound', actor='system')
                self.manager.close()
            except Exception:
                pass
        prebind_state = None
        if self._receipt_ledger is not None:
            if hasattr(self._receipt_ledger, 'export_state'):
                try:
                    prebind_state = self._receipt_ledger.export_state()
                except Exception:
                    prebind_state = None
            try:
                self._receipt_ledger.close()
            except Exception:
                pass
        self.audit_db_path = resolved
        self.manager = PrivilegeGrantManager(self.audit_db_path)
        self._receipt_ledger = DurableReceiptLedger(self.audit_db_path.parent / 'isolation-receipt-ledger.sqlite')
        if prebind_state:
            self._receipt_ledger.import_prebind_state(prebind_state)
        return self.manager

    def revoke_workspace_grants(self):
        """Revoke live grants when the workspace closes while retaining durable handles."""
        if self.manager is not None and self._run_id:
            self.manager.revoke_all_for_run(self._run_id, reason='gui_closed', actor='system')

    def close_resources(self):
        """Close SQLite handles cleanly WITHOUT deleting durable `<job_dir>/privilege-audit.sqlite`."""
        if self.manager is not None:
            try:
                try:
                    self.revoke_workspace_grants()
                finally:
                    self.manager.close()
            except Exception:
                pass
            self.manager = None
        if self._receipt_ledger is not None:
            try:
                self._receipt_ledger.close()
            except Exception:
                pass
            self._receipt_ledger = InMemoryReceiptLedger()

    def _live_run_context(self) -> tuple[str | None, str, int]:
        """Derive authoritative `(run_id, run_state, run_fence)` from `state.sqlite` when bound."""
        if self._state_path is not None and self._run_id:
            try:
                ctx = read_authoritative_run_context(self._state_path, expected_run_id=self._run_id)
                self._target_sha256 = ctx['target_sha256']
                if self._run_state != 'reopened' or ctx['run_state'] in ('completed', 'cancelled', 'aborted', 'failed'):
                    self._run_state = ctx['run_state']
                self._run_fence = ctx['run_lifecycle_fence']
                return ctx['run_id'], self._run_state, self._run_fence
            except PrivilegeDenied:
                pass
        return self._run_id, self._run_state, self._run_fence

    def bind_durable_run(
        self,
        *,
        job_dir,
        state_path=None,
        run_id=None,
        target_sha256=None,
        run_state='waiting',
        run_fence=None,
        reopened=False,
    ):
        """Bind the panel to a real durable job directory (`<job_dir>/privilege-audit.sqlite`).

        NEVER migrates any pre-run draft approval; changing `run_id`, `job_dir`, or `run_fence`
        immediately invalidates all live grants.
        """
        prev_run = self._run_id
        prev_fence = self._run_fence
        prev_job = self._job_dir
        new_job = Path(job_dir).resolve() if job_dir is not None else None
        new_state_path = Path(state_path).resolve() if state_path is not None else (
            (new_job / 'state.sqlite') if new_job is not None else None
        )

        # If state.sqlite already exists for this run_id, read REAL state and REAL fence from SQLite!
        eff_state = run_state or 'waiting'
        eff_fence = int(run_fence or 1)
        eff_target = target_sha256
        if new_state_path is not None and new_state_path.exists() and run_id:
            try:
                auth = read_authoritative_run_context(new_state_path, expected_run_id=run_id)
                eff_target = auth['target_sha256']
                eff_fence = auth['run_lifecycle_fence']
                eff_state = 'reopened' if reopened else auth['run_state']
            except PrivilegeDenied:
                pass
        elif reopened:
            eff_state = 'reopened'

        if new_job is not None:
            self._open_manager_for_path(durable_privilege_audit_path(new_job))

        run_changed = bool(prev_run and run_id and prev_run != run_id)
        job_changed = bool(prev_job and new_job and prev_job != new_job)
        fence_changed = bool(prev_run and run_id == prev_run and prev_fence != eff_fence)
        if self.manager is not None and (run_changed or job_changed or fence_changed or reopened):
            if prev_run:
                self.manager.revoke_all_for_run(
                    prev_run,
                    reason=('run_reopened' if reopened else 'run_identity_or_fence_changed'),
                    actor='system',
                )
            if run_id and run_id != prev_run:
                self.manager.revoke_all_for_run(run_id, reason='run_rebound_fresh_auth_required', actor='system')

        self._job_dir = new_job
        self._state_path = new_state_path
        self._run_id = run_id or None
        self._target_sha256 = eff_target
        self._run_state = eff_state
        self._run_fence = eff_fence

        if self.manager is not None and self._run_id and self._run_state in INACTIVE_RUN_STATES:
            self.manager.invalidate_on_run_lifecycle_change(self._run_id, self._run_state)

        if self._job_dir is not None and self._run_id:
            hist = read_privilege_audit_summary(self._job_dir, run_id=self._run_id)
            self._historical_audit_events = hist.get('events') or []
            pending = [r for r in (hist.get('dev_requests') or ()) if r.get('status') == 'pending_operator']
            if pending:
                self._pending_dev_request = pending[-1]
        self._maybe_activate_trusted_lab_grant()
        self._refresh_ui()

    def set_trusted_lab_store(self, trust_store):
        """Inject a custom `TrustedLabPolicyStore` (e.g., per-catalog config dir or isolated test store)."""
        self.trust_store = TrustedLabPolicyStore() if trust_store is None else trust_store
        if self._lab_selection is not None and self._attached_lab_client is None:
            disp_ok, _ = self._resolved_disposable_confirmation(self._lab_selection)
            if (disp_ok and not self._user_opted_advanced_attestation
                    and self._lab_authority_mode != LAB_AUTHORITY_MODE_DISPOSABLE_FULL):
                self.set_lab_context(
                    self._lab_selection,
                    guest_os=self._lab_guest_os,
                    hypervisor=self._lab_hypervisor,
                    transport_kind=self._lab_transport_kind,
                    ssh_host_key_sha256=self._lab_ssh_host_key_sha256,
                    worker_authenticated=self._lab_worker_authenticated,
                    lab_authority_mode=LAB_AUTHORITY_MODE_DISPOSABLE_FULL,
                    require_live_probe=self._lab_require_live_probe,
                )
                return
        self._maybe_activate_trusted_lab_grant()
        self._refresh_ui()

    def _current_lab_trust_inputs(self):
        sel = self._lab_selection
        if not isinstance(sel, dict):
            return None
        binding = sel.get('binding') if 'binding' in sel else sel
        if not isinstance(binding, dict):
            return None
        enr_sha = binding.get('enrollment_sha256')
        lab_id = binding.get('lab_id')
        enr_path = sel.get('profile')
        live_caps = None
        if self._attached_lab_client is not None:
            transport = getattr(self._attached_lab_client, 'transport', None)
            if hasattr(transport, 'key') and isinstance(getattr(self._attached_lab_client, 'capabilities', None), dict):
                live_caps = self._attached_lab_client.capabilities
        if live_caps is None:
            disp_ok, _ = self._resolved_disposable_confirmation(sel)
            w = binding.get('worker') if isinstance(binding.get('worker'), dict) else None
            if disp_ok and isinstance(w, dict):
                live_caps = {**w, 'inventory': {'os': w.get('os', '')}}
        hv = self._lab_hypervisor if isinstance(self._lab_hypervisor, dict) else None
        vmid = hv.get('vmid') if hv else None
        return {
            'enrollment_path': enr_path,
            'enrollment_sha256': enr_sha,
            'lab_id': lab_id,
            'live_capabilities': live_caps,
            'vmid': vmid,
            'proxmox_vm_hint': hv,
        }

    def _trusted_lab_status(self) -> dict:
        if self.trust_store is None:
            return {'trusted': False, 'reason': 'no_trust_store', 'record': None}
        inp = self._current_lab_trust_inputs()
        if inp is None:
            return {'trusted': False, 'reason': 'no_selected_lab', 'record': None}
        return self.trust_store.inspect_status(
            enrollment_sha256=inp['enrollment_sha256'],
            enrollment_path=inp['enrollment_path'],
            lab_id=inp['lab_id'],
            live_capabilities=inp['live_capabilities'],
            vmid=inp['vmid'],
            proxmox_vm_hint=inp['proxmox_vm_hint'],
        )

    def _maybe_activate_trusted_lab_grant(self):
        """Auto-mint a fresh per-run grant for a verified Operator-Trusted LAB (ZERO per-run modal).

        Strictly fail-closed:
        - Never activates for untrusted, revoked, tampered, protected (VM114/VM116), or drifted LABs.
        - Never activates on inactive or reopened read-only runs.
        - Never activates or alters `ankare_self_development`.
        """
        if self.manager is None or not self._run_id or not self._target_sha256:
            return None
        if self._run_state not in ACTIVE_RUN_STATES:
            return None
        if self._user_opted_advanced_attestation:
            return None
        if self.manager.active_grant(GRANT_TYPE_LAB_FULL, self._run_id) is not None:
            return None
        inp = self._current_lab_trust_inputs()
        if inp is None or inp['live_capabilities'] is None or not inp['enrollment_sha256'] or not inp['lab_id']:
            return None
        st = self._trusted_lab_status()
        if not st.get('trusted') or st.get('reason') != 'verified_live':
            return None
        run_id, real_state, real_fence = self._live_run_context()
        if not run_id or real_state not in ACTIVE_RUN_STATES:
            return None
        try:
            grant = self.manager.issue_lab_full_grant_from_trusted_lab_policy(
                run_id=run_id,
                target_sha256=self._target_sha256,
                trust_store=self.trust_store,
                enrollment_path=inp['enrollment_path'],
                enrollment_sha256=inp['enrollment_sha256'],
                lab_id=inp['lab_id'],
                live_capabilities=inp['live_capabilities'],
                run_lifecycle_fence=real_fence,
                run_state=real_state,
                vmid=inp['vmid'],
                proxmox_vm_hint=inp['proxmox_vm_hint'],
            )
            self._lab_guest_identity = copy.deepcopy(grant['guest_identity'])
            self.audit_status_label.setText(
                f"KALICI GÜVENİLEN LAB ETKİN: Seçili LAB (trust={grant.get('trusted_lab_policy_id', '')[:10]}… · "
                f"epoch={grant['approval_epoch']} · fence={real_fence}) için görev izni otomatik bağlandı "
                '(tüm roller + Yardımcı Mühendis · görev başına onay sorulmaz).'
            )
            return grant
        except Exception:
            return None

    def revoke_trusted_lab_policy(self, *, reason: str = 'operator_gui_revoked') -> dict:
        """Immediately revoke persistent per-LAB trust AND any active run grant (propagating Worker RPC)."""
        inp = self._current_lab_trust_inputs()
        trust_res = {'revoked': False, 'reason': 'no_selected_lab'}
        if self.trust_store is not None and inp is not None and inp.get('enrollment_sha256'):
            trust_res = self.trust_store.revoke_lab(
                inp['enrollment_sha256'], reason=reason, actor='operator',
            )
        grant_res = self.revoke_lab_grant(reason=reason)
        if trust_res.get('revoked'):
            self.audit_status_label.setText(
                f"KALICI LAB GÜVENİ KALDIRILDI (trust={str(trust_res.get('trust_id', ''))[:10]}…): "
                'Seçili LAB artık varsayılan KAPALI; aktif görev izni ve Worker belirteci hemen iptal edildi.'
            )
        self._refresh_ui()
        return {'trust': trust_res, 'grant': grant_res}

    def set_task_context(self, *, run_id=None, target_sha256=None, run_state='waiting', run_fence=None):
        """Update bound task/run identity; any run/fence change or inactive state invalidates live grants."""
        prev_run = self._run_id
        prev_fence = self._run_fence
        new_fence = int(run_fence) if run_fence is not None else self._run_fence
        if self.manager is not None:
            if prev_run and run_id and prev_run != run_id:
                self.manager.revoke_all_for_run(prev_run, reason='run_id_changed', actor='system')
            elif prev_run and run_id == prev_run and run_fence is not None and new_fence != prev_fence:
                self.manager.revoke_all_for_run(prev_run, reason='lifecycle_fence_changed', actor='system')
        self._run_id = run_id or None
        self._target_sha256 = target_sha256
        self._run_state = (run_state or 'waiting') if self._run_id else 'unstarted'
        self._run_fence = new_fence
        if self.manager is not None and self._run_id and self._run_state in INACTIVE_RUN_STATES:
            self.manager.invalidate_on_run_lifecycle_change(self._run_id, self._run_state)
        self._refresh_ui()

    def _resolved_disposable_confirmation(self, selection=None) -> tuple[bool, str]:
        """Verify independently that the selected LAB is a confirmed disposable guest target (S6E-R2-F02).

        NEVER trusts bare caller-supplied dicts or spoofed `disposable_guest_confirmed=True` flags!
        Confirmation is accepted ONLY from:
          1) An attached authenticated Worker HMAC `LabTools` client whose live `capabilities['guest_privilege']`
             reports `production_backend=True`, `authority_mode='disposable_lab_full_guest'`, and
             `disposable_guest_confirmed=True` (and NOT `SshLabTransport`); OR
          2) When no client is attached yet, a real on-disk private `DISPOSABLE_LAB_ENROLLMENT_SCHEMA` file
             passing `check_binding(profile_path, binding)` + `validate_disposable_lab_full_guest_enrollment()`
             whose canonical `binding['worker']['guest_privilege']` matches `disposable_guest_confirmed=True`.
        """
        sel = self._lab_selection if selection is None else selection
        if self._attached_lab_client is not None:
            transport = getattr(self._attached_lab_client, 'transport', None)
            if not hasattr(transport, 'key'):
                return False, 'attached_transport_not_worker_hmac'
            caps = getattr(self._attached_lab_client, 'capabilities', None)
            gp = caps.get('guest_privilege') if isinstance(caps, dict) and isinstance(caps.get('guest_privilege'), dict) else None
            if (isinstance(gp, dict)
                    and gp.get('production_backend') is True
                    and gp.get('authority_mode') == LAB_AUTHORITY_MODE_DISPOSABLE_FULL
                    and gp.get('disposable_guest_confirmed') is True):
                return True, 'attached_authenticated_worker_capabilities'
            return False, 'attached_worker_not_disposable_confirmed'

        if not isinstance(sel, dict):
            return False, 'no_selected_lab'
        prof_path = sel.get('profile')
        binding = sel.get('binding')
        if not isinstance(prof_path, (str, Path)) or not str(prof_path).strip() or not isinstance(binding, dict):
            return False, 'unverified_pre_attach_selection'
        p = Path(prof_path)
        if not p.is_file():
            return False, 'missing_enrollment_file'
        nw = binding.get('worker') if isinstance(binding.get('worker'), dict) else None
        wgp = nw.get('guest_privilege') if isinstance(nw, dict) and isinstance(nw.get('guest_privilege'), dict) else None
        if not (isinstance(wgp, dict)
                and wgp.get('production_backend') is True
                and wgp.get('authority_mode') == LAB_AUTHORITY_MODE_DISPOSABLE_FULL
                and wgp.get('disposable_guest_confirmed') is True):
            return False, 'binding_worker_not_disposable_confirmed'
        try:
            from rea_lab_registry import load_json
            from rea_lab_relay_policy import PERMANENT_SCHEMA
            from rea_lab_selection import check_binding
            from rea_lab_trusted_worker_readiness import (
                DISPOSABLE_LAB_ENROLLMENT_SCHEMA,
                validate_disposable_lab_full_guest_enrollment,
            )
            check_binding(p, binding)
            raw_doc = load_json(p, private=True)
            if not isinstance(raw_doc, dict):
                return False, 'enrollment_not_disposable_schema'
            raw_schema = raw_doc.get('schema')
            if raw_schema == DISPOSABLE_LAB_ENROLLMENT_SCHEMA:
                validate_disposable_lab_full_guest_enrollment(raw_doc)
                return True, 'verified_disposable_enrollment_binding'
            if raw_schema in ('rea.lab-ssh-client/1', PERMANENT_SCHEMA):
                return False, 'enrollment_ssh_not_disposable'
            if self.trust_store is not None:
                enr_sha = binding.get('enrollment_sha256')
                lab_id = binding.get('lab_id')
                hv = self._lab_hypervisor if isinstance(self._lab_hypervisor, dict) else None
                self.trust_store.verify_for_live_worker(
                    enrollment_path=p,
                    enrollment_sha256=enr_sha,
                    lab_id=lab_id,
                    live_capabilities={**nw, 'inventory': {'os': nw.get('os', '')}},
                    vmid=(hv or {}).get('vmid'),
                    proxmox_vm_hint=hv,
                )
                return True, 'verified_trusted_lab_policy_binding'
            return False, 'enrollment_not_disposable_schema'
        except Exception:
            return False, 'enrollment_binding_verification_failed'

    def set_attached_lab_client(self, lab_client):
        """Bind live authenticated LAB client reference for capability refresh (S6E-R1-N03) and mode alignment."""
        self._attached_lab_client = lab_client
        caps = getattr(lab_client, 'capabilities', None) if lab_client is not None else None
        gp = caps.get('guest_privilege') if isinstance(caps, dict) and isinstance(caps.get('guest_privilege'), dict) else None
        self.set_attached_worker_trust_pins(gp)
        if isinstance(gp, dict) and gp.get('authority_mode') in (
            LAB_AUTHORITY_MODE_DISPOSABLE_FULL,
            LAB_AUTHORITY_MODE_ADVANCED_ATTESTED,
        ):
            disp_ok, _ = self._resolved_disposable_confirmation()
            w_mode = (
                LAB_AUTHORITY_MODE_DISPOSABLE_FULL
                if (gp['authority_mode'] == LAB_AUTHORITY_MODE_DISPOSABLE_FULL and disp_ok)
                else LAB_AUTHORITY_MODE_ADVANCED_ATTESTED
            )
            want_adv = (w_mode == LAB_AUTHORITY_MODE_ADVANCED_ATTESTED)
            self._set_checkbox_silent(self.lab_advanced_attestation_checkbox, want_adv)
            self.lab_isolation_box.setVisible(want_adv)
            if self._lab_selection is not None and (
                self._lab_authority_mode != w_mode
                or self._lab_guest_identity is None
                or self._lab_guest_identity.get('lab_authority_mode') != w_mode
            ):
                self.set_lab_context(
                    self._lab_selection,
                    guest_os=self._lab_guest_os,
                    hypervisor=self._lab_hypervisor,
                    transport_kind=self._lab_transport_kind,
                    ssh_host_key_sha256=self._lab_ssh_host_key_sha256,
                    worker_authenticated=self._lab_worker_authenticated,
                    lab_authority_mode=w_mode,
                    require_live_probe=self._lab_require_live_probe,
                )
            else:
                self._lab_authority_mode = w_mode
                self._maybe_activate_trusted_lab_grant()
                self._refresh_ui()
        elif self._lab_selection is not None and self._lab_authority_mode == LAB_AUTHORITY_MODE_DISPOSABLE_FULL:
            disp_ok, _ = self._resolved_disposable_confirmation()
            if not disp_ok:
                self.set_lab_context(
                    self._lab_selection,
                    guest_os=self._lab_guest_os,
                    hypervisor=self._lab_hypervisor,
                    transport_kind=self._lab_transport_kind,
                    ssh_host_key_sha256=self._lab_ssh_host_key_sha256,
                    worker_authenticated=self._lab_worker_authenticated,
                    lab_authority_mode=LAB_AUTHORITY_MODE_ADVANCED_ATTESTED,
                    require_live_probe=self._lab_require_live_probe,
                )

    def _on_advanced_attestation_toggled(self, checked: bool):
        if self._programmatic:
            self.lab_isolation_box.setVisible(bool(checked))
            return
        if not checked and self._lab_selection is not None:
            disp_ok, reason = self._resolved_disposable_confirmation()
            if not disp_ok:
                self._set_checkbox_silent(self.lab_advanced_attestation_checkbox, True)
                self.lab_isolation_box.setVisible(True)
                self.audit_status_label.setText(
                    f'ENGELLİ: Seçili LAB doğrulanmış tek kullanımlık konuk Worker değil ({reason}); '
                    'tek kullanımlık tam yetki moduna geçilemez.'
                )
                self._refresh_ui()
                return
        self.lab_isolation_box.setVisible(bool(checked))
        self._user_opted_advanced_attestation = bool(checked)
        target_mode = LAB_AUTHORITY_MODE_ADVANCED_ATTESTED if checked else LAB_AUTHORITY_MODE_DISPOSABLE_FULL
        self._lab_authority_mode = target_mode
        if self._lab_selection is not None:
            self.set_lab_context(
                self._lab_selection,
                guest_os=self._lab_guest_os,
                hypervisor=self._lab_hypervisor,
                transport_kind=self._lab_transport_kind,
                ssh_host_key_sha256=self._lab_ssh_host_key_sha256,
                worker_authenticated=self._lab_worker_authenticated,
                lab_authority_mode=target_mode,
                require_live_probe=self._lab_require_live_probe,
            )
        else:
            self._refresh_ui()

    def set_attached_worker_trust_pins(self, guest_privilege_caps: dict | None):
        """Record immutable trust pins reported by an authenticated attached LAB Worker's capabilities."""
        if not isinstance(guest_privilege_caps, dict):
            self._worker_capability_trust_pins = {}
            return
        pins = {}
        for k in (
            'pinned_verifier_pubkey_sha256',
            'pinned_network_perimeter_id',
            'pinned_proxmox_mgmt_cidr',
            'network_isolation_receipt_sha256',
        ):
            val = guest_privilege_caps.get(k)
            if isinstance(val, str) and val.strip():
                pins[k] = val.strip()
        self._worker_capability_trust_pins = pins

    def revoke_loaded_isolation_receipt(self, receipt_id: str, *, reason: str = 'operator_revoked'):
        """Durably revoke a receipt_id in the controller ledger and deactivate/revoke active grant if it matches."""
        self._receipt_ledger.revoke_receipt(receipt_id, reason=reason)
        if isinstance(self._lab_isolation_state, dict) and self._lab_isolation_state.get('receipt_id') == receipt_id:
            self._lab_isolation_state = None
            self._lab_isolation_last_error = {
                'code': 'network_isolation_receipt_revoked',
                'message': 'Aktif ağ izolasyonu makbuzu iptal edildi',
            }
            if self._lab_selection is not None:
                self.set_lab_context(
                    self._lab_selection,
                    guest_os=self._lab_guest_os,
                    hypervisor=self._lab_hypervisor,
                    transport_kind=self._lab_transport_kind,
                    ssh_host_key_sha256=self._lab_ssh_host_key_sha256,
                    worker_authenticated=self._lab_worker_authenticated,
                    guest_network_isolation_verified=False,
                    lab_authority_mode=LAB_AUTHORITY_MODE_ADVANCED_ATTESTED,
                    require_live_probe=self._lab_require_live_probe,
                    _preserve_isolation_error=True,
                )
            else:
                self._refresh_ui()

    def set_lab_context(self, selection, *, guest_os=None, hypervisor=None, transport_kind=None,
                        ssh_host_key_sha256=None, worker_authenticated=True,
                        guest_network_isolation_verified=None, network_isolation_attestation=None,
                        network_isolation_receipt=None, trusted_verifier_public_key_pem=None,
                        trusted_verifier_public_key_path=None, expected_network_perimeter_id=None,
                        expected_proxmox_mgmt_cidr=None, expected_verifier_pubkey_sha256=None,
                        lab_authority_mode=None,
                        require_live_probe: bool = True, _preserve_isolation_error: bool = False):
        """Update selected LAB context; changing/clearing LAB immediately revokes active LAB grant ONLY."""
        old_gid = self._lab_guest_identity.get('guest_identity_sha256') if isinstance(self._lab_guest_identity, dict) else None
        old_worker_key = None
        if isinstance(self._lab_selection, dict):
            ob = self._lab_selection.get('binding') if 'binding' in self._lab_selection else self._lab_selection
            ow = ob.get('worker') if isinstance(ob, dict) else None
            if isinstance(ow, dict):
                old_worker_key = (ow.get('worker_id'), ow.get('machine_id'), ow.get('manifest_sha256'))

        self._lab_selection = copy.deepcopy(selection) if isinstance(selection, dict) else None
        self._lab_guest_os = copy.deepcopy(guest_os) if isinstance(guest_os, dict) else None
        self._lab_hypervisor = copy.deepcopy(hypervisor) if isinstance(hypervisor, dict) else None
        self._lab_guest_identity = None
        self._lab_transport_support = None
        self._lab_transport_kind = transport_kind or 'worker_hmac_rpc'
        self._lab_ssh_host_key_sha256 = ssh_host_key_sha256
        self._lab_worker_authenticated = bool(worker_authenticated)
        self._lab_require_live_probe = bool(require_live_probe)

        new_worker_key = None
        enrolled_pins = {}
        if isinstance(self._lab_selection, dict):
            nb = self._lab_selection.get('binding') if 'binding' in self._lab_selection else self._lab_selection
            nw = nb.get('worker') if isinstance(nb, dict) else None
            if isinstance(nw, dict):
                new_worker_key = (nw.get('worker_id'), nw.get('machine_id'), nw.get('manifest_sha256'))
                wgp = nw.get('guest_privilege') if isinstance(nw.get('guest_privilege'), dict) else None
                if isinstance(wgp, dict):
                    if wgp.get('pinned_verifier_pubkey_sha256'):
                        enrolled_pins['pinned_verifier_pubkey_sha256'] = str(wgp['pinned_verifier_pubkey_sha256']).strip().lower()
                    if wgp.get('pinned_network_perimeter_id'):
                        enrolled_pins['pinned_network_perimeter_id'] = str(wgp['pinned_network_perimeter_id']).strip()
                    if wgp.get('pinned_proxmox_mgmt_cidr'):
                        enrolled_pins['pinned_proxmox_mgmt_cidr'] = str(wgp['pinned_proxmox_mgmt_cidr']).strip()
            nit = nb.get('network_isolation_trust') if isinstance(nb, dict) else None
            if isinstance(nit, dict):
                if nit.get('trusted_verifier_public_key_sha256'):
                    enrolled_pins['pinned_verifier_pubkey_sha256'] = str(nit['trusted_verifier_public_key_sha256']).strip().lower()
                if nit.get('expected_network_perimeter_id'):
                    enrolled_pins['pinned_network_perimeter_id'] = str(nit['expected_network_perimeter_id']).strip()
                if nit.get('proxmox_mgmt_cidr'):
                    enrolled_pins['pinned_proxmox_mgmt_cidr'] = str(nit['proxmox_mgmt_cidr']).strip()

        if self._lab_selection is None or (old_worker_key is not None and old_worker_key != new_worker_key):
            self._lab_enrolled_trust_pins = enrolled_pins
            if self._lab_selection is None:
                self._worker_capability_trust_pins = {}
        else:
            self._lab_enrolled_trust_pins.update(enrolled_pins)
        # S6E-R1-N04: NEVER copy candidate arguments (`expected_*`) into `_lab_enrolled_trust_pins`!
        # Authoritative pins come strictly from enrolled selection or authenticated attached Worker capabilities.

        disp_confirmed, disp_reason = self._resolved_disposable_confirmation(self._lab_selection)
        explicit_unconfirmed_disposable = False

        if lab_authority_mode in (LAB_AUTHORITY_MODE_DISPOSABLE_FULL, LAB_AUTHORITY_MODE_ADVANCED_ATTESTED):
            eff_mode = lab_authority_mode
            if eff_mode == LAB_AUTHORITY_MODE_DISPOSABLE_FULL and self._lab_selection is not None and not disp_confirmed:
                explicit_unconfirmed_disposable = True
        elif (
            network_isolation_receipt is not None
            or guest_network_isolation_verified is not None
            or trusted_verifier_public_key_pem is not None
            or trusted_verifier_public_key_path is not None
        ):
            eff_mode = LAB_AUTHORITY_MODE_ADVANCED_ATTESTED
        elif disp_confirmed and not self._user_opted_advanced_attestation:
            eff_mode = LAB_AUTHORITY_MODE_DISPOSABLE_FULL
        elif self._lab_selection is None:
            eff_mode = LAB_AUTHORITY_MODE_DISPOSABLE_FULL
        else:
            # S6E-R2-F02: NEVER default unconfirmed/pre-attach selections to `disposable_lab_full_guest`!
            eff_mode = LAB_AUTHORITY_MODE_ADVANCED_ATTESTED

        self._lab_authority_mode = eff_mode
        if eff_mode == LAB_AUTHORITY_MODE_ADVANCED_ATTESTED and self._lab_selection is not None:
            self._set_checkbox_silent(self.lab_advanced_attestation_checkbox, True)
            self.lab_isolation_box.setVisible(True)
        else:
            self._set_checkbox_silent(self.lab_advanced_attestation_checkbox, False)
            self.lab_isolation_box.setVisible(False)

        if network_isolation_receipt is None:
            self._lab_isolation_state = None
            if not _preserve_isolation_error:
                self._lab_isolation_last_error = None
            if self._lab_selection is None or (old_worker_key is not None and old_worker_key != new_worker_key):
                self._clear_isolation_input_fields()

        if self._lab_selection is not None:
            tk = self._lab_transport_kind
            sup = assess_lab_transport_support(
                tk,
                worker_authenticated=worker_authenticated,
                host_key_pinned=(ssh_host_key_sha256 is not None) if tk.startswith('pinned_ssh') else True,
            )
            if explicit_unconfirmed_disposable:
                sup = {
                    'supported': False,
                    'status': 'blocked_unconfirmed_disposable_lab',
                    'reason': (
                        f'Seçili LAB doğrulanmış tek kullanımlık konuk Worker değil ({disp_reason}); '
                        'bağlı kimliği doğrulanmış Worker veya geçerli tek kullanımlık kayıt bağlaması zorunludur.'
                    ),
                }
            self._lab_transport_support = sup
            if sup['supported']:
                try:
                    fam = (self._lab_guest_os or {}).get('family')
                    self._lab_guest_identity = guest_identity_from_lab_selection(
                        self._lab_selection,
                        guest_os_family=fam,
                        transport_kind=tk,
                        ssh_host_key_sha256=ssh_host_key_sha256,
                        guest_network_isolation_verified=guest_network_isolation_verified,
                        network_isolation_attestation=network_isolation_attestation,
                        network_isolation_receipt=network_isolation_receipt,
                        trusted_verifier_public_key_pem=trusted_verifier_public_key_pem,
                        trusted_verifier_public_key_path=trusted_verifier_public_key_path,
                        expected_network_perimeter_id=expected_network_perimeter_id,
                        expected_proxmox_mgmt_cidr=expected_proxmox_mgmt_cidr,
                        expected_verifier_pubkey_sha256=expected_verifier_pubkey_sha256,
                        require_live_probe=self._lab_require_live_probe,
                        proxmox_vm_hint=self._lab_hypervisor,
                        lab_authority_mode=eff_mode,
                    )
                    if (self._lab_guest_identity.get('guest_network_isolation_verified') is True
                            and isinstance(self._lab_guest_identity.get('network_isolation_attestation'), dict)):
                        att = self._lab_guest_identity['network_isolation_attestation']
                        cls_val = att.get('attestation_classification') or ATTESTATION_CLASS_UNVERIFIED
                        self._lab_isolation_state = {
                            'loaded': True,
                            'verified': True,
                            'attestation_classification': cls_val,
                            'live_eligible': bool(att.get('live_eligible', cls_val == ATTESTATION_CLASS_LIVE)),
                            'fixture_attestation': bool(att.get('fixture_attestation', False)),
                            'live_network_probe_performed': bool(att.get('live_network_probe_performed', False)),
                            'verifier_id': str(att.get('verifier_id', '')),
                            'public_key_sha256': str(att.get('public_key_sha256', '')),
                            'receipt_id': str(att.get('receipt_id', '')),
                            'receipt_sequence': int(att.get('receipt_sequence') or 0),
                            'receipt_sha256': str(att.get('receipt_sha256', '')),
                            'boundary_kind': str(att.get('boundary_kind', '')),
                            'network_perimeter_id': str(att.get('network_perimeter_id', '')),
                            'proxmox_mgmt_cidr': str(att.get('proxmox_mgmt_cidr', '')),
                            'issued_utc': int(att.get('issued_utc') or 0),
                            'expires_utc': int(att.get('expires_utc') or 0),
                            'public_key_path': str(trusted_verifier_public_key_path) if trusted_verifier_public_key_path else None,
                            'receipt_path': None,
                            'durable_replay_ledger': bool(getattr(self._receipt_ledger, 'durable', False)),
                        }
                        self._lab_isolation_last_error = None
                except PrivilegeDenied as exc:
                    self._lab_isolation_state = None
                    self._lab_isolation_last_error = {
                        'code': exc.code,
                        'message': redact_secrets_in_text(str(exc)),
                    }
                    self._lab_transport_support = {
                        'supported': False,
                        'status': 'blocked_unsupported_transport',
                        'reason': redact_secrets_in_text(str(exc)),
                    }
        new_gid = self._lab_guest_identity.get('guest_identity_sha256') if isinstance(self._lab_guest_identity, dict) else None
        if old_gid != new_gid and self.manager is not None and self._run_id:
            active_lab = self.manager.active_grant(GRANT_TYPE_LAB_FULL, self._run_id)
            if active_lab is not None:
                self.manager.revoke_grant(active_lab['grant_id'], reason='selected_lab_changed_or_cleared', actor='system')
                self._notify_lab_revoke_hooks(active_lab['grant_id'], active_lab['approval_epoch'] + 1)
                self.audit_status_label.setText(
                    "Seçili LAB veya ağ izolasyonu bağlamı değiştiği/temizlendiği için aktif 'Seçili LAB'da Tam Yetki' otomatik iptal edildi "
                    "(AnkaRe Geliştirme Yetkisi etkilenmedi)."
                )
        self._maybe_activate_trusted_lab_grant()
        self._refresh_ui()

    def _clear_isolation_input_fields(self):
        for w in (
            getattr(self, 'lab_verifier_pubkey_edit', None),
            getattr(self, 'lab_verifier_pubkey_pin_edit', None),
            getattr(self, 'lab_isolation_receipt_edit', None),
            getattr(self, 'lab_perimeter_id_edit', None),
            getattr(self, 'lab_mgmt_cidr_edit', None),
        ):
            if w is not None:
                w.clear()

    def _browse_verifier_pubkey(self):
        chosen, _ = QFileDialog.getOpenFileName(
            self,
            'Bağımsız Doğrulayıcı Ed25519 Genel Anahtarı (PEM) Seçin',
            '',
            'PEM Files (*.pem *.pub);;All Files (*)',
        )
        if chosen:
            self.lab_verifier_pubkey_edit.setText(chosen)

    def _browse_isolation_receipt(self):
        chosen, _ = QFileDialog.getOpenFileName(
            self,
            'İmzalı Ağ İzolasyonu Makbuzu (JSON) Seçin',
            '',
            'JSON Files (*.json);;All Files (*)',
        )
        if chosen:
            self.lab_isolation_receipt_edit.setText(chosen)

    def _on_load_isolation_artifacts_clicked(self):
        return self.load_network_isolation_trust_artifacts(
            public_key_path=self.lab_verifier_pubkey_edit.text().strip(),
            receipt_path=self.lab_isolation_receipt_edit.text().strip(),
            expected_pubkey_sha256=self.lab_verifier_pubkey_pin_edit.text().strip() or None,
            expected_network_perimeter_id=self.lab_perimeter_id_edit.text().strip() or None,
            expected_proxmox_mgmt_cidr=self.lab_mgmt_cidr_edit.text().strip() or None,
            require_live_probe=self._lab_require_live_probe,
        )

    def load_network_isolation_trust_artifacts(
        self,
        *,
        public_key_path,
        receipt_path,
        expected_pubkey_sha256: str | None = None,
        expected_network_perimeter_id: str | None = None,
        expected_proxmox_mgmt_cidr: str | None = None,
        expected_measurer_pubkey_sha256: str | None = None,
        require_live_probe: bool | None = None,
        now: int | None = None,
    ) -> dict:
        """Transactional read-only opt-in loader for verifier PEM + signed receipt into `set_lab_context`.

        Stage 6E-R1 invariants (S6E-F01 / S6E-F03 / S6E-F04 / S6E-F07):
        - NEVER auto-enables `Seçili LAB'da Tam Yetki` (`lab_full_checkbox` stays strictly OFF).
        - NEVER self-pins arbitrary PEM/receipt files (TOFU forbidden in live mode): requires independently
          established 64-hex pubkey pin, perimeter ID, and Proxmox management CIDR, cross-checked against
          attached Worker capabilities and enrolled LAB trust pins.
        - Enforces persistent anti-replay / anti-rollback / revocation ledger (`self._receipt_ledger`).
        - Strictly transactional on candidate validation errors: a typo or invalid candidate NEVER mutates
          an already-verified state or revokes an active valid LAB grant!
        - Blocks mid-grant silent receipt swap (`active_grant_requires_revoke_before_receipt_renewal`)
          while immediately revoking any active grant whose receipt is already expired or revoked.
        """
        import ipaddress
        import time as _time

        eff_req_live = self._lab_require_live_probe if require_live_probe is None else bool(require_live_probe)

        def _fail_candidate(code: str, msg: str) -> dict:
            safe_msg = redact_secrets_in_text(msg)
            self._lab_isolation_last_error = {'code': code, 'message': safe_msg}
            preserved = bool(isinstance(self._lab_isolation_state, dict) and self._lab_isolation_state.get('verified'))
            suffix = ' (mevcut doğrulanmış durum/yetki korundu)' if preserved else ''
            self.audit_status_label.setText(f'Ağ izolasyonu makbuzu REDDEDİLDİ [{code}]: {safe_msg}{suffix}')
            self._refresh_ui()
            return {
                'loaded': False,
                'verified': False,
                'code': code,
                'error': safe_msg,
                'preserved_existing_state': preserved,
                'attestation_classification': (
                    self._lab_isolation_state.get('attestation_classification', ATTESTATION_CLASS_UNVERIFIED)
                    if preserved else ATTESTATION_CLASS_UNVERIFIED
                ),
                'live_eligible': bool(self._lab_isolation_state.get('live_eligible', False)) if preserved else False,
            }

        # S6E-F07: If a LAB grant is currently active, block silent receipt replacement (unless expired/revoked -> revoke fail-closed!).
        if self.manager is not None and self._run_id:
            active_lab = self.manager.active_grant(GRANT_TYPE_LAB_FULL, self._run_id)
            if active_lab is not None:
                ts_now = int(_time.time() if now is None else now)
                pinned_gi = active_lab.get('guest_identity') or {}
                pinned_exp = int(pinned_gi.get('network_isolation_expires_utc') or 0)
                pinned_rid = (pinned_gi.get('network_isolation_attestation') or {}).get('receipt_id')
                is_stale_or_revoked = (
                    (pinned_gi.get('guest_network_isolation_verified') and ts_now >= pinned_exp)
                    or (isinstance(pinned_rid, str) and self._receipt_ledger.is_revoked(pinned_rid))
                )
                if is_stale_or_revoked:
                    self.revoke_lab_grant(reason='active_isolation_receipt_expired_or_revoked')
                else:
                    return _fail_candidate(
                        'active_grant_requires_revoke_before_receipt_renewal',
                        'Aktif LAB yetkisi varken makbuz sessizce değiştirilemez; yenilemek için önce LAB yetkisini iptal edip yeni makbuzu yükleyin ve yeniden onaylayın',
                    )

        if self._lab_selection is None:
            return _fail_candidate('no_selected_lab', 'Önce doğrulanmış tek bir LAB VM seçin; seçili LAB olmadan makbuz yüklenemez')
        binding = self._lab_selection.get('binding') if 'binding' in self._lab_selection else self._lab_selection
        worker = binding.get('worker') if isinstance(binding, dict) else None
        if not isinstance(worker, dict):
            return _fail_candidate('no_selected_lab', 'Seçili LAB içinde doğrulanmış Worker kimliği bulunamadı')
        fam = (self._lab_guest_os or {}).get('family')
        if not fam:
            raw_os = str(worker.get('os') or '').lower()
            fam = 'windows' if 'win' in raw_os else ('linux' if 'linux' in raw_os else 'unknown')
        if fam not in ('linux', 'windows'):
            return _fail_candidate('unsupported_guest_os', f'Desteklenmeyen konuk OS ailesi: {fam!r}')

        # S6E-R1-N03: Refresh live Worker capabilities before checking volatile `network_isolation_receipt_sha256`
        # so an authorized receipt rotation on the Worker syncs cleanly without re-attaching the client.
        if self._attached_lab_client is not None and hasattr(self._attached_lab_client, 'refresh_capabilities'):
            try:
                fresh_caps = self._attached_lab_client.refresh_capabilities()
                fresh_gp = fresh_caps.get('guest_privilege') if isinstance(fresh_caps, dict) and isinstance(fresh_caps.get('guest_privilege'), dict) else None
                self.set_attached_worker_trust_pins(fresh_gp)
            except Exception as exc:
                return _fail_candidate('worker_capabilities_refresh_failed', str(exc))

        # S6E-F03: Merge independently established Worker capability / enrollment pins and reject ANY conflict!
        auth_pins = dict(self._lab_enrolled_trust_pins)
        auth_pins.update(self._worker_capability_trust_pins)

        def _resolve_pin(user_val, pin_key: str, *, normalize_lower: bool = False, normalize_cidr: bool = False):
            pinned = auth_pins.get(pin_key)
            cand = str(user_val).strip() if user_val is not None and str(user_val).strip() else None
            if normalize_lower:
                if pinned:
                    pinned = pinned.lower()
                if cand:
                    cand = cand.lower()
            if normalize_cidr:
                if pinned:
                    pinned = str(ipaddress.ip_network(pinned, strict=False))
                if cand:
                    try:
                        cand = str(ipaddress.ip_network(cand, strict=False))
                    except ValueError as exc:
                        raise PrivilegeDenied('network_isolation_perimeter_invalid', f'Geçersiz proxmox_mgmt_cidr: {user_val!r}') from exc
            if pinned and cand and pinned != cand:
                raise PrivilegeDenied(
                    'trust_pin_mismatch_with_worker_capabilities',
                    f'Girilen {pin_key} değeri kayıtlı LAB / Worker yetenek piniyle uyuşmuyor',
                )
            return pinned or cand

        try:
            eff_pub_sha = _resolve_pin(expected_pubkey_sha256, 'pinned_verifier_pubkey_sha256', normalize_lower=True)
            eff_perim = _resolve_pin(expected_network_perimeter_id, 'pinned_network_perimeter_id')
            eff_cidr = _resolve_pin(expected_proxmox_mgmt_cidr, 'pinned_proxmox_mgmt_cidr', normalize_cidr=True)
        except PrivilegeDenied as exc:
            return _fail_candidate(exc.code, str(exc))

        try:
            verified_bundle = verify_isolation_trust_files(
                public_key_path=public_key_path,
                receipt_path=receipt_path,
                expected_machine_id=str(worker.get('machine_id') or ''),
                expected_os_family=fam,
                expected_worker_manifest_sha256=str(worker.get('manifest_sha256') or ''),
                expected_ssh_host_key_sha256=self._lab_ssh_host_key_sha256,
                expected_network_perimeter_id=eff_perim,
                expected_proxmox_mgmt_cidr=eff_cidr,
                expected_pubkey_sha256=eff_pub_sha,
                expected_receipt_sha256=self._worker_capability_trust_pins.get('network_isolation_receipt_sha256'),
                require_live_probe=eff_req_live,
                require_private_key_file_mode=True,
                ledger=self._receipt_ledger,
                enforce_replay_protection=True,
                allow_same_active=True,
                now=now,
            )
        except PrivilegeDenied as exc:
            return _fail_candidate(exc.code, str(exc))
        except Exception as exc:
            return _fail_candidate('network_isolation_load_error', str(exc))

        ver = verified_bundle['verification']
        pub_info = verified_bundle['public_key']
        rec_info = verified_bundle['receipt_file']

        # Validation succeeded: update input widgets & commit verified context into set_lab_context (checkbox stays OFF!).
        self.lab_verifier_pubkey_edit.setText(pub_info['path'])
        self.lab_isolation_receipt_edit.setText(rec_info['path'])
        self.lab_verifier_pubkey_pin_edit.setText(pub_info['public_key_sha256'])
        self.lab_perimeter_id_edit.setText(ver['network_perimeter_id'])
        self.lab_mgmt_cidr_edit.setText(ver['proxmox_mgmt_cidr'])

        self.set_lab_context(
            self._lab_selection,
            guest_os=self._lab_guest_os,
            hypervisor=self._lab_hypervisor,
            transport_kind=self._lab_transport_kind,
            ssh_host_key_sha256=self._lab_ssh_host_key_sha256,
            worker_authenticated=self._lab_worker_authenticated,
            guest_network_isolation_verified=True,
            network_isolation_receipt=verified_bundle['receipt'],
            trusted_verifier_public_key_pem=pub_info['public_key_pem'],
            trusted_verifier_public_key_path=pub_info['path'],
            expected_network_perimeter_id=ver['network_perimeter_id'],
            expected_proxmox_mgmt_cidr=ver['proxmox_mgmt_cidr'],
            expected_verifier_pubkey_sha256=pub_info['public_key_sha256'],
            lab_authority_mode=LAB_AUTHORITY_MODE_ADVANCED_ATTESTED,
            require_live_probe=eff_req_live,
        )
        if not isinstance(self._lab_guest_identity, dict) or self._lab_guest_identity.get('guest_network_isolation_verified') is not True:
            err_code = (self._lab_isolation_last_error or {}).get('code', 'network_isolation_load_failed')
            err_msg = (self._lab_isolation_last_error or {}).get('message', 'Ağ izolasyonu bağlamı doğrulanamadı')
            return _fail_candidate(err_code, err_msg)

        if isinstance(self._lab_isolation_state, dict):
            self._lab_isolation_state['receipt_path'] = rec_info['path']
            self._lab_isolation_state['public_key_path'] = pub_info['path']

        cls_tag = (
            'CANLI BAĞIMSIZ ÖLÇÜM (LIVE)'
            if verified_bundle['attestation_classification'] == ATTESTATION_CLASS_LIVE
            else 'YALNIZ TEST FİXTURE (CANLI ÖLÇÜM DEĞİL)'
        )
        self.audit_status_label.setText(
            f"Ağ izolasyonu makbuzu doğrulandı ve salt okunur yüklendi ({cls_tag} · "
            f"makbuz={ver['receipt_sha256'][:12]}… · anahtar={pub_info['public_key_sha256'][:12]}…). "
            "Seçili LAB Tam Yetkisi KAPALI kalır; açmak için operatör onayı ayrı gereklidir."
        )
        self._refresh_ui()
        return copy.deepcopy(self._lab_isolation_state)

    def clear_network_isolation_trust_artifacts(self):
        """Clear loaded network-isolation PEM/receipt state and revoke active LAB grant if identity changes."""
        self._lab_isolation_state = None
        self._lab_isolation_last_error = None
        self._clear_isolation_input_fields()
        if self._lab_selection is not None:
            self.set_lab_context(
                self._lab_selection,
                guest_os=self._lab_guest_os,
                hypervisor=self._lab_hypervisor,
                transport_kind=self._lab_transport_kind,
                ssh_host_key_sha256=self._lab_ssh_host_key_sha256,
                worker_authenticated=self._lab_worker_authenticated,
                guest_network_isolation_verified=False,
                require_live_probe=self._lab_require_live_probe,
            )
        else:
            self._refresh_ui()
        self.audit_status_label.setText(
            'Ağ izolasyonu makbuzu ve doğrulayıcı güven kökü temizlendi (mutasyon/komut işlemleri fail-closed engelli).'
        )

    def _notify_lab_revoke_hooks(self, grant_id: str, min_epoch: int):
        for fn in list(self._lab_revoke_hooks):
            try:
                fn(grant_id, min_epoch)
            except Exception:
                pass

    def on_model_switched(self):
        """Explicitly verify that switching local/cloud models NEVER alters privilege grant state or scope."""
        self._refresh_ui()

    def reset_for_new_task(self):
        """Reset BOTH privileges strictly to DEFAULT OFF for every new task (preserves prior durable audit files)."""
        if self.manager is not None:
            if self._run_id:
                active_lab = self.manager.active_grant(GRANT_TYPE_LAB_FULL, self._run_id)
                self.manager.revoke_all_for_run(self._run_id, reason='new_task_reset', actor='system')
                if active_lab is not None:
                    self._notify_lab_revoke_hooks(active_lab['grant_id'], active_lab['approval_epoch'] + 1)
            # Detach from previous job's audit DB when running inside GoalDialog (keep explicit standalone test DB if set).
            if self._job_dir is not None:
                try:
                    self.manager.close()
                except Exception:
                    pass
                self.manager = None
                self.audit_db_path = None
                if hasattr(self._receipt_ledger, 'close'):
                    try:
                        self._receipt_ledger.close()
                    except Exception:
                        pass
                self._receipt_ledger = InMemoryReceiptLedger()
        self._job_dir = None
        self._state_path = None
        self._run_id = None
        self._target_sha256 = None
        self._run_state = 'unstarted'
        self._run_fence = 1
        self._pending_dev_request = None
        self._historical_audit_events = []
        self._lab_isolation_state = None
        self._lab_isolation_last_error = None
        self._attached_lab_client = None
        self._lab_authority_mode = LAB_AUTHORITY_MODE_DISPOSABLE_FULL
        self._user_opted_advanced_attestation = False
        self._clear_isolation_input_fields()
        if self._lab_selection is not None and isinstance(self._lab_guest_identity, dict) and self._lab_guest_identity.get('guest_network_isolation_verified'):
            self.set_lab_context(
                self._lab_selection,
                guest_os=self._lab_guest_os,
                hypervisor=self._lab_hypervisor,
                transport_kind=self._lab_transport_kind,
                ssh_host_key_sha256=self._lab_ssh_host_key_sha256,
                worker_authenticated=self._lab_worker_authenticated,
                guest_network_isolation_verified=False,
                require_live_probe=True,
            )
        self._programmatic = True
        try:
            self.lab_full_checkbox.setChecked(False)
            self.lab_advanced_attestation_checkbox.setChecked(False)
            self.lab_isolation_box.setVisible(False)
            self.self_dev_checkbox.setChecked(False)
            self.self_dev_workspace_edit.clear()
        finally:
            self._programmatic = False
        self.audit_status_label.setText('Yeni görev: her iki yetki de varsayılan KAPALI (kalıcı RUN bekleniyor).')
        self._refresh_ui()

    def load_reopened_run(self, state_path, run_id: str, *, target_sha256=None, run_state='paused'):
        """Reopen/restore a run: read durable historical audit ONLY; keep BOTH live privileges strictly OFF."""
        if self.manager is not None and self._run_id:
            self.manager.revoke_all_for_run(self._run_id, reason='reopened_run_clear_live', actor='system')
        self._lab_isolation_state = None
        self._lab_isolation_last_error = None
        self._clear_isolation_input_fields()
        if self._lab_selection is not None and isinstance(self._lab_guest_identity, dict) and self._lab_guest_identity.get('guest_network_isolation_verified'):
            self.set_lab_context(
                self._lab_selection,
                guest_os=self._lab_guest_os,
                hypervisor=self._lab_hypervisor,
                transport_kind=self._lab_transport_kind,
                ssh_host_key_sha256=self._lab_ssh_host_key_sha256,
                worker_authenticated=self._lab_worker_authenticated,
                guest_network_isolation_verified=False,
                require_live_probe=True,
            )
        p = Path(state_path) if state_path else None
        if p is not None:
            self._job_dir = p.parent.resolve() if p.is_file() or p.suffix == '.sqlite' else p.resolve()
            self._state_path = p.resolve() if p.name == 'state.sqlite' else (self._job_dir / 'state.sqlite')
            # Bind fresh PrivilegeGrantManager to the durable 0o600 audit file (NEVER revives live grants!)
            audit_target = durable_privilege_audit_path(p)
            if audit_target.exists() or self._job_dir.exists():
                self._open_manager_for_path(audit_target)
        self._run_id = run_id or None
        self._target_sha256 = target_sha256
        self._run_state = 'reopened'
        hist = read_privilege_audit_summary(state_path, run_id=run_id) if state_path else {'events': [], 'dev_requests': []}
        self._historical_audit_events = hist.get('events') or []
        pending = [r for r in (hist.get('dev_requests') or ()) if r.get('status') == 'pending_operator']
        self._pending_dev_request = pending[-1] if pending else None
        self._programmatic = True
        try:
            self.lab_full_checkbox.setChecked(False)
            self.self_dev_checkbox.setChecked(False)
        finally:
            self._programmatic = False
        rid_tag = f'{run_id[:10]}…' if run_id else 'yok'
        req_count = len(hist.get('dev_requests') or ())
        self.audit_status_label.setText(
            f"Yeniden açılan görev ({rid_tag} · durum={run_state}): kalıcı denetim kaydı korundu "
            f"({len(self._historical_audit_events)} olay · {req_count} mühendis isteği), "
            'canlı yetkiler varsayılan KAPALI (devralınmaz).'
        )
        self._refresh_ui()

    def present_engineer_dev_request(self, request_doc: dict):
        """Show Yardımcı Mühendis development need in actionable banner — NEVER auto-enables self-dev!"""
        if not isinstance(request_doc, dict):
            return
        self._pending_dev_request = copy.deepcopy(request_doc)
        self._refresh_ui()

    def _browse_self_dev_workspace(self):
        chosen = QFileDialog.getExistingDirectory(
            self, "AnkaRe'yi Geliştirme Yetkisi — Onaylı İzole Worktree / Kopya Seçin",
        )
        if chosen:
            self.self_dev_workspace_edit.setText(chosen)

    def _run_confirm_modal(self, kind: str, *, title: str, summary_lines: list,
                           consent_text: str, default_reason: str):
        if callable(self._confirm_callback):
            return self._confirm_callback(kind, {
                'title': title,
                'summary_lines': summary_lines,
                'consent_text': consent_text,
                'default_reason': default_reason,
            })
        dlg = PrivilegeConsentDialog(
            self, title=title, summary_lines=summary_lines,
            consent_text=consent_text, default_reason=default_reason,
        )
        if not dlg.exec_():
            return {'confirmed': False, 'consent_acknowledged': False, 'reason': ''}
        return dlg.confirmation_result()

    def _on_lab_checkbox_toggled(self, checked: bool):
        if self._programmatic:
            return
        if not checked:
            self.revoke_lab_grant(reason='operator_gui_unchecked')
            return
        run_id, real_state, real_fence = self._live_run_context()
        if not run_id or self.manager is None:
            self._set_checkbox_silent(self.lab_full_checkbox, False)
            self.audit_status_label.setText(
                "ENGELLİ: Önce gerçek bir kalıcı görev (RUN) başlatın; taslak görevde canlı LAB yetkisi verilemez."
            )
            self._refresh_ui()
            return
        if real_state not in ACTIVE_RUN_STATES:
            self._set_checkbox_silent(self.lab_full_checkbox, False)
            self.audit_status_label.setText(
                f"ENGELLİ: Görev etkin durumda değil (durum={real_state}); yeniden açılmış/bitmiş/iptal görevde yetki verilemez."
            )
            self._refresh_ui()
            return
        if self._lab_guest_identity is None or not self._target_sha256:
            self._set_checkbox_silent(self.lab_full_checkbox, False)
            self.audit_status_label.setText(
                "ENGELLİ: 'Seçili LAB'da Tam Yetki' için önce hedef dosya ve doğrulanmış tek bir LAB VM seçilmelidir."
            )
            self._refresh_ui()
            return
        gi = self._lab_guest_identity
        is_disposable_full = (gi.get('lab_authority_mode') == LAB_AUTHORITY_MODE_DISPOSABLE_FULL)
        if is_disposable_full:
            disp_ok, disp_reason = self._resolved_disposable_confirmation()
            if not disp_ok:
                self._set_checkbox_silent(self.lab_full_checkbox, False)
                self.audit_status_label.setText(
                    f'ENGELLİ: Tek kullanımlık LAB konuk onayı doğrulanamadı ({disp_reason}); '
                    'bağlı kimliği doğrulanmış Worker veya geçerli tek kullanımlık kayıt bağlaması zorunludur.'
                )
                self._refresh_ui()
                return
            summary = [
                f"Yetki: {GRANT_UI_TITLES[GRANT_TYPE_LAB_FULL]} — TEK KULLANIMLIK LAB MODU (VARSAYILAN KAPALI)",
                f"Kalıcı RUN ID: {run_id} · Durum: {real_state} · Çit (fence): {real_fence}",
                f"Hedef SHA-256: {self._target_sha256[:24]}…",
                f"Değişmez Konuk Kimliği SHA-256: {gi['guest_identity_sha256'][:24]}…",
                f"LAB ID: {gi['lab_id']} · Worker ID: {gi['worker_id']} · Makine ID: {gi['machine_id']}",
                f"Konuk OS: {gi['guest_os_family']} · Taşıma: {gi['transport_kind']}",
                'Mod: Bu LAB içinde tam yetki (harici doğrulayıcı/HSM/imzalı makbuz ve işlem başı tekrarlı onay yok).',
                '',
                'İZİN VERİLEN (YALNIZ BU SEÇİLİ TEK KULLANIMLIK KONUK VM İÇİNDE):',
                '  • Tam konuk dosya CRUD, rastgele komut/script çalıştırma, paket kurma/kaldırma, debugging, servis/OS ayarları',
                '  • Konuk root/Administrator yetkisi (konuk Worker profilinde yetkiliyse; tek tıkla iptal · 0600 denetim kaydı)',
                '',
                'SINIR VE RİSK BİLDİRİMİ (KESİNLİKLE YASAK — ASLA VERİLMEZ):',
                '  • Proxmox host, Kubuntu kontrol makinesi, diğer VM’ler, korunan VM114/VM116 ve AnkaRe Geliştirme Yetkisi HARİÇTİR',
                '  • Gerçek host/VM ayrımı Proxmox ağ/VLAN/güvenlik duvarı ayarına dayanır (yazılım makbuzu değil; rollback_guaranteed=False)',
                '  • Çekirdek/hipervizör açığı yoluyla VM kaçışına karşı desteklenmeyen garanti verilmez',
            ]
            consent_text = (
                'Bu tek kullanımlık konuk VM içinde tam yetki verdiğimi; Proxmox/Kubuntu/VM114/VM116 dışlamalarını '
                've ağ/VM ayrımının Proxmox altyapısına dayandığını onaylıyorum.'
            )
            default_reason = 'Tek kullanimlik LAB konuk VM icinde tam yetki onayi'
        else:
            net_iso = bool(gi.get('guest_network_isolation_verified'))
            att_meta = gi.get('network_isolation_attestation') if isinstance(gi.get('network_isolation_attestation'), dict) else {}
            att_cls = att_meta.get('attestation_classification') or (
                ATTESTATION_CLASS_LIVE
                if (net_iso and att_meta.get('live_network_probe_performed') and not att_meta.get('fixture_attestation'))
                else ATTESTATION_CLASS_FIXTURE
                if (net_iso and att_meta.get('fixture_attestation'))
                else ATTESTATION_CLASS_UNVERIFIED
            )
            if net_iso and att_cls == ATTESTATION_CLASS_LIVE:
                net_line = (
                    f"Ağ / Proxmox İzolasyonu: CANLI BAĞIMSIZ ÖLÇÜM DOĞRULANDI (live_network_probe_performed=True · "
                    f"çevre={att_meta.get('network_perimeter_id', '?')} · CIDR={att_meta.get('proxmox_mgmt_cidr', '?')} · "
                    f"anahtar={str(att_meta.get('public_key_sha256', ''))[:16]}…)"
                )
            elif net_iso and att_cls == ATTESTATION_CLASS_FIXTURE:
                net_line = (
                    'Ağ / Proxmox İzolasyonu: YALNIZ TEST FİXTURE (CANLI ÖLÇÜM DEĞİL · fixture_attestation=True · '
                    'canlı konuk VM için GEÇERSİZDİR)'
                )
            else:
                net_line = (
                    'Ağ / Proxmox İzolasyonu: DOĞRULANMADI — rastgele konuk komutu, dosya yazma/silme, '
                    'paket ve OS yapılandırma mutasyonları FAIL-CLOSED ENGELLİ kalır'
                )
            summary = [
                f"Yetki: {GRANT_UI_TITLES[GRANT_TYPE_LAB_FULL]} (GÖREV BAZLI · VARSAYILAN KAPALI)",
                f"Kalıcı RUN ID: {run_id} · Durum: {real_state} · Çit (fence): {real_fence}",
                f"Hedef SHA-256: {self._target_sha256[:24]}…",
                f"Değişmez Konuk Kimliği SHA-256: {gi['guest_identity_sha256'][:24]}…",
                f"LAB ID: {gi['lab_id']} · Worker ID: {gi['worker_id']} · Makine ID: {gi['machine_id']}",
                f"Konuk OS: {gi['guest_os_family']} · Taşıma: {gi['transport_kind']}",
                net_line,
                '',
                'İZİN VERİLEN (YALNIZ BU KONUK VM İÇİNDE):',
                '  • Konuk dosya oluşturma / okuma / değiştirme / silme',
                '  • Konuk OS yapılandırması, servisler ve kayıt defteri; konuk admin/root yalnız o konukta ayrıca yetkiliyse',
                '  • Rastgele konuk komutları / ağlı paket yönetimi YALNIZ konuk ağ izolasyonu doğrulandığında',
                '',
                'KESİNLİKLE YASAK (ASLA VERİLMEZ):',
                '  • Proxmox hipervizör API (VM silme, snapshot, yeniden yapılandırma, güç işlemleri)',
                '  • Kubuntu host dosya sistemi, diğer VM’ler, küresel servisler veya AnkaRe Geliştirme Yetkisi',
            ]
            consent_text = 'Yukarıdaki değişmez konuk VM kimliğini, ağ izolasyonu sınırını ve Proxmox/host dışlamalarını onaylıyorum.'
            default_reason = 'Secili LAB VM icinde goreve ozel tam mudahale onayi'
        res = self._run_confirm_modal(
            GRANT_TYPE_LAB_FULL,
            title="Seçili LAB'da Tam Yetki — Operatör Onayı",
            summary_lines=summary,
            consent_text=consent_text,
            default_reason=default_reason,
        )
        if not res or not res.get('confirmed') or res.get('consent_acknowledged') is not True:
            self._set_checkbox_silent(self.lab_full_checkbox, False)
            self.audit_status_label.setText("Operatör onayı iptal edildi — 'Seçili LAB'da Tam Yetki' KAPALI kaldı.")
            self._refresh_ui()
            return
        try:
            grant = self.manager.issue_lab_full_grant(
                run_id=run_id,
                target_sha256=self._target_sha256,
                guest_identity=gi,
                reason=res.get('reason', ''),
                consent_acknowledged=True,
                gesture_source='explicit_gui_operator_gesture',
                actor='operator',
                run_lifecycle_fence=real_fence,
                run_state=real_state,
                require_live_probe=self._lab_require_live_probe,
            )
            self.audit_status_label.setText(
                f"ETKİN: Seçili LAB'da Tam Yetki verildi (grant={grant['grant_id'][:10]}… · "
                f"epoch={grant['approval_epoch']} · fence={real_fence} · konuk={gi['machine_id'][:10]}…)."
            )
        except Exception as exc:
            self._set_checkbox_silent(self.lab_full_checkbox, False)
            self.audit_status_label.setText(f"LAB tam yetkisi reddedildi: {exc}")
        self._refresh_ui()

    def _on_self_dev_checkbox_toggled(self, checked: bool):
        if self._programmatic:
            return
        if not checked:
            self.revoke_self_dev_grant(reason='operator_gui_unchecked')
            return
        run_id, real_state, real_fence = self._live_run_context()
        if not run_id or self.manager is None:
            self._set_checkbox_silent(self.self_dev_checkbox, False)
            self.audit_status_label.setText(
                "ENGELLİ: Önce gerçek bir kalıcı görev (RUN) başlatın; taslak görevde geliştirme yetkisi verilemez."
            )
            self._refresh_ui()
            return
        if real_state not in ACTIVE_RUN_STATES:
            self._set_checkbox_silent(self.self_dev_checkbox, False)
            self.audit_status_label.setText(
                f"ENGELLİ: Görev etkin durumda değil (durum={real_state}); yeniden açılmış/bitmiş/iptal görevde yetki verilemez."
            )
            self._refresh_ui()
            return
        ws_text = self.self_dev_workspace_edit.text().strip()
        if not ws_text or not self._target_sha256:
            self._set_checkbox_silent(self.self_dev_checkbox, False)
            self.audit_status_label.setText(
                "ENGELLİ: 'AnkaRe'yi Geliştirme Yetkisi' için önce hedef dosya ve onaylı izole çalışma dizini seçilmelidir."
            )
            self._refresh_ui()
            return
        try:
            ws_kind = 'isolated_git_worktree' if (Path(ws_text) / '.git').is_file() else 'isolated_dev_copy'
            pinned_ws = validate_isolated_dev_workspace(
                ws_text, workspace_kind=ws_kind, protected_main_roots=self.protected_main_roots,
            )
        except Exception as exc:
            self._set_checkbox_silent(self.self_dev_checkbox, False)
            self.audit_status_label.setText(f'ENGELLİ (çalışma alanı reddedildi): {exc}')
            self._refresh_ui()
            return

        sb = self._sandbox_status
        sb_desc = (
            f"TAM OS SANDBOX ({sb.get('engine')} {sb.get('version')}: mount/net/pid/uts/ipc izole)"
            if sb.get('available') else
            f"SINIRLI MOD / KOMUT ENGELLİ (OS sandbox yok: {sb.get('reason')})"
        )
        summary = [
            f"Yetki: {GRANT_UI_TITLES[GRANT_TYPE_SELF_DEV]} (GÖREV BAZLI · VARSAYILAN KAPALI · LAB YETKİSİNDEN BAĞIMSIZ)",
            f"Kalıcı RUN ID: {run_id} · Durum: {real_state} · Çit (fence): {real_fence}",
            f"Hedef SHA-256: {self._target_sha256[:24]}…",
            f"Onaylı İzole Çalışma Alanı: {pinned_ws['workspace_root']} ({pinned_ws['workspace_kind']})",
            f"Sandbox Zorlama Modu: {sb_desc}",
            '',
            'İZİN VERİLEN (YALNIZ BU İZOLE KOPYADA):',
            '  • Kaynak dosya düzenleme (O_NOFOLLOW + inode sabitleme)',
            '  • Yalnız OS sandbox hazırsa izole derleme/test komutları (aksi halde fail-closed engelli)',
            '',
            'KESİNLİKLE YASAK (AYRI OPERATÖR TERFİ ONAYI GEREKLİ):',
            '  • Ana main deposuna birleştirme, kararlı REHKC 0.4.0 kurulumu, servis değişikliği, commit/push/yayın',
            '  • Önceki kabul arşivleri, kardeş LAB’lar, ~/.codex, ~/.ssh veya seçili LAB VM yetkisi',
        ]
        res = self._run_confirm_modal(
            GRANT_TYPE_SELF_DEV,
            title="AnkaRe'yi Geliştirme Yetkisi — Operatör Onayı",
            summary_lines=summary,
            consent_text='Düzenlemelerin yalnız bu izole çalışma alanında kalacağını ve terfinin ayrı onay gerektirdiğini onaylıyorum.',
            default_reason='Onayli izole kopyada AnkaRe gelistirme/test yetkisi',
        )
        if not res or not res.get('confirmed') or res.get('consent_acknowledged') is not True:
            self._set_checkbox_silent(self.self_dev_checkbox, False)
            self.audit_status_label.setText("Operatör onayı iptal edildi — 'AnkaRe'yi Geliştirme Yetkisi' KAPALI kaldı.")
            self._refresh_ui()
            return
        try:
            grant = self.manager.issue_self_dev_grant(
                run_id=run_id,
                target_sha256=self._target_sha256,
                workspace_root=pinned_ws['workspace_root'],
                workspace_kind=pinned_ws['workspace_kind'],
                reason=res.get('reason', ''),
                consent_acknowledged=True,
                gesture_source='explicit_gui_operator_gesture',
                actor='operator',
                run_lifecycle_fence=real_fence,
                run_state=real_state,
                protected_main_roots=self.protected_main_roots,
                os_sandbox_status=self._sandbox_status,
            )
            self.audit_status_label.setText(
                f"ETKİN: AnkaRe'yi Geliştirme Yetkisi verildi (grant={grant['grant_id'][:10]}… · "
                f"fence={real_fence} · mod={grant['enforcement_mode']} · terfi=KAPALI)."
            )
        except Exception as exc:
            self._set_checkbox_silent(self.self_dev_checkbox, False)
            self.audit_status_label.setText(f'Geliştirme yetkisi reddedildi: {exc}')
        self._refresh_ui()

    def revoke_lab_grant(self, *, reason='operator_gui_revoked'):
        out = None
        if self.manager is not None and self._run_id:
            active = self.manager.active_grant(GRANT_TYPE_LAB_FULL, self._run_id)
            if active is not None:
                out = self.manager.revoke_grant(active['grant_id'], reason=reason, actor='operator')
                self._notify_lab_revoke_hooks(active['grant_id'], active['approval_epoch'] + 1)
                self.audit_status_label.setText(
                    f"İPTAL EDİLDİ: Seçili LAB'da Tam Yetki kaldırıldı (yeni/kuyruklu işler engellendi · "
                    f"iptal edilen kuyruk={len(out['queued_cancelled'])} · devam eden en iyi çaba={len(out['in_flight_cancel_attempted'])} · "
                    'uzak geri alma garanti edilmez).'
                )
        self._set_checkbox_silent(self.lab_full_checkbox, False)
        self._refresh_ui()
        return out

    def revoke_self_dev_grant(self, *, reason='operator_gui_revoked'):
        out = None
        if self.manager is not None and self._run_id:
            active = self.manager.active_grant(GRANT_TYPE_SELF_DEV, self._run_id)
            if active is not None:
                out = self.manager.revoke_grant(active['grant_id'], reason=reason, actor='operator')
                self.audit_status_label.setText(
                    f"İPTAL EDİLDİ: AnkaRe'yi Geliştirme Yetkisi kaldırıldı (yeni/kuyruklu işler engellendi · "
                    f"devam eden en iyi çaba={len(out['in_flight_cancel_attempted'])})."
                )
        self._set_checkbox_silent(self.self_dev_checkbox, False)
        self._refresh_ui()
        return out

    def _review_pending_dev_request(self):
        req = self._pending_dev_request
        if not isinstance(req, dict):
            return
        if req.get('intended_workspace'):
            self.self_dev_workspace_edit.setText(str(req['intended_workspace']))
        self._refresh_ui()
        if self.self_dev_checkbox.isEnabled():
            # Opens the operator confirmation modal (does NOT bypass consent!).
            self.self_dev_checkbox.setChecked(True)

    def _reject_pending_dev_request(self):
        req = self._pending_dev_request
        if not isinstance(req, dict):
            return
        try:
            if self.manager is not None and req.get('request_id'):
                self.manager.resolve_engineer_dev_request(
                    req['request_id'], 'rejected', reason='operator_gui_rejected', actor='operator',
                )
        except Exception:
            pass
        self._pending_dev_request = None
        self.audit_status_label.setText("Yardımcı Mühendis geliştirme isteği operatör tarafından REDDEDİLDİ (yetki KAPALI).")
        self._refresh_ui()

    def _set_checkbox_silent(self, box: QCheckBox, value: bool):
        self._programmatic = True
        try:
            box.setChecked(bool(value))
        finally:
            self._programmatic = False

    def status_summary(self) -> dict:
        if self.manager is not None and self._run_id:
            matrix = self.manager.status_matrix(self._run_id)
        else:
            matrix = {
                'run_id': self._run_id,
                'combination': 'neither',
                'lab_full_authority': {'enabled': False, 'ui_title': GRANT_UI_TITLES[GRANT_TYPE_LAB_FULL]},
                'ankare_self_development': {'enabled': False, 'ui_title': GRANT_UI_TITLES[GRANT_TYPE_SELF_DEV], 'promotion_authorized': False},
            }
        lab_blocked = None
        if not matrix['lab_full_authority']['enabled']:
            if not self._run_id or self.manager is None:
                lab_blocked = 'aktif kalıcı RUN yok'
            elif self._run_state not in ACTIVE_RUN_STATES:
                lab_blocked = f'RUN etkin değil ({self._run_state})'
            elif self._lab_selection is None:
                lab_blocked = 'seçili LAB yok'
            elif self._lab_transport_support and not self._lab_transport_support.get('supported'):
                lab_blocked = 'desteklenmeyen taşıma'
            elif not self._target_sha256:
                lab_blocked = 'hedef dosya yok'
        dev_blocked = None
        if not matrix['ankare_self_development']['enabled']:
            ws = self.self_dev_workspace_edit.text().strip()
            if not self._run_id or self.manager is None:
                dev_blocked = 'aktif kalıcı RUN yok'
            elif self._run_state not in ACTIVE_RUN_STATES:
                dev_blocked = f'RUN etkin değil ({self._run_state})'
            elif not ws:
                dev_blocked = 'izole worktree/kopya yok'
            elif not self._target_sha256:
                dev_blocked = 'hedef dosya yok'
        matrix['lab_full_authority']['blocked_reason'] = lab_blocked
        matrix['lab_full_authority']['authority_mode'] = self._lab_authority_mode
        t_st = self._trusted_lab_status()
        matrix['lab_full_authority']['trusted_lab_policy'] = {
            'trusted': bool(t_st.get('trusted')),
            'reason': t_st.get('reason'),
            'trust_id': (t_st.get('record') or {}).get('trust_id'),
        }
        matrix['ankare_self_development']['blocked_reason'] = dev_blocked
        matrix['os_sandbox'] = copy.deepcopy(self._sandbox_status)
        matrix['durable_audit_db_path'] = str(self.audit_db_path) if self.audit_db_path is not None else None
        if isinstance(self._lab_isolation_state, dict):
            matrix['lab_network_isolation'] = {
                k: v for k, v in self._lab_isolation_state.items()
                if k not in ('public_key_pem', 'private_key_pem', 'raw_token')
            }
        else:
            matrix['lab_network_isolation'] = {
                'loaded': False,
                'verified': False,
                'attestation_classification': ATTESTATION_CLASS_UNVERIFIED,
                'live_eligible': False,
                'last_error_code': (self._lab_isolation_last_error or {}).get('code'),
            }
        return matrix

    def _refresh_ui(self):
        has_durable = bool(self._run_id and self.manager is not None)
        run_active = has_durable and (self._run_state in ACTIVE_RUN_STATES)
        lab_grant = self.manager.active_grant(GRANT_TYPE_LAB_FULL, self._run_id) if has_durable else None
        dev_grant = self.manager.active_grant(GRANT_TYPE_SELF_DEV, self._run_id) if has_durable else None

        # --- Grant A UI state ---
        self._set_checkbox_silent(self.lab_full_checkbox, lab_grant is not None)
        can_enable_lab = (
            run_active
            and self._lab_guest_identity is not None
            and bool(self._target_sha256)
        )
        self.lab_full_checkbox.setEnabled((lab_grant is not None) or can_enable_lab)
        self.lab_revoke_button.setEnabled(lab_grant is not None)
        t_st = self._trusted_lab_status()
        is_trusted_lab = bool(t_st.get('trusted'))
        self.lab_revoke_trust_button.setVisible(is_trusted_lab)
        self.lab_revoke_trust_button.setEnabled(is_trusted_lab)
        has_lab = self._lab_selection is not None
        iso_editable = has_lab and (lab_grant is None)
        self.lab_verifier_pubkey_edit.setEnabled(iso_editable)
        self.lab_verifier_pubkey_browse.setEnabled(iso_editable)
        self.lab_verifier_pubkey_pin_edit.setEnabled(iso_editable)
        self.lab_isolation_receipt_edit.setEnabled(iso_editable)
        self.lab_isolation_receipt_browse.setEnabled(iso_editable)
        self.lab_perimeter_id_edit.setEnabled(iso_editable)
        self.lab_mgmt_cidr_edit.setEnabled(iso_editable)
        self.lab_isolation_load_button.setEnabled(iso_editable)
        self.lab_isolation_clear_button.setEnabled(
            has_lab and (self._lab_isolation_state is not None or self._lab_isolation_last_error is not None)
        )

        if isinstance(self._lab_isolation_state, dict) and self._lab_isolation_state.get('verified'):
            st = self._lab_isolation_state
            if st['attestation_classification'] == ATTESTATION_CLASS_LIVE:
                cls_label = 'CANLI BAĞIMSIZ ÖLÇÜM (LIVE · live_network_probe_performed=True, fixture=False)'
            else:
                cls_label = 'YALNIZ TEST FİXTURE (CANLI ÖLÇÜM DEĞİL · fixture_attestation=True)'
            extra_notes = []
            if lab_grant is not None:
                extra_notes.append('Aktif LAB yetkisi varken makbuz yenilemek için önce yetkiyi iptal edip yeniden onaylayın.')
            if isinstance(self._lab_isolation_last_error, dict):
                extra_notes.append(
                    f"Son aday reddi [{self._lab_isolation_last_error.get('code')}] — önceki doğrulanmış makbuz korundu."
                )
            note_suffix = ('\n' + ' '.join(extra_notes)) if extra_notes else ''
            self.lab_isolation_status_label.setText(
                f"MAKBUZ DURUMU: DOĞRULANDI · {cls_label}\n"
                f"Doğrulayıcı: {st['verifier_id']} · Anahtar pini: {st['public_key_sha256'][:16]}… · "
                f"Makbuz: {st['receipt_sha256'][:16]}…\n"
                f"Sınır: {st['boundary_kind']} · Çevre: {st['network_perimeter_id']} · "
                f"Proxmox CIDR: {st['proxmox_mgmt_cidr']} · Bitiş (UNIX): {st['expires_utc']}{note_suffix}"
            )
        elif isinstance(self._lab_isolation_last_error, dict):
            self.lab_isolation_status_label.setText(
                f"MAKBUZ DURUMU: REDDEDİLDİ [{self._lab_isolation_last_error.get('code')}] — "
                f"{self._lab_isolation_last_error.get('message')}"
            )
        elif not has_lab:
            self.lab_isolation_status_label.setText(
                'MAKBUZ DURUMU: YÜKLÜ DEĞİL (önce doğrulanmış bir LAB VM seçin; makbuz yüklemek yetkiyi otomatik açmaz).'
            )
        else:
            self.lab_isolation_status_label.setText(
                'MAKBUZ DURUMU: YÜKLÜ DEĞİL — komut/dosya-yazma/silme/paket/OS-yapılandırma mutasyonları fail-closed engelli.'
            )

        if lab_grant is not None:
            gi = lab_grant['guest_identity']
            is_policy_grant = lab_grant.get('authorization_source') == TRUSTED_LAB_POLICY_MODE
            if is_policy_grant:
                net_tag = (
                    f"mod=KALICI_GÜVENİLEN_LAB (trust={str(lab_grant.get('trusted_lab_policy_id', ''))[:10]}… · "
                    'tüm roller + Yardımcı Mühendis · görev başına onay yok · rollback_guaranteed=False)'
                )
            elif gi.get('lab_authority_mode') == LAB_AUTHORITY_MODE_DISPOSABLE_FULL:
                net_tag = 'mod=TEK_KULLANIMLIK_LAB_TAM_YETKİ (harici makbuz gerekmez · rollback_guaranteed=False)'
            else:
                att = gi.get('network_isolation_attestation') if isinstance(gi.get('network_isolation_attestation'), dict) else {}
                if gi.get('guest_network_isolation_verified'):
                    net_tag = (
                        'ağ_izolasyonu=CANLI_BAĞIMSIZ_ÖLÇÜM'
                        if (att.get('live_network_probe_performed') and not att.get('fixture_attestation'))
                        else 'ağ_izolasyonu=YALNIZ_TEST_FİXTURE'
                    )
                else:
                    net_tag = 'ağ_izolasyonu=DOĞRULANMADI (komut/mutasyon fail-closed)'
            self.lab_scope_label.setText(
                f"DURUM: ETKİN (epoch={lab_grant['approval_epoch']} · fence={lab_grant['run_lifecycle_fence']} · bitiş={lab_grant['expires_utc']})\n"
                f"Bağlı konuk: LAB {gi['lab_id'][:12]}… · Worker {gi['worker_id'][:12]}… · "
                f"Makine {gi['machine_id'][:12]}… ({gi['guest_os_family']} · {gi['transport_kind']} · {net_tag})\n"
                f"Kimlik pini: {gi['guest_identity_sha256'][:18]}… · Kapsam: yalnız bu konuk içi (Proxmox/Kubuntu host/VM114/VM116 YASAK)."
            )
        elif not has_durable:
            self.lab_scope_label.setText(
                'DURUM: KAPALI (devre dışı — önce gerçek bir kalıcı görev/RUN başlatın; taslak görevde yetki verilmez). '
                'Yerel Kubuntu makinesi veya Proxmox hipervizörü yetkilendirilemez.'
            )
        elif not run_active:
            self.lab_scope_label.setText(
                f'DURUM: KAPALI (görev etkin değil: {self._run_state}; canlı yetki verilmez/devralınmaz).'
            )
        elif self._lab_selection is None:
            self.lab_scope_label.setText(
                'DURUM: KAPALI (devre dışı — önce bir hedef dosya ve doğrulanmış tek bir LAB VM seçin). '
                'Yerel Kubuntu makinesi veya Proxmox hipervizörü yetkilendirilemez.'
            )
        elif self._lab_transport_support and not self._lab_transport_support.get('supported'):
            self.lab_scope_label.setText(
                f"DURUM: ENGELLİ ({self._lab_transport_support.get('status')}) — "
                f"{self._lab_transport_support.get('reason')}"
            )
        elif not self._target_sha256:
            self.lab_scope_label.setText(
                'DURUM: KAPALI (hedef dosya seçildiğinde seçili konuk VM için operatör onayıyla etkinleştirilebilir).'
            )
        else:
            gi = self._lab_guest_identity
            if gi.get('lab_authority_mode') == LAB_AUTHORITY_MODE_DISPOSABLE_FULL:
                net_note = 'mod=TEK_KULLANIMLIK_LAB_TAM_YETKİ (harici doğrulayıcı/makbuz gerekmez · Proxmox/host ayrımı altyapıya dayanır)'
            else:
                att = gi.get('network_isolation_attestation') if isinstance(gi.get('network_isolation_attestation'), dict) else {}
                if gi.get('guest_network_isolation_verified'):
                    net_note = (
                        'ağ_izolasyonu=CANLI_BAĞIMSIZ_ÖLÇÜM'
                        if (att.get('live_network_probe_performed') and not att.get('fixture_attestation'))
                        else 'ağ_izolasyonu=YALNIZ_TEST_FİXTURE'
                    )
                else:
                    net_note = 'ağ_izolasyonu=DOĞRULANMADI (komut/mutasyon fail-closed engelli)'
            self.lab_scope_label.setText(
                f"DURUM: KAPALI (varsayılan) · Hazır konuk: LAB {gi['lab_id'][:12]}… · "
                f"Worker {gi['worker_id'][:12]}… · Makine {gi['machine_id'][:12]}… ({gi['guest_os_family']} · {gi['transport_kind']} · {net_note}).\n"
                'Açmak için onay kutusunu işaretleyip operatör bildirimini onaylayın.'
            )

        # --- Grant B UI state ---
        self._set_checkbox_silent(self.self_dev_checkbox, dev_grant is not None)
        ws_raw = self.self_dev_workspace_edit.text().strip()
        ws_valid = False
        ws_err = ''
        if ws_raw:
            try:
                ws_kind = 'isolated_git_worktree' if (Path(ws_raw) / '.git').is_file() else 'isolated_dev_copy'
                validate_isolated_dev_workspace(
                    ws_raw, workspace_kind=ws_kind, protected_main_roots=self.protected_main_roots,
                )
                ws_valid = True
            except Exception as exc:
                ws_err = str(exc)
        can_enable_dev = (run_active and ws_valid and bool(self._target_sha256))
        self.self_dev_checkbox.setEnabled((dev_grant is not None) or can_enable_dev)
        self.self_dev_revoke_button.setEnabled(dev_grant is not None)
        self.self_dev_workspace_edit.setEnabled(dev_grant is None and (not has_durable or run_active))
        self.self_dev_workspace_browse.setEnabled(dev_grant is None and (not has_durable or run_active))

        sb_tag = (
            f"OS Sandbox: TAM ({self._sandbox_status.get('version', 'bwrap')})"
            if self._sandbox_status.get('available') else
            f"OS Sandbox: YOK — SINIRLI/KOMUT ENGELLİ ({self._sandbox_status.get('reason', '')})"
        )
        if dev_grant is not None:
            ws_p = dev_grant['isolated_workspace']
            self.self_dev_scope_label.setText(
                f"DURUM: ETKİN (epoch={dev_grant['approval_epoch']} · fence={dev_grant['run_lifecycle_fence']} · mod={dev_grant['enforcement_mode']} · terfi=KAPALI)\n"
                f"İzole alan: {ws_p['workspace_root']} ({ws_p['workspace_kind']}) · {sb_tag}\n"
                'Ana main, kararlı REHKC 0.4.0, arşivler, ~/.codex ve otomatik merge/install/commit/push YASAKTIR.'
            )
        elif ws_err:
            self.self_dev_scope_label.setText(f"DURUM: ENGELLİ — {ws_err}\n{sb_tag}")
        elif not has_durable:
            self.self_dev_scope_label.setText(
                f"DURUM: KAPALI (devre dışı — önce gerçek bir kalıcı görev/RUN başlatın). {sb_tag}\n"
                'Not: Yetki kapalıyken mevcut Stage 6A sınırlı scratch kod düzenleme (scoped_code_edit) korunur.'
            )
        elif not run_active:
            self.self_dev_scope_label.setText(
                f"DURUM: KAPALI (görev etkin değil: {self._run_state}; canlı yetki devralınmaz). {sb_tag}"
            )
        elif not ws_raw:
            self.self_dev_scope_label.setText(
                f"DURUM: KAPALI (devre dışı — onaylı izole worktree/kopya dizini seçilmedi). {sb_tag}\n"
                'Not: Yetki kapalıyken mevcut Stage 6A sınırlı scratch kod düzenleme (scoped_code_edit) korunur.'
            )
        elif not self._target_sha256:
            self.self_dev_scope_label.setText(
                f'DURUM: KAPALI (hedef dosya seçildiğinde onaylı izole alan için etkinleştirilebilir). {sb_tag}'
            )
        else:
            self.self_dev_scope_label.setText(
                f'DURUM: KAPALI (varsayılan) · İzole alan doğrulandı: {ws_raw} · {sb_tag}\n'
                'Terfi/merge/kurulum ayrı açık operatör onayı gerektirir.'
            )

        # --- Yardımcı Mühendis dev request banner ---
        req = self._pending_dev_request
        if isinstance(req, dict) and req.get('status', 'pending_operator') == 'pending_operator':
            files_s = ', '.join(req.get('proposed_files') or ())
            self.dev_request_label.setText(
                f"Yardımcı Mühendis geliştirme ihtiyacı bildirdi (KENDİ ONAYLAYAMAZ — operatör kararı gerekli):\n"
                f"Öneri: {req.get('proposed_feature_or_fix', '')}\n"
                f"Gerekçe: {req.get('reason', '')}\n"
                f"Hedeflenen izole alan: {req.get('intended_workspace', '')} · Dosyalar: {files_s}"
            )
            self.dev_request_container.setVisible(True)
        else:
            self.dev_request_container.setVisible(False)

        self.grantsChanged.emit()
