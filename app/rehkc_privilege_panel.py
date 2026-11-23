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

from rea_privilege_grants import (
    ACTIVE_RUN_STATES,
    GRANT_TYPE_LAB_FULL,
    GRANT_TYPE_SELF_DEV,
    GRANT_UI_TITLES,
    INACTIVE_RUN_STATES,
    PrivilegeDenied,
    PrivilegeGrantManager,
    assess_lab_transport_support,
    durable_privilege_audit_path,
    guest_identity_from_lab_selection,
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
                 protected_main_roots=(), confirm_callback=None):
        super().__init__('Görev İçi Ayrı Yetki İzinleri (Varsayılan KAPALI · Birbirinden Bağımsız)', parent)
        self.audit_db_path = durable_privilege_audit_path(audit_db_path) if audit_db_path is not None else None
        self.manager = PrivilegeGrantManager(self.audit_db_path) if self.audit_db_path is not None else None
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
        self._lab_require_live_probe = True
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
        lab_row.addWidget(self.lab_full_checkbox, 1)
        lab_row.addWidget(self.lab_revoke_button)
        lab_lay.addLayout(lab_row)
        self.lab_scope_label = QLabel()
        self.lab_scope_label.setObjectName('lab_full_scope_label')
        self.lab_scope_label.setWordWrap(True)
        self.lab_scope_label.setTextFormat(Qt.PlainText)
        lab_lay.addWidget(self.lab_scope_label)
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
        self.audit_db_path = resolved
        self.manager = PrivilegeGrantManager(self.audit_db_path)
        return self.manager

    def close_resources(self):
        """Close SQLite handles cleanly WITHOUT deleting durable `<job_dir>/privilege-audit.sqlite`."""
        if self.manager is not None:
            try:
                if self._run_id:
                    self.manager.revoke_all_for_run(self._run_id, reason='gui_closed', actor='system')
                self.manager.close()
            except Exception:
                pass
            self.manager = None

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
        self._refresh_ui()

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

    def set_lab_context(self, selection, *, guest_os=None, hypervisor=None, transport_kind=None,
                        ssh_host_key_sha256=None, worker_authenticated=True,
                        guest_network_isolation_verified=None, network_isolation_attestation=None,
                        network_isolation_receipt=None, trusted_verifier_public_key_pem=None,
                        trusted_verifier_public_key_path=None, expected_network_perimeter_id=None,
                        require_live_probe: bool = True):
        """Update selected LAB context; changing/clearing LAB immediately revokes active LAB grant ONLY."""
        old_gid = self._lab_guest_identity.get('guest_identity_sha256') if isinstance(self._lab_guest_identity, dict) else None
        self._lab_selection = copy.deepcopy(selection) if isinstance(selection, dict) else None
        self._lab_guest_os = copy.deepcopy(guest_os) if isinstance(guest_os, dict) else None
        self._lab_hypervisor = copy.deepcopy(hypervisor) if isinstance(hypervisor, dict) else None
        self._lab_guest_identity = None
        self._lab_transport_support = None
        self._lab_require_live_probe = bool(require_live_probe)

        if self._lab_selection is not None:
            tk = transport_kind or 'worker_hmac_rpc'
            sup = assess_lab_transport_support(
                tk,
                worker_authenticated=worker_authenticated,
                host_key_pinned=(ssh_host_key_sha256 is not None) if tk.startswith('pinned_ssh') else True,
            )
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
                        require_live_probe=self._lab_require_live_probe,
                        proxmox_vm_hint=self._lab_hypervisor,
                    )
                except PrivilegeDenied as exc:
                    self._lab_transport_support = {
                        'supported': False,
                        'status': 'blocked_unsupported_transport',
                        'reason': str(exc),
                    }
        new_gid = self._lab_guest_identity.get('guest_identity_sha256') if isinstance(self._lab_guest_identity, dict) else None
        if old_gid != new_gid and self.manager is not None and self._run_id:
            active_lab = self.manager.active_grant(GRANT_TYPE_LAB_FULL, self._run_id)
            if active_lab is not None:
                self.manager.revoke_grant(active_lab['grant_id'], reason='selected_lab_changed_or_cleared', actor='system')
                self._notify_lab_revoke_hooks(active_lab['grant_id'], active_lab['approval_epoch'] + 1)
                self.audit_status_label.setText(
                    "Seçili LAB değiştiği/temizlendiği için aktif 'Seçili LAB'da Tam Yetki' otomatik iptal edildi "
                    "(AnkaRe Geliştirme Yetkisi etkilenmedi)."
                )
        self._refresh_ui()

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
        self._job_dir = None
        self._state_path = None
        self._run_id = None
        self._target_sha256 = None
        self._run_state = 'unstarted'
        self._run_fence = 1
        self._pending_dev_request = None
        self._historical_audit_events = []
        self._programmatic = True
        try:
            self.lab_full_checkbox.setChecked(False)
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
        net_iso = bool(gi.get('guest_network_isolation_verified'))
        net_line = (
            'Ağ / Proxmox İzolasyonu: BAĞIMSIZ DOĞRULANDI (komut/paket çalıştırma etkinleştirilebilir)'
            if net_iso else
            'Ağ / Proxmox İzolasyonu: DOĞRULANMADI — rastgele konuk komutu ve ağlı paket kurulumu FAIL-CLOSED ENGELLİ kalır'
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
        res = self._run_confirm_modal(
            GRANT_TYPE_LAB_FULL,
            title="Seçili LAB'da Tam Yetki — Operatör Onayı",
            summary_lines=summary,
            consent_text='Yukarıdaki değişmez konuk VM kimliğini, ağ izolasyonu sınırını ve Proxmox/host dışlamalarını onaylıyorum.',
            default_reason='Secili LAB VM icinde goreve ozel tam mudahale onayi',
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
        matrix['ankare_self_development']['blocked_reason'] = dev_blocked
        matrix['os_sandbox'] = copy.deepcopy(self._sandbox_status)
        matrix['durable_audit_db_path'] = str(self.audit_db_path) if self.audit_db_path is not None else None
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
        if lab_grant is not None:
            gi = lab_grant['guest_identity']
            net_tag = (
                'ağ_izolasyonu=DOĞRULANDI'
                if gi.get('guest_network_isolation_verified') else
                'ağ_izolasyonu=DOĞRULANMADI (komut/paket fail-closed)'
            )
            self.lab_scope_label.setText(
                f"DURUM: ETKİN (epoch={lab_grant['approval_epoch']} · fence={lab_grant['run_lifecycle_fence']} · bitiş={lab_grant['expires_utc']})\n"
                f"Bağlı konuk: LAB {gi['lab_id'][:12]}… · Worker {gi['worker_id'][:12]}… · "
                f"Makine {gi['machine_id'][:12]}… ({gi['guest_os_family']} · {gi['transport_kind']} · {net_tag})\n"
                f"Kimlik pini: {gi['guest_identity_sha256'][:18]}… · Kapsam: yalnız bu konuk içi (Proxmox/Kubuntu host/diğer VM YASAK)."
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
            net_note = (
                'ağ_izolasyonu=DOĞRULANDI'
                if gi.get('guest_network_isolation_verified') else
                'ağ_izolasyonu=DOĞRULANMADI (komut/paket fail-closed engelli)'
            )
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
