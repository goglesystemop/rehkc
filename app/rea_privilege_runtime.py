"""Production runtime bridge wiring Stage 6C GUI privilege grants to real durable runs & executors.

Authoritative invariants:
- NEVER uses draft-run tokens or fake `run_state='active'`; always reads real `(run_id, target_sha256,
  state, fence)` directly from `<job_dir>/state.sqlite`.
- Wires `PrivilegeGrantsPanel` active grants directly to:
    * `LabClient.execute_guest_privileged` + `LabClient.revoke_guest_privilege` (Worker HMAC RPC)
    * `LabInterventionTools.from_selected_lab(..., privilege_manager=..., privilege_grant_id=..., guest_identity=...)`
    * `SelfDevExecutor` (`write_file`, `read_file`, `delete_file`, `run_sandboxed_command` via `bubblewrap`,
      and `attempt_promotion` with separate explicit promotion approval)
    * Yardımcı Mühendis `submit_engineer_dev_request` -> durable `0o600` `<job_dir>/privilege-audit.sqlite`
- Live grants NEVER survive process restart, reopen, or resume; historical audit ALWAYS persists
  in `<job_dir>/privilege-audit.sqlite` (mode `0o600`, secret/content redacted).
"""
import copy
import json
import os
from pathlib import Path
import sqlite3
from types import SimpleNamespace
import uuid

from rea_privilege_grants import (
    ACTIVE_RUN_STATES,
    GRANT_TYPE_LAB_FULL,
    GRANT_TYPE_SELF_DEV,
    PrivilegeDenied,
    TRUSTED_LAB_POLICY_MODE,
    durable_privilege_audit_path,
)
from rea_self_dev_executor import SelfDevExecutor


def read_authoritative_run_context(state_path, expected_run_id=None) -> dict:
    """Read authoritative durable run identity, real state, and real lifecycle fence from `state.sqlite`."""
    if state_path is None or not str(state_path).strip():
        raise PrivilegeDenied('no_durable_run', 'Kalıcı görev veritabanı (state.sqlite) bağlı değil')
    p = Path(state_path)
    if p.is_symlink():
        raise PrivilegeDenied('symlink_escape', f'Symlink state.sqlite reddedildi: {p}')
    if not p.exists():
        raise PrivilegeDenied('no_durable_run', f'Kalıcı görev veritabanı bulunamadı: {p}')

    from rehkc_goal_state import _reader
    try:
        with _reader(p) as db:
            if expected_run_id:
                row = db.execute(
                    'SELECT id, target, state, fence, document FROM durable_runs WHERE id=?',
                    (expected_run_id,),
                ).fetchone()
            else:
                row = db.execute(
                    'SELECT id, target, state, fence, document FROM durable_runs ORDER BY rowid DESC LIMIT 1',
                ).fetchone()
    except (sqlite3.Error, OSError, ValueError) as exc:
        raise PrivilegeDenied('durable_run_unreadable', f'Kalıcı görev durumu okunamadı: {exc}') from exc

    if row is None:
        raise PrivilegeDenied('no_durable_run', 'state.sqlite içinde eşleşen kalıcı RUN kaydı bulunamadı')
    doc = json.loads(row['document'])
    cfg = (doc.get('configuration') or {}).get('configuration') or {}
    real_fence = int(row['fence']) if row['fence'] is not None else 0
    return {
        'run_id': row['id'],
        'target_sha256': row['target'],
        'target_path': doc.get('path'),
        'run_state': row['state'],
        'raw_fence': real_fence,
        'run_lifecycle_fence': max(1, real_fence),
        'job_dir': str(p.parent.resolve()),
        'state_path': str(p.resolve()),
        'audit_db_path': str(durable_privilege_audit_path(p)),
        'lab_selection': copy.deepcopy(cfg.get('lab_selection')) if isinstance(cfg.get('lab_selection'), dict) else None,
        'lab_guest_os': copy.deepcopy(cfg.get('lab_guest_os')) if isinstance(cfg.get('lab_guest_os'), dict) else None,
    }


class RunPrivilegeBridge:
    """Authoritative production bridge between `PrivilegeGrantsPanel` and real LAB / Self-Dev execution."""

    def __init__(self, panel, *, protected_main_roots=(), sandbox_probe_override=None, trust_store=None):
        self.panel = panel
        self.protected_main_roots = tuple(protected_main_roots or ())
        self._sandbox_probe_override = sandbox_probe_override
        self._attached_lab_client = None
        self._self_dev_executor = None
        self._self_dev_executor_mgr_id = None
        if trust_store is not None and hasattr(panel, 'set_trusted_lab_store'):
            panel.set_trusted_lab_store(trust_store)
        if hasattr(panel, 'register_lab_revoke_hook'):
            panel.register_lab_revoke_hook(self._on_lab_grant_revoked)

    def revoke_trusted_lab_policy(self, *, reason: str = 'operator_revoked') -> dict:
        """Revoke persistent trust for the currently selected LAB AND immediately revoke any active run grant."""
        if hasattr(self.panel, 'revoke_trusted_lab_policy'):
            return self.panel.revoke_trusted_lab_policy(reason=reason)
        return {'revoked': False, 'reason': 'panel_unsupported'}

    def attach_lab_client(self, lab_client):
        """Attach an active authenticated `LabClient` / `LabTools` session for this durable run."""
        self._attached_lab_client = lab_client
        if hasattr(self.panel, 'set_attached_lab_client'):
            self.panel.set_attached_lab_client(lab_client)
        elif hasattr(self.panel, 'set_attached_worker_trust_pins'):
            caps = getattr(lab_client, 'capabilities', None) if lab_client is not None else None
            gp = caps.get('guest_privilege') if isinstance(caps, dict) and isinstance(caps.get('guest_privilege'), dict) else None
            self.panel.set_attached_worker_trust_pins(gp)
        return lab_client

    def detach_lab_client(self):
        self._attached_lab_client = None
        if hasattr(self.panel, 'set_attached_lab_client'):
            self.panel.set_attached_lab_client(None)
        elif hasattr(self.panel, 'set_attached_worker_trust_pins'):
            self.panel.set_attached_worker_trust_pins(None)

    def _on_lab_grant_revoked(self, grant_id: str, min_epoch: int):
        client = self._attached_lab_client
        if client is not None and hasattr(client, 'revoke_guest_privilege'):
            try:
                res = client.revoke_guest_privilege(grant_id, min_epoch=min_epoch)
                if isinstance(res, dict):
                    res.setdefault('remote_confirmed', bool(res.get('revoked')))
                    res.setdefault('worker_reachable', bool(res.get('revoked')))
                return res
            except Exception as exc:
                return {
                    'revoked': False,
                    'remote_confirmed': False,
                    'worker_reachable': False,
                    'rollback_guaranteed': False,
                    'cancellation_semantics': 'local_only_worker_not_confirmed',
                    'error': str(exc)[:200],
                }
        return {
            'revoked': False,
            'remote_confirmed': False,
            'worker_reachable': False,
            'rollback_guaranteed': False,
            'cancellation_semantics': 'local_only_worker_not_confirmed',
            'reason': 'no_attached_lab_client',
        }

    def _require_bound_manager(self):
        mgr = getattr(self.panel, 'manager', None)
        if mgr is None:
            raise PrivilegeDenied(
                'no_durable_run',
                'Aktif kalıcı görev (RUN) ve kalıcı yetki denetim deposu bağlı değil',
            )
        return mgr

    def _require_authoritative_run(self):
        state_path = getattr(self.panel, '_state_path', None)
        run_id = getattr(self.panel, '_run_id', None)
        if not state_path or not run_id:
            raise PrivilegeDenied(
                'no_durable_run',
                'Gerçek bir kalıcı RUN başlatılmadan yetkili işlem yürütülemez (taslak görev izinli değildir)',
            )
        ctx = read_authoritative_run_context(state_path, expected_run_id=run_id)
        if ctx['run_state'] not in ACTIVE_RUN_STATES:
            mgr = getattr(self.panel, 'manager', None)
            if mgr is not None:
                mgr.invalidate_on_run_lifecycle_change(run_id, ctx['run_state'])
            raise PrivilegeDenied(
                'run_not_active',
                f"Kalıcı RUN etkin durumda değil ({ctx['run_state']}); yetkili işlem reddedildi",
            )
        return ctx

    def _get_self_dev_executor(self) -> SelfDevExecutor:
        mgr = self._require_bound_manager()
        if self._self_dev_executor is None or self._self_dev_executor_mgr_id != id(mgr):
            self._self_dev_executor = SelfDevExecutor(
                mgr,
                sandbox_probe_override=(
                    self._sandbox_probe_override
                    if self._sandbox_probe_override is not None
                    else getattr(self.panel, '_sandbox_probe_override', None)
                ),
                protected_main_roots=tuple(self.protected_main_roots) + tuple(
                    getattr(self.panel, 'protected_main_roots', ()) or ()
                ),
            )
            self._self_dev_executor_mgr_id = id(mgr)
        return self._self_dev_executor

    def execute_lab_guest_action(
        self,
        operation: str,
        parameters: dict,
        *,
        lab_client=None,
        task_id: str | None = None,
        coordinator=None,
        role: str = 'operator',
    ) -> dict:
        """Execute a real Worker-enforced `lab.guest.*` operation using the GUI panel's active LAB grant."""
        run_ctx = self._require_authoritative_run()
        mgr = self._require_bound_manager()
        active = mgr.active_grant(GRANT_TYPE_LAB_FULL, run_ctx['run_id'])
        if active is None:
            raise PrivilegeDenied(
                'default_off',
                "Seçili LAB'da Tam Yetki kapalı (varsayılan KAPALI; GUI operatör onayı gerekli)",
            )
        client = lab_client if lab_client is not None else self._attached_lab_client
        if client is None or not hasattr(client, 'execute_guest_privileged'):
            raise PrivilegeDenied(
                'unsupported_transport',
                'Bağlı kimliği doğrulanmış LAB Worker istemcisi (LabClient) yok',
            )
        guest_identity = getattr(self.panel, '_lab_guest_identity', None)
        if not isinstance(guest_identity, dict):
            raise PrivilegeDenied('no_selected_lab', 'Doğrulanmış konuk kimliği bağlı değil')
        if coordinator is not None:
            fence = coordinator.fence
            master = coordinator.master
        else:
            fence = run_ctx['run_lifecycle_fence']
            master = SimpleNamespace(
                run_id=run_ctx['run_id'],
                digest=run_ctx['target_sha256'],
                coordinator=SimpleNamespace(owner={'pid': os.getpid()}, fence=fence),
                check=lambda: None,
            )
        eff_task = task_id or f"guest-priv/{operation.removeprefix('lab.guest.')}/{uuid.uuid4().hex[:10]}"
        exec_ctx = SimpleNamespace(
            master=master,
            agent=role,
            operation_identity={
                'run': run_ctx['run_id'],
                'task': eff_task,
                'machine': guest_identity['machine_id'],
            },
        )
        return client.execute_guest_privileged(
            exec_ctx,
            operation,
            dict(parameters or {}),
            grant_manager=mgr,
            grant_id=active['grant_id'],
            guest_identity=guest_identity,
            run_lifecycle_fence=fence,
            run_state=run_ctx['run_state'],
            role=role,
        )

    def build_lab_intervention_tools(self, enrollment_path, binding, base_tools=None, **kwargs):
        """Construct `LabInterventionTools` wired directly to the GUI panel's active `lab_full_authority` grant."""
        from rea_lab_tools import LabInterventionTools

        run_ctx = self._require_authoritative_run()
        mgr = self._require_bound_manager()
        active = mgr.active_grant(GRANT_TYPE_LAB_FULL, run_ctx['run_id'])
        if active is None:
            raise PrivilegeDenied(
                'default_off',
                "Seçili LAB'da Tam Yetki kapalı; LabInterventionTools yetkili yürütme açılamaz",
            )
        guest_identity = getattr(self.panel, '_lab_guest_identity', None)
        return LabInterventionTools.from_selected_lab(
            enrollment_path,
            binding,
            base_tools=base_tools,
            privilege_manager=mgr,
            privilege_grant_id=active['grant_id'],
            guest_identity=guest_identity,
            **kwargs,
        )

    def submit_engineer_dev_request(
        self,
        *,
        proposed_feature_or_fix: str,
        reason: str,
        intended_workspace: str,
        proposed_files,
        scope_summary: str,
        requested_by: str = 'assistant-engineer',
    ) -> dict:
        """Record a Yardımcı Mühendis development need in the durable run audit store & show GUI banner (NEVER self-approves)."""
        run_ctx = self._require_authoritative_run()
        mgr = self._require_bound_manager()
        req = mgr.record_engineer_dev_request(
            run_id=run_ctx['run_id'],
            target_sha256=run_ctx['target_sha256'],
            proposed_feature_or_fix=proposed_feature_or_fix,
            reason=reason,
            intended_workspace=intended_workspace,
            proposed_files=proposed_files,
            scope_summary=scope_summary,
            requested_by=requested_by,
        )
        self.panel.present_engineer_dev_request(req)
        return req

    def inspect_active_grants_for_coordinator(self, coordinator) -> dict:
        """Read-only fail-closed snapshot of active GUI grants matching this exact RunCoordinator.

        Never enables any grant on its own; returns all False if the bound run, target,
        lifecycle state, or fence does not match `coordinator`.
        """
        empty = {
            'lab_grant_active': False,
            'lab_grant_id': None,
            'lab_approval_epoch': 0,
            'lab_guest_identity_sha256': None,
            'lab_guest_network_isolation_verified': False,
            'lab_network_isolation_receipt_sha256': '',
            'self_dev_grant_active': False,
            'self_dev_grant_id': None,
            'self_dev_approval_epoch': 0,
            'self_dev_workspace_sha256': None,
            'self_dev_workspace_root': None,
            'self_dev_os_sandbox_available': False,
        }
        try:
            run_ctx = self._require_authoritative_run()
            mgr = self._require_bound_manager()
        except PrivilegeDenied:
            return empty
        if (run_ctx['run_id'] != getattr(coordinator, 'run_id', None)
                or run_ctx['target_sha256'] != getattr(getattr(coordinator, 'master', None), 'digest', None)):
            return empty
        fence = getattr(coordinator, 'fence', None)
        out = dict(empty)

        lab_g = mgr.active_grant(GRANT_TYPE_LAB_FULL, run_ctx['run_id'])
        guest_identity = getattr(self.panel, '_lab_guest_identity', None)
        if lab_g is not None and isinstance(guest_identity, dict):
            try:
                verified_lab = mgr.verify_lab_full_grant(
                    lab_g['grant_id'],
                    run_id=coordinator.run_id,
                    target_sha256=coordinator.master.digest,
                    guest_identity=guest_identity,
                    run_lifecycle_fence=fence,
                    run_state=run_ctx['run_state'],
                    action_summary={'phase': 'engineer_invoke_inspect'},
                )
                pg = verified_lab['guest_identity']
                out['lab_grant_active'] = True
                out['lab_grant_id'] = verified_lab['grant_id']
                out['lab_approval_epoch'] = verified_lab['approval_epoch']
                out['lab_guest_identity_sha256'] = pg['guest_identity_sha256']
                out['lab_authority_mode'] = pg.get('lab_authority_mode', 'advanced_attested_lab')
                out['lab_guest_network_isolation_verified'] = bool(pg.get('guest_network_isolation_verified'))
                out['lab_network_isolation_receipt_sha256'] = str(pg.get('network_isolation_receipt_sha256') or '')
                out['lab_trusted_policy_active'] = bool(
                    verified_lab.get('authorization_source') == TRUSTED_LAB_POLICY_MODE
                    and verified_lab.get('trusted_lab_policy_id')
                )
                out['lab_trusted_policy_id'] = verified_lab.get('trusted_lab_policy_id')
                out['lab_require_per_action_confirmation'] = bool(
                    verified_lab.get('require_per_action_confirmation', True)
                )
                out['lab_allowed_roles'] = list(verified_lab.get('allowed_roles') or ())
            except PrivilegeDenied:
                pass

        sd_g = mgr.active_grant(GRANT_TYPE_SELF_DEV, run_ctx['run_id'])
        if sd_g is not None and isinstance(sd_g.get('isolated_workspace'), dict):
            try:
                verified_sd = mgr.verify_self_dev_grant(
                    sd_g['grant_id'],
                    run_id=coordinator.run_id,
                    target_sha256=coordinator.master.digest,
                    workspace_root=sd_g['isolated_workspace']['workspace_root'],
                    run_lifecycle_fence=fence,
                    run_state=run_ctx['run_state'],
                    require_os_sandbox=False,
                    action_summary={'phase': 'engineer_invoke_inspect'},
                )
                out['self_dev_grant_active'] = True
                out['self_dev_grant_id'] = verified_sd['grant_id']
                out['self_dev_approval_epoch'] = verified_sd['approval_epoch']
                out['self_dev_workspace_sha256'] = verified_sd['isolated_workspace']['workspace_sha256']
                out['self_dev_workspace_root'] = verified_sd['isolated_workspace']['workspace_root']
                out['self_dev_os_sandbox_available'] = bool(verified_sd.get('os_sandbox_available'))
            except PrivilegeDenied:
                pass

        return out

    def verify_active_grant_for_engineer(
        self,
        coordinator,
        *,
        required_grant_type: str,
        operation: str,
        action: dict,
    ) -> dict:
        """Fail-closed authoritative grant check for a Yardımcı Mühendis privileged action."""
        run_ctx = self._require_authoritative_run()
        mgr = self._require_bound_manager()
        if run_ctx['run_id'] != coordinator.run_id:
            raise PrivilegeDenied(
                'run_id_mismatch',
                'Yetki köprüsü farklı bir RUN_ID üzerine bağlı; Yardımcı Mühendis işlemi reddedildi',
            )
        if run_ctx['target_sha256'] != coordinator.master.digest:
            raise PrivilegeDenied(
                'target_sha256_mismatch',
                'Yetki köprüsü farklı bir hedef SHA-256 üzerine bağlı; Yardımcı Mühendis işlemi reddedildi',
            )
        fence = coordinator.fence
        summary = {'phase': 'engineer_admit', 'operation': operation}
        if required_grant_type == GRANT_TYPE_LAB_FULL:
            active = mgr.active_grant(GRANT_TYPE_LAB_FULL, coordinator.run_id)
            if active is None:
                # Explicitly deny through manager so audit trail records the denial.
                mgr.verify_lab_full_grant(
                    None,
                    run_id=coordinator.run_id,
                    target_sha256=coordinator.master.digest,
                    guest_identity=getattr(self.panel, '_lab_guest_identity', None),
                    run_lifecycle_fence=fence,
                    run_state=run_ctx['run_state'],
                    action_summary=summary,
                )
            guest_identity = getattr(self.panel, '_lab_guest_identity', None)
            verified = mgr.verify_lab_full_grant(
                active['grant_id'],
                run_id=coordinator.run_id,
                target_sha256=coordinator.master.digest,
                guest_identity=guest_identity,
                run_lifecycle_fence=fence,
                run_state=run_ctx['run_state'],
                action_summary=summary,
            )
            # If this active grant was minted from a per-LAB persistent trust policy, re-verify the
            # 0o600 trust record live so revoking trust immediately blocks Engineer dispatch too.
            if verified.get('authorization_source') == TRUSTED_LAB_POLICY_MODE:
                trust_store = getattr(self.panel, 'trust_store', None)
                sel = getattr(self.panel, '_lab_selection', None)
                client = self._attached_lab_client
                live_caps = getattr(client, 'capabilities', None) if client is not None else None
                if live_caps is None and isinstance(sel, dict):
                    nb = sel.get('binding') if 'binding' in sel else sel
                    nw = nb.get('worker') if isinstance(nb, dict) else None
                    if isinstance(nw, dict):
                        live_caps = {**nw, 'inventory': {'os': nw.get('os', '')}}
                if trust_store is not None and isinstance(live_caps, dict):
                    try:
                        trust_store.verify_for_live_worker(
                            enrollment_path=(sel.get('profile') if isinstance(sel, dict) else None),
                            enrollment_sha256=verified['guest_identity']['enrollment_sha256'],
                            lab_id=verified['guest_identity']['lab_id'],
                            live_capabilities=live_caps,
                            proxmox_vm_hint=verified['guest_identity'].get('proxmox_vm_hint'),
                        )
                    except PrivilegeDenied:
                        mgr.revoke_grant(verified['grant_id'], reason='trusted_lab_policy_revoked_or_drifted', actor='operator')
                        self._on_lab_grant_revoked(verified['grant_id'], verified['approval_epoch'] + 1)
                        raise
            from rea_lab_guest_privilege import guest_op_requires_network_isolation
            from rea_privilege_grants import LAB_AUTHORITY_MODE_DISPOSABLE_FULL
            lab_mode = verified['guest_identity'].get('lab_authority_mode') or 'advanced_attested_lab'
            need_net_iso = (
                lab_mode != LAB_AUTHORITY_MODE_DISPOSABLE_FULL
                and guest_op_requires_network_isolation(operation, action)
            )
            if need_net_iso and verified['guest_identity'].get('guest_network_isolation_verified') is not True:
                mgr._deny_and_audit(
                    coordinator.run_id,
                    verified['grant_id'],
                    GRANT_TYPE_LAB_FULL,
                    'guest_network_isolation_unverified',
                    f'{operation} engellendi: konuk-Proxmox ağ izolasyonu imzalı Ed25519 makbuzla doğrulanmadı',
                    target_sha256=coordinator.master.digest,
                    action_summary=summary,
                )
            return verified

        if required_grant_type == GRANT_TYPE_SELF_DEV:
            active = mgr.active_grant(GRANT_TYPE_SELF_DEV, coordinator.run_id)
            if active is None:
                mgr.verify_self_dev_grant(
                    None,
                    run_id=coordinator.run_id,
                    target_sha256=coordinator.master.digest,
                    workspace_root='',
                    run_lifecycle_fence=fence,
                    run_state=run_ctx['run_state'],
                    require_os_sandbox=(operation == 'self_dev.command_exec'),
                    action_summary=summary,
                )
            ws_root = active['isolated_workspace']['workspace_root']
            return mgr.verify_self_dev_grant(
                active['grant_id'],
                run_id=coordinator.run_id,
                target_sha256=coordinator.master.digest,
                workspace_root=ws_root,
                run_lifecycle_fence=fence,
                run_state=run_ctx['run_state'],
                require_os_sandbox=(operation == 'self_dev.command_exec'),
                action_summary=summary,
            )

        raise PrivilegeDenied('cross_grant_bleed', f'Bilinmeyen yetki türü: {required_grant_type!r}')

    def execute_self_dev_edit(self, rel_path: str, content: str | None = None, *, op: str = 'write',
                              coordinator=None) -> dict:
        """Execute a real isolated source file read/write/delete under the GUI panel's active Self-Dev grant."""
        run_ctx = self._require_authoritative_run()
        mgr = self._require_bound_manager()
        active = mgr.active_grant(GRANT_TYPE_SELF_DEV, run_ctx['run_id'])
        if active is None:
            raise PrivilegeDenied(
                'default_off',
                "AnkaRe'yi Geliştirme Yetkisi kapalı (varsayılan KAPALI; GUI operatör onayı gerekli)",
            )
        ws_root = active['isolated_workspace']['workspace_root']
        fence = coordinator.fence if coordinator is not None else run_ctx['run_lifecycle_fence']
        executor = self._get_self_dev_executor()
        if op == 'write':
            return executor.write_file(
                active['grant_id'],
                run_id=run_ctx['run_id'],
                target_sha256=run_ctx['target_sha256'],
                workspace_root=ws_root,
                rel_path=rel_path,
                content='' if content is None else content,
                run_lifecycle_fence=fence,
                run_state=run_ctx['run_state'],
            )
        if op == 'read':
            return executor.read_file(
                active['grant_id'],
                run_id=run_ctx['run_id'],
                target_sha256=run_ctx['target_sha256'],
                workspace_root=ws_root,
                rel_path=rel_path,
                run_lifecycle_fence=fence,
                run_state=run_ctx['run_state'],
            )
        if op == 'delete':
            return executor.delete_file(
                active['grant_id'],
                run_id=run_ctx['run_id'],
                target_sha256=run_ctx['target_sha256'],
                workspace_root=ws_root,
                rel_path=rel_path,
                run_lifecycle_fence=fence,
                run_state=run_ctx['run_state'],
            )
        raise PrivilegeDenied('unknown_self_dev_op', f'Bilinmeyen geliştirme dosya işlemi: {op!r}')

    def execute_self_dev_command(self, argv, *, cwd_rel: str = '', timeout_seconds: int = 30,
                                 coordinator=None) -> dict:
        """Execute a real OS-sandboxed (`bubblewrap`) build/test command under the GUI panel's active Self-Dev grant."""
        run_ctx = self._require_authoritative_run()
        mgr = self._require_bound_manager()
        active = mgr.active_grant(GRANT_TYPE_SELF_DEV, run_ctx['run_id'])
        if active is None:
            raise PrivilegeDenied(
                'default_off',
                "AnkaRe'yi Geliştirme Yetkisi kapalı (varsayılan KAPALI; GUI operatör onayı gerekli)",
            )
        ws_root = active['isolated_workspace']['workspace_root']
        fence = coordinator.fence if coordinator is not None else run_ctx['run_lifecycle_fence']
        executor = self._get_self_dev_executor()
        return executor.run_sandboxed_command(
            active['grant_id'],
            run_id=run_ctx['run_id'],
            target_sha256=run_ctx['target_sha256'],
            workspace_root=ws_root,
            argv=argv,
            cwd_rel=cwd_rel,
            timeout_seconds=timeout_seconds,
            run_lifecycle_fence=fence,
            run_state=run_ctx['run_state'],
        )

    def request_self_dev_promotion(
        self,
        destination_root,
        *,
        promotion_action: str = 'merge_to_main',
        separate_promotion_approval: dict | None = None,
    ) -> dict:
        """Gate promotion separately — turning Self-Dev checkbox ON NEVER authorizes promotion."""
        run_ctx = self._require_authoritative_run()
        mgr = self._require_bound_manager()
        active = mgr.active_grant(GRANT_TYPE_SELF_DEV, run_ctx['run_id'])
        gid = active['grant_id'] if active is not None else None
        executor = self._get_self_dev_executor()
        return executor.attempt_promotion(
            gid,
            run_id=run_ctx['run_id'],
            target_sha256=run_ctx['target_sha256'],
            destination_root=destination_root,
            promotion_action=promotion_action,
            separate_promotion_approval=separate_promotion_approval,
        )
