"""Bounded CLI entry point for Yardımcı Mühendis (Assistant Engineer) via QProcess -> RunCoordinator.

Reconstructs the EXACT pinned RunCoordinator configuration from `run.json` and `state.sqlite`,
enforces all policy/hash/target/consent/OS-first/idempotency gates fail-closed, executes ONE
requested `invoke` or `execute` step, and closes the coordinator without sealing the parent run.
"""
import argparse
import copy
import json
from pathlib import Path
import signal
import sys

from rea_agent_tools import AgentTools
from rea_analysis import digest_file
from rea_durable_analysis import configuration_for, local_authority, registry_for
from rea_engineer_gateway import (
    MODE_SCOPED_CODE_EDIT,
    apply_engineer_patch,
    execute_engineer_action,
    invoke_engineer,
    promote_engineer_patch,
    validate_engineer_policy,
)
from rea_lab_registry import load_json
from rea_model_adapter import LocalModelAdapter
from rea_operations import fingerprint
from rea_orchestrator import AnalysisStopped, EvidenceStore
from rea_quality_routing import register_routing_operations
from rea_role_policy import NATIVE_DISPATCH_LIMIT, make_roles, validate_native_dispatch_limit, validate_policy
from rea_run_coordinator import RunCoordinator
from rea_task_store import RecoveryRequired, TaskStore


def _pause_handler(signum, frame):
    raise AnalysisStopped('Yardımcı Mühendis işlemi duraklatıldı')


def _reconstruct_coordinator(job_dir, *, timeout=180, trust_store=None):
    """Reconstruct exact RunCoordinator + tools matching the pinned run.json and SQLite record."""
    job_dir = Path(job_dir).resolve(strict=True)
    record_path = job_dir / 'run.json'
    state_path = job_dir / 'state.sqlite'
    if state_path.is_symlink():
        raise RecoveryRequired('Symlink durum veritabanı (state.sqlite) reddedildi')
    record = load_json(record_path, private=True)
    run_id = record.get('run_id')
    if not run_id:
        raise RecoveryRequired('RUN_ID henüz oluşmamış; önce görevi başlatın')

    raw_target = Path(record['target'])
    if raw_target.is_symlink():
        raise RecoveryRequired('Symlink hedef dosya reddedildi')
    target = raw_target.resolve(strict=True)
    target_digest = digest_file(target)

    # Verify engineer-policy.json matches run.json pin fail-closed.
    if 'engineer_policy' not in record or 'engineer_policy_sha256' not in record:
        raise RecoveryRequired('Bu görev kaydında Yardımcı Mühendis politikası sabitlenmemiş (varsayılan KAPALI)')
    ep_file = load_json(job_dir / 'engineer-policy.json', private=True)
    if ep_file != record['engineer_policy'] or fingerprint(ep_file) != record['engineer_policy_sha256']:
        raise RecoveryRequired('engineer-policy.json bütünlüğü run.json piniyle uyuşmuyor')

    # Read saved durable state before reconstructing tools/model.
    tmp_store = EvidenceStore(state_path)
    try:
        saved_run = TaskStore(tmp_store).run(run_id)
    finally:
        tmp_store.close()
    if saved_run['target'] != target_digest:
        raise RecoveryRequired('Hedef dosya SHA-256 özeti kalıcı kayıtla uyuşmuyor')
    if saved_run['state'] in ('completed', 'cancelled'):
        raise RecoveryRequired('Tamamlanmış veya iptal edilmiş RUN üzerinde Yardımcı Mühendis çalıştırılamaz')
    saved_cfg = saved_run['document']['configuration']['configuration']

    # Reconstruct pinned optional components identically to rea_llm_orchestration.main().
    role_document = None
    if 'role_policy' in record:
        rp_file = load_json(job_dir / 'role-policy.json', private=True)
        if rp_file != record['role_policy'] or fingerprint(rp_file) != record['role_policy_sha256']:
            raise RecoveryRequired('role-policy.json bütünlüğü run.json piniyle uyuşmuyor')
        role_document = validate_policy(rp_file, target_digest)

    contract_document = None
    if 'task_contract' in record:
        from rea_task_contract import TaskContract
        tc_file = load_json(job_dir / 'task-contract.json', private=True)
        parsed_tc = TaskContract.parse(tc_file, target_digest)
        if parsed_tc.document != record['task_contract'] or parsed_tc.digest != record['task_contract_sha256']:
            raise RecoveryRequired('task-contract.json bütünlüğü run.json piniyle uyuşmuyor')
        contract_document = parsed_tc.document

    stage_policy = None
    if 'decision_policy' in record:
        from rea_decision_routing import decision_policy
        dp_file = load_json(job_dir / 'decision-policy.json', private=True)
        stage_policy = decision_policy(dp_file)
        if stage_policy != record['decision_policy'] or fingerprint(stage_policy) != record['policy_sha256']:
            raise RecoveryRequired('decision-policy.json bütünlüğü run.json piniyle uyuşmuyor')

    codex_policy_doc = None
    if 'codex_intervention' in record:
        from rea_codex_intervention import validate_codex_intervention_policy
        cp_file = load_json(job_dir / 'codex-intervention.json', private=True)
        codex_policy_doc = validate_codex_intervention_policy(cp_file, target_sha256=target_digest)
        if codex_policy_doc != record['codex_intervention'] or fingerprint(codex_policy_doc) != record['codex_intervention_sha256']:
            raise RecoveryRequired('codex-intervention.json bütünlüğü run.json piniyle uyuşmuyor')

    allowed_tools_list = None
    if 'allowed_tools' in record:
        at = record['allowed_tools']
        if fingerprint(at) != record.get('allowed_tools_sha256'):
            raise RecoveryRequired('allowed_tools bütünlüğü uyuşmuyor')
        allowed_tools_list = list(at)

    lab_binding = None
    lab_association = None
    lab_guest_os_context = saved_cfg.get('lab_guest_os')
    if 'lab_selection' in record:
        sel = load_json(job_dir / 'lab-selection.json', private=True)
        if sel != record['lab_selection']:
            raise RecoveryRequired('lab-selection.json bütünlüğü uyuşmuyor')
        lab_binding = sel['binding']
        if 'lab_association' in record:
            from rea_lab_associations import validate_association
            assoc = validate_association(load_json(job_dir / 'lab-association.json', private=True))
            if assoc != record['lab_association'] or fingerprint(assoc) != record['lab_association_sha256']:
                raise RecoveryRequired('lab-association.json bütünlüğü uyuşmuyor')
            if (assoc['worker']['enrollment_sha256'] != lab_binding['enrollment_sha256']
                    or assoc['worker']['lab_id'] != lab_binding['lab_id']):
                raise RecoveryRequired('Seçili Proxmox ilişkisi LAB seçimiyle uyuşmuyor')
            lab_association = assoc
        hv_hint = (
            {
                'provider': lab_association['provider'],
                'endpoint': lab_association['endpoint'],
                'node': lab_association['vm']['node'],
                'vmid': lab_association['vm']['vmid'],
                'last_observed_name': lab_association['vm']['last_observed_name'],
            }
            if lab_association is not None else None
        )
        from rea_lab_selection import static_tools, trusted_guest_tools
        from rea_privilege_grants import TrustedLabPolicyStore
        eff_trust_store = TrustedLabPolicyStore() if trust_store is None else trust_store
        rec_trust = None
        try:
            rec_trust = eff_trust_store.load(lab_binding['enrollment_sha256'])
        except Exception:
            rec_trust = None
        if isinstance(rec_trust, dict) and rec_trust.get('enabled') is True:
            tools = trusted_guest_tools(
                Path(sel['profile']),
                lab_binding,
                target_digest,
                trust_store=eff_trust_store,
                proxmox_vm_hint=hv_hint,
                vmid=(hv_hint or {}).get('vmid'),
            )
        else:
            try:
                tools = static_tools(Path(sel['profile']), lab_binding, target_digest)
            except RecoveryRequired:
                if isinstance(rec_trust, dict) and rec_trust.get('enabled') is False:
                    # Surface exact revocation denial instead of misleading static-op error.
                    trusted_guest_tools(
                        Path(sel['profile']),
                        lab_binding,
                        target_digest,
                        trust_store=eff_trust_store,
                        proxmox_vm_hint=hv_hint,
                        vmid=(hv_hint or {}).get('vmid'),
                    )
                raise
        if lab_guest_os_context is not None:
            tools.guest_os_context = copy.deepcopy(lab_guest_os_context)
            if isinstance(getattr(tools, 'static_context', None), dict):
                tools.static_context['guest_os'] = copy.deepcopy(lab_guest_os_context)
    else:
        tools = AgentTools(record['engine'])

    engineer_policy_doc = validate_engineer_policy(
        ep_file,
        target_sha256=target_digest,
        allowed_tools=allowed_tools_list,
        lab_guest_os=lab_guest_os_context,
        lab_selected=lab_binding is not None,
    )
    from rea_antigravity_accounts import require_production_antigravity_account_binding
    eff_eng_profile = engineer_policy_doc.get('profile')
    _tmp_s2 = EvidenceStore(state_path)
    try:
        _eng_cp = TaskStore(_tmp_s2).load_checkpoint(run_id, 'engineer-model-override')
        if isinstance(_eng_cp, dict) and isinstance((_eng_cp.get('result') or {}).get('profile'), dict):
            eff_eng_profile = _eng_cp['result']['profile']
    finally:
        _tmp_s2.close()
    if isinstance(eff_eng_profile, dict):
        require_production_antigravity_account_binding(eff_eng_profile, context='rea_engineer_cli')

    model = LocalModelAdapter(record['provider'], record['base'], record['model'], context=16384, output_tokens=1024)
    if role_document is not None:
        model, _ = make_roles(role_document, role_document['target_sha256'])
    if stage_policy:
        model.max_calls = stage_policy['limits']['model_calls']
    if record.get('cloud_model'):
        from rea_cloud_adapter import ChatGPTModelAdapter, CloudConsent, HybridModelAdapter
        model = HybridModelAdapter(
            model,
            ChatGPTModelAdapter(record['cloud_model'], CloudConsent(target_digest, allow_goal=True)),
        )

    registry = registry_for(tools, model, decision_policy=stage_policy)
    register_routing_operations(registry)
    if engineer_policy_doc.get('mode') == MODE_SCOPED_CODE_EDIT:
        from rea_engineer_code_edit import register_engineer_code_edit_operations
        register_engineer_code_edit_operations(registry)
    elif engineer_policy_doc.get('mode') == 'bounded_action':
        from rea_engineer_gateway import register_engineer_privilege_operations
        register_engineer_privilege_operations(registry)

    rounds = record.get('lab_x64dbg_gui', {}).get('rounds', 2) if record.get('lab_x64dbg_gui', {}).get('enabled') else 2
    configuration = configuration_for(tools, model, record['goal'], rounds=rounds, task_contract=contract_document)
    if lab_binding is not None:
        configuration.update(lab_selection=lab_binding, review_order='analysis_before_critic')
        if 'lab_ida' in record:
            configuration['lab_ida'] = record['lab_ida']
        if lab_guest_os_context is not None:
            configuration['lab_guest_os'] = copy.deepcopy(lab_guest_os_context)
        if lab_association is not None:
            configuration['lab_association'] = lab_association
    if role_document is not None:
        ndl = record.get('native_dispatch_limit')
        effective_ndl = validate_native_dispatch_limit(ndl) if ndl is not None else NATIVE_DISPATCH_LIMIT
        configuration.update(
            role_policy=role_document,
            role_models=model.identity,
            review_order='analysis_before_critic',
            native_dispatch_limit=effective_ndl,
        )
    elif 'native_dispatch_limit' in record:
        configuration['native_dispatch_limit'] = validate_native_dispatch_limit(record['native_dispatch_limit'])
    if allowed_tools_list is not None:
        configuration['allowed_tools'] = list(allowed_tools_list)
    if codex_policy_doc is not None:
        configuration['codex_intervention'] = codex_policy_doc
    configuration['engineer_policy'] = engineer_policy_doc
    if stage_policy:
        configuration['decision_routing'] = stage_policy
    configuration['workflow'] = 'rea.goal-static/1'
    if 'model_request_budget' in saved_cfg:
        configuration['model_request_budget'] = saved_cfg['model_request_budget']

    authority = local_authority(registry, lab_binding['worker']['machine_id'] if lab_binding else None)
    store = EvidenceStore(state_path)
    coordinator = RunCoordinator(
        target,
        store,
        registry,
        authority,
        run_id=run_id,
        configuration=configuration,
        window_seconds=timeout,
    )
    return store, coordinator, tools, saved_run['state']


def main(argv=None):
    signal.signal(signal.SIGTERM, _pause_handler)
    p = argparse.ArgumentParser(description='AnkaRe Yardımcı Mühendis (Assistant Engineer) bounded CLI')
    sub = p.add_subparsers(dest='command', required=True)

    p_inv = sub.add_parser('invoke', help='Invoke Assistant Engineer for review/proposal (ZERO ambient tools)')
    p_inv.add_argument('--job-dir', type=Path, required=True)
    p_inv.add_argument('--purpose', required=True)
    p_inv.add_argument('--focus-refs', default='')
    p_inv.add_argument('--nonce', default=None)
    p_inv.add_argument('--timeout', type=float, default=180.0)

    p_exe = sub.add_parser('execute', help='Execute one operator-approved bounded engineer action')
    p_exe.add_argument('--job-dir', type=Path, required=True)
    p_exe.add_argument('--proposal-ref', type=int, required=True)
    p_exe.add_argument('--action-index', type=int, required=True)
    p_exe.add_argument('--approval-ref', type=int, default=None)
    p_exe.add_argument('--timeout', type=float, default=180.0)

    p_app = sub.add_parser('apply-patch', help='Apply one operator-approved scoped patch to isolated scratch copy ONLY')
    p_app.add_argument('--job-dir', type=Path, required=True)
    p_app.add_argument('--proposal-ref', type=int, required=True)
    p_app.add_argument('--patch-index', type=int, required=True)
    p_app.add_argument('--approval-ref', type=int, default=None)
    p_app.add_argument('--timeout', type=float, default=180.0)

    p_pro = sub.add_parser('promote-patch', help='Promote one separately approved verified scratch patch to source')
    p_pro.add_argument('--job-dir', type=Path, required=True)
    p_pro.add_argument('--proposal-ref', type=int, required=True)
    p_pro.add_argument('--patch-index', type=int, required=True)
    p_pro.add_argument('--promotion-approval-ref', type=int, default=None)
    p_pro.add_argument('--timeout', type=float, default=180.0)

    args = p.parse_args(argv)
    store = coordinator = tools = None
    try:
        store, coordinator, tools, _prior_state = _reconstruct_coordinator(args.job_dir, timeout=args.timeout)
        if args.command == 'invoke':
            focus = []
            if args.focus_refs.strip():
                for part in args.focus_refs.split(','):
                    part = part.strip()
                    if part:
                        focus.append(int(part))
            result = invoke_engineer(
                coordinator,
                args.purpose,
                focus_refs=tuple(focus),
                request_nonce=args.nonce,
                timeout=args.timeout,
            )
            coordinator.close(completed=False, reason='Yardımcı Mühendis incelemesi/önerisi tamamlandı')
            print(json.dumps(result, ensure_ascii=False, indent=2))
        elif args.command == 'execute':
            result = execute_engineer_action(
                coordinator,
                tools,
                args.proposal_ref,
                args.action_index,
                approval_ref=args.approval_ref,
            )
            coordinator.close(completed=False, reason='Yardımcı Mühendis onaylı sınırlı işlemi tamamlandı')
            print(json.dumps(result, ensure_ascii=False, indent=2))
        elif args.command == 'apply-patch':
            result = apply_engineer_patch(
                coordinator,
                args.proposal_ref,
                args.patch_index,
                approval_ref=args.approval_ref,
                backup_dir=Path(args.job_dir).resolve(strict=True) / 'engineer-backups',
            )
            coordinator.close(completed=False, reason='Yardımcı Mühendis onaylı scratch yaması uygulandı')
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            result = promote_engineer_patch(
                coordinator,
                args.proposal_ref,
                args.patch_index,
                promotion_approval_ref=args.promotion_approval_ref,
                backup_dir=Path(args.job_dir).resolve(strict=True) / 'engineer-backups',
            )
            coordinator.close(completed=False, reason='Yardımcı Mühendis onaylı kaynak aktarımı tamamlandı')
            print(json.dumps(result, ensure_ascii=False, indent=2))
    except Exception as exc:
        err = {'ok': False, 'error_type': type(exc).__name__, 'error': str(exc)}
        print(json.dumps(err, ensure_ascii=False, indent=2), file=sys.stderr)
        sys.exit(1)
    finally:
        if coordinator is not None:
            try:
                coordinator.close(completed=False, reason='Yardımcı Mühendis oturumu kapatıldı')
            except Exception:
                pass
        if tools is not None:
            try:
                tools.close()
            except Exception:
                pass
        if store is not None:
            try:
                store.close()
            except Exception:
                pass


if __name__ == '__main__':
    main()
