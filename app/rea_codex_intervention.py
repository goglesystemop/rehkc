"""Operator-visible opt-in Codex / Bican intervention policy boundary (default OFF, fail-closed).

Honest boundary facts:
- AnkaRe has NO connected, verified Codex/Bican execution gateway in this build.
- Existing Codex CLI boundary audit (tests/codex_boundary_probe.py) proved native CLI
  tool surfaces cannot be emptied cleanly and remains policy-blocked (provider_enabled=False).
- Existing Codex/ChatGPT credentials are NEVER read or reused by AnkaRe.
- Even if a future verified, hash-pinned AnkaRe Codex/Bican gateway is explicitly connected,
  intervention is strictly scoped to the current AnkaRe analysis run and can NEVER bypass:
  operator authorization, OS-first guest verification, cloud transfer consent, role provenance,
  or the SQLite durable audit journal, and can NEVER mutate stable REHKC 0.4.0, host Kubuntu,
  Proxmox VE host/VM configs, unauthorized guests, prior acceptance archives, or secrets.
"""
import copy
from datetime import datetime, timezone
import re
import shutil

from rea_operations import fingerprint
from rea_task_store import RecoveryRequired


SCHEMA = 'rea.codex-intervention-policy/1'
SCOPE_CURRENT_RUN = 'current_run_only'
GATEWAY_STATUS_BLOCKED = 'not_connected_policy_blocked'
GATEWAY_STATUS_CONNECTED = 'connected_verified'

PROTECTED_BOUNDARIES = (
    'stable_rehkc_install',
    'local_host_kubuntu',
    'proxmox_host_and_vm_config',
    'unauthorized_guests',
    'prior_acceptance_archives',
    'credentials_and_secrets',
)

NON_BYPASSABLE_GATES = (
    'operator_authorization',
    'os_first_guest_verification',
    'cloud_transfer_consent',
    'role_provenance',
    'sqlite_durable_audit',
)

# Bounded within-task operations a future verified gateway could ever request.
ALLOWED_TASK_OPERATIONS = frozenset((
    'headers',
    'strings',
    'functions',
    'ghidra_decompile',
    'radare_disassemble',
    'radare_decompile',
    'retdec_decompile',
    'ida_functions',
    'ida_disassemble',
    'ida_pseudocode',
    'ida_xrefs',
    'linux_static_file',
    'linux_static_readelf',
    'linux_static_objdump',
    'linux_static_strings',
    'linux_static_r2_info',
    'linux_static_yara',
    'lab_tools_discover',
    'lab_tool_run',
    'lab_fs_list',
    'lab_fs_stat',
    'lab_fs_read',
    'lab_fs_hash',
))

_HEX64 = re.compile(r'^[a-f0-9]{64}$')


def probe_codex_gateway_status():
    """Read-only local status check. Never spawns Codex CLI or reads any credentials."""
    cli_path = shutil.which('codex')
    return {
        'schema': 'rea.codex-gateway-status/1',
        'gateway_available': False,
        'provider_enabled': False,
        'status': GATEWAY_STATUS_BLOCKED,
        'gateway_id': None,
        'gateway_sha256': None,
        'cli_detected': bool(cli_path),
        'cli_path_detected': cli_path,
        'credentials_read': False,
        'reason': (
            'Codex / Bican yürütme ağ geçidi (gateway) bağlı veya doğrulanmış değil. '
            'Mevcut Codex CLI sınır denetimi kapalı (provider_enabled=false; doğal araç yüzeyi engelli) '
            've harici kimlik bilgileri okunmaz; bu nedenle Codex / Bican müdahalesi etkinleştirilemez.'
        ),
        'protected_boundaries': list(PROTECTED_BOUNDARIES),
        'non_bypassable_gates': list(NON_BYPASSABLE_GATES),
    }


def default_codex_intervention_policy(target_sha256=None, *, gateway_status=None):
    """Build the default-OFF, run-scoped Codex/Bican intervention policy document."""
    status = copy.deepcopy(gateway_status) if isinstance(gateway_status, dict) else probe_codex_gateway_status()
    return {
        'schema': SCHEMA,
        'enabled': False,
        'scope': SCOPE_CURRENT_RUN,
        'target_sha256': target_sha256,
        'gateway_available': bool(status.get('gateway_available')),
        'gateway_status': str(status.get('status') or GATEWAY_STATUS_BLOCKED),
        'gateway_id': status.get('gateway_id'),
        'gateway_sha256': status.get('gateway_sha256'),
        'allowed_operations': [],
        'protected_boundaries': list(PROTECTED_BOUNDARIES),
        'non_bypassable_gates': list(NON_BYPASSABLE_GATES),
    }


def validate_codex_intervention_policy(document, *, target_sha256=None, gateway_status=None):
    """Validate and enforce the Codex/Bican intervention policy fail-closed."""
    if not isinstance(document, dict):
        raise ValueError('Invalid Codex/Bican intervention policy document')
    expected_keys = {
        'schema', 'enabled', 'scope', 'target_sha256',
        'gateway_available', 'gateway_status', 'gateway_id', 'gateway_sha256',
        'allowed_operations', 'protected_boundaries', 'non_bypassable_gates',
    }
    if set(document) != expected_keys or document.get('schema') != SCHEMA:
        raise ValueError('Invalid Codex/Bican intervention policy schema')
    if type(document.get('enabled')) is not bool:
        raise ValueError('Codex/Bican intervention enabled flag must be boolean')
    if document.get('scope') != SCOPE_CURRENT_RUN:
        raise ValueError('Codex/Bican intervention scope must be current_run_only')
    doc_target = document.get('target_sha256')
    if doc_target is not None and (not isinstance(doc_target, str) or not _HEX64.fullmatch(doc_target)):
        raise ValueError('Invalid Codex/Bican policy target_sha256')
    if target_sha256 is not None and doc_target not in (None, target_sha256):
        raise RecoveryRequired('Codex/Bican intervention policy target SHA-256 mismatch')
    if tuple(document.get('protected_boundaries') or ()) != PROTECTED_BOUNDARIES:
        raise ValueError('Codex/Bican protected boundaries cannot be weakened or omitted')
    if tuple(document.get('non_bypassable_gates') or ()) != NON_BYPASSABLE_GATES:
        raise ValueError('Codex/Bican non-bypassable security gates cannot be weakened or omitted')
    allowed_ops = document.get('allowed_operations')
    if (not isinstance(allowed_ops, list)
            or any(not isinstance(op, str) or op not in ALLOWED_TASK_OPERATIONS for op in allowed_ops)
            or len(allowed_ops) != len(set(allowed_ops))):
        raise ValueError('Codex/Bican allowed_operations contains unverified or duplicate operations')
    live_status = gateway_status if isinstance(gateway_status, dict) else probe_codex_gateway_status()
    live_available = bool(live_status.get('gateway_available'))
    if document['enabled']:
        if not live_available or not document.get('gateway_available'):
            raise RecoveryRequired(
                'Codex / Bican müdahalesi etkinleştirilemez: doğrulanmış AnkaRe Codex/Bican ağ geçidi bağlı değil'
            )
        if document.get('gateway_status') != GATEWAY_STATUS_CONNECTED:
            raise RecoveryRequired('Codex / Bican gateway is not in connected_verified state')
        gid = document.get('gateway_id')
        gsha = document.get('gateway_sha256')
        if (not isinstance(gid, str) or not gid.strip()
                or not isinstance(gsha, str) or not _HEX64.fullmatch(gsha)
                or gid != live_status.get('gateway_id')
                or gsha != live_status.get('gateway_sha256')):
            raise RecoveryRequired('Codex / Bican gateway identity pin mismatch')
        if not doc_target or not allowed_ops:
            raise RecoveryRequired('Enabled Codex / Bican intervention requires pinned target_sha256 and explicit allowed_operations')
    return copy.deepcopy(document)


def admit_codex_intervention(coordinator, ctx, action, *, policy=None, gateway_status=None):
    """Runtime enforceable policy gate for any Codex/Bican intervention attempt.

    Always fails closed when disabled, gateway unavailable, operation outside allowlist,
    role provenance missing, or target mismatched — recording an immutable SQLite audit row.
    """
    cfg = coordinator.journal.run(coordinator.run_id)['document']['configuration']['configuration']
    effective_policy = policy if policy is not None else cfg.get('codex_intervention')
    live_status = gateway_status if isinstance(gateway_status, dict) else probe_codex_gateway_status()
    op_name = action.get('operation') if isinstance(action, dict) else None
    source = getattr(ctx, 'decision_evidence', None)
    role = getattr(ctx, 'agent', 'unknown')
    ts = datetime.now(timezone.utc).isoformat()

    def _audit(decision, reason):
        payload = {
            'schema': 'rea.codex-intervention-audit/1',
            'run_id': coordinator.run_id,
            'target_sha256': coordinator.master.digest,
            'timestamp_utc': ts,
            'decision': decision,
            'reason': reason,
            'role': role,
            'decision_evidence': source,
            'operation': op_name,
            'gateway_available': bool(live_status.get('gateway_available')),
            'gateway_status': live_status.get('status'),
            'policy_sha256': fingerprint(effective_policy) if isinstance(effective_policy, dict) else None,
            'protected_boundaries': list(PROTECTED_BOUNDARIES),
            'non_bypassable_gates': list(NON_BYPASSABLE_GATES),
        }
        parents = [source] if isinstance(source, int) and source > 0 else []
        try:
            return coordinator.master.record('codex-policy-gate', 'codex_intervention_audit', payload, parents)
        except Exception:
            return None

    if effective_policy is None:
        _audit('denied', 'codex_intervention_policy_absent_default_off')
        raise RecoveryRequired('Codex / Bican intervention is OFF (default); operation refused')
    try:
        validated = validate_codex_intervention_policy(
            effective_policy, target_sha256=coordinator.master.digest, gateway_status=live_status,
        )
    except Exception as exc:
        _audit('denied', str(exc)[:240])
        raise RecoveryRequired(str(exc)) from exc
    if not validated['enabled']:
        _audit('denied', 'codex_intervention_disabled_by_operator')
        raise RecoveryRequired('Codex / Bican intervention is OFF for this run')
    if not isinstance(op_name, str) or op_name not in validated['allowed_operations']:
        _audit('denied', f'operation_not_in_codex_allowlist:{op_name}')
        raise RecoveryRequired(f'Operation {op_name!r} is outside authorized Codex/Bican run allowlist')
    if type(source) is not int:
        _audit('denied', 'missing_role_decision_provenance')
        raise RecoveryRequired('Codex / Bican intervention requires immutable role decision provenance')
    decisions = [r for r in ctx.evidence('agent_decision') if r['id'] == source]
    if len(decisions) != 1 or decisions[0].get('agent') != decisions[0]['payload'].get('role'):
        _audit('denied', 'invalid_role_decision_provenance')
        raise RecoveryRequired('Codex / Bican intervention decision provenance mismatch')
    audit_ref = _audit('admitted', 'verified_gateway_and_run_scoped_allowlist')
    return {
        'schema': 'rea.codex-intervention-grant/1',
        'admitted': True,
        'audit_ref': audit_ref,
        'gateway_id': validated['gateway_id'],
        'gateway_sha256': validated['gateway_sha256'],
        'scope': validated['scope'],
        'role': decisions[0]['agent'],
        'decision_evidence': source,
        'operation': op_name,
    }
