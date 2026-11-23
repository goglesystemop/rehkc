"""Run-bound, default-OFF, strictly independent privilege grants & durable audit ledger (Stage 6C).

Two independent per-task operator privileges (both DEFAULT OFF at every new task, fresh process,
reload, and restored/resumed run):
  (A) `lab_full_authority` ("Seçili LAB'da Tam Yetki")
      - Scoped immutably to ONE selected remote LAB guest identity (cryptographic Worker/machine/
        manifest/enrollment/SSH-host-key pin — never editable display label or VMID alone),
        exact run_id, target_sha256, operator actor, approval_epoch, run_lifecycle_fence, and
        current process boot nonce.
      - Authorizes full IN-GUEST intervention via Worker/SSH/PowerShell/POSIX guest-side tools
        (file CRUD, package install/remove, arbitrary guest commands, OS config/services/registry,
        and guest admin/root ONLY IF separately available/authorized inside that guest).
      - Hard exclusions (NEVER granted): Proxmox hypervisor API (VM delete/snapshot/reconfig/power),
        host Kubuntu filesystem, other VMs/sibling LABs, host devices/global services, or self-dev.
  (B) `ankare_self_development` ("AnkaRe'yi Geliştirme Yetkisi")
      - Completely independent of (A). Scoped immutably to ONE explicitly approved ISOLATED
        development worktree/copy (pinned by canonical path + (st_dev, st_ino)) for the current run.
      - Allows actual source edits and OS-sandboxed (bubblewrap) build/test/tooling commands inside
        that isolated copy only. Fails closed for unrestricted command execution when OS-level
        sandbox preflight is unavailable.
      - Hard exclusions (NEVER granted): original main checkout, installed stable REHKC 0.4.0,
        prior acceptance archives, sibling LABs, host secrets (~/.codex, ~/.ssh, ~/.gnupg, etc.),
        and automatic merge/install/service change/commit/push/release (promotion always requires
        a separate explicit operator approval).

Governance & enforcement invariants:
- Never auto-enabled by model request, profile load, API, model switch, copied config, fallback,
  or restored/resumed runs.
- Historical audit IS persisted in SQLite with secret/content redaction; LIVE privilege is NEVER
  persisted across process restarts, reopens, or resumes.
- Immediate revocation blocks new work, queued work, subsequent steps, and retries; in-flight
  operations receive best-effort cancellation with transparent status (never falsely guarantees
  instant remote rollback).
"""
import copy
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import threading
import time
import uuid

from rea_operations import canonical, fingerprint

PRIVILEGE_GRANT_SCHEMA = 'rea.privilege-grant/1'
ENGINEER_DEV_REQUEST_SCHEMA = 'rea.engineer-dev-request/1'
PROMOTION_APPROVAL_SCHEMA = 'rea.self-dev-promotion-approval/1'
TRUSTED_LAB_POLICY_SCHEMA = 'rea.lab-trusted-full-guest/1'
PRIVILEGE_AUDIT_FILENAME = 'privilege-audit.sqlite'

TRUSTED_LAB_ALL_ROLES = (
    'planner',
    'analyst',
    'analyst-review',
    'critic',
    'assistant-engineer',
)
TRUSTED_LAB_POLICY_MODE = 'operator_trusted_lab_full_guest'

GRANT_TYPE_LAB_FULL = 'lab_full_authority'
GRANT_TYPE_SELF_DEV = 'ankare_self_development'
LAB_AUTHORITY_MODE_DISPOSABLE_FULL = 'disposable_lab_full_guest'
LAB_AUTHORITY_MODE_ADVANCED_ATTESTED = 'advanced_attested_lab'
ALLOWED_LAB_AUTHORITY_MODES = frozenset((
    LAB_AUTHORITY_MODE_DISPOSABLE_FULL,
    LAB_AUTHORITY_MODE_ADVANCED_ATTESTED,
))
PROTECTED_LAB_VMIDS = frozenset((114, 116))
PROTECTED_LAB_LABEL_TOKENS = ('vm114', 'vm-114', 'vm_114', 'remnux', 'codex', 'vm116', 'vm-116', 'vm_116')


def parse_canonical_vmid(raw_vmid, *, field_name: str = 'vmid') -> int | None:
    """Parse a VMID as a canonical positive integer, handling numeric strings like '114' or '0116'."""
    if raw_vmid is None:
        return None
    if type(raw_vmid) is bool:
        raise PrivilegeDenied('invalid_target_vm_guard', f'Geçersiz {field_name} (bool reddedildi)')
    if type(raw_vmid) is int:
        if raw_vmid <= 0:
            raise PrivilegeDenied('invalid_target_vm_guard', f'Geçersiz pozitif olmayan {field_name}: {raw_vmid!r}')
        return raw_vmid
    if isinstance(raw_vmid, str):
        s = raw_vmid.strip()
        if not s:
            return None
        low = s.lower()
        if any(tok in low for tok in PROTECTED_LAB_LABEL_TOKENS):
            raise PrivilegeDenied('protected_vm_forbidden', f'Korunan VM kimliği/etiketi reddedildi ({field_name}={raw_vmid!r})')
        if not re.fullmatch(r'[0-9]{1,9}', s):
            raise PrivilegeDenied('invalid_target_vm_guard', f'Geçersiz sayısal olmayan {field_name}: {raw_vmid!r}')
        val = int(s, 10)
        if val <= 0:
            raise PrivilegeDenied('invalid_target_vm_guard', f'Geçersiz pozitif olmayan {field_name}: {raw_vmid!r}')
        return val
    raise PrivilegeDenied('invalid_target_vm_guard', f'Geçersiz {field_name} türü: {type(raw_vmid).__name__}')


def assert_not_protected_lab_vm(*, vmid=None, labels=(), proxmox_vm_hint: dict | None = None) -> int | None:
    """Enforce protected VM114/VM116 & label denylist unconditionally across ALL authority modes (S6E-R2-F03)."""
    parsed_vmid = parse_canonical_vmid(vmid, field_name='vmid') if vmid is not None else None
    hint_vmid = None
    all_labels = list(labels or ())
    if isinstance(proxmox_vm_hint, dict):
        if proxmox_vm_hint.get('vmid') is not None:
            hint_vmid = parse_canonical_vmid(proxmox_vm_hint.get('vmid'), field_name='proxmox_vm_hint.vmid')
        for k in ('name', 'vm_name', 'label', 'hostname', 'display_name', 'notes', 'last_observed_name'):
            v = proxmox_vm_hint.get(k)
            if isinstance(v, str) and v.strip():
                all_labels.append(v)
    if parsed_vmid is not None and hint_vmid is not None and parsed_vmid != hint_vmid:
        raise PrivilegeDenied(
            'conflicting_vm_metadata',
            f'Çelişkili VMID meta verisi reddedildi ({parsed_vmid} != {hint_vmid})',
        )
    eff_vmid = parsed_vmid if parsed_vmid is not None else hint_vmid
    if eff_vmid in PROTECTED_LAB_VMIDS:
        raise PrivilegeDenied(
            'protected_vm_forbidden',
            f'VM{eff_vmid} korunan LAB makinesidir (VM114/VM116); hiçbir tam yetki modunda hedef alınamaz',
        )
    for raw_lbl in all_labels:
        if not isinstance(raw_lbl, str):
            continue
        low = raw_lbl.strip().lower()
        if low and any(tok in low for tok in PROTECTED_LAB_LABEL_TOKENS):
            raise PrivilegeDenied(
                'protected_vm_forbidden',
                f'Korunan VM etiketi (VM114/REMnux/Codex/VM116) reddedildi: {raw_lbl!r}',
            )
    return eff_vmid
VALID_GRANT_TYPES = frozenset((GRANT_TYPE_LAB_FULL, GRANT_TYPE_SELF_DEV))

GRANT_UI_TITLES = {
    GRANT_TYPE_LAB_FULL: "Seçili LAB'da Tam Yetki",
    GRANT_TYPE_SELF_DEV: "AnkaRe'yi Geliştirme Yetkisi",
}

ALLOWED_OPERATOR_GESTURE_SOURCES = frozenset((
    'explicit_gui_operator_gesture',
    'explicit_cli_operator_gesture',
))
FORBIDDEN_AUTO_SOURCES = frozenset((
    'model_request',
    'profile_load',
    'api_auto',
    'model_switch',
    'copied_config',
    'fallback',
    'restored_run',
    'reopen',
    'resume',
    'prompt_injection',
    'unknown',
))

SUPPORTED_LAB_FULL_TRANSPORTS = frozenset((
    'worker_hmac_rpc',
    'pinned_ssh_powershell',
    'pinned_ssh_posix',
))
UNSUPPORTED_LAB_TRANSPORTS = frozenset((
    'proxmox_qga_passive',
    'proxmox_api_only',
    'unauthenticated_ssh',
    'local_host',
    'unknown',
))

LAB_FULL_CAPABILITIES = (
    'file_crud',
    'package_manage',
    'arbitrary_command',
    'os_config_services_registry',
    'guest_elevation_if_separately_authorized',
)
LAB_HARD_EXCLUSIONS = (
    'proxmox_hypervisor_api',
    'host_kubuntu_filesystem',
    'other_vms_and_sibling_labs',
    'host_devices_and_global_services',
    'self_development_grant_implied',
)

SELF_DEV_CAPABILITIES = (
    'isolated_source_edit',
    'isolated_build_test_command',
)
SELF_DEV_HARD_EXCLUSIONS = (
    'original_main_checkout',
    'installed_stable_rehkc',
    'prior_acceptance_archives',
    'sibling_labs',
    'host_secrets_and_codex',
    'auto_merge_or_install',
    'auto_commit_push_release',
    'lab_full_authority_implied',
)

VALID_WORKSPACE_KINDS = frozenset(('isolated_git_worktree', 'isolated_dev_copy'))
INACTIVE_RUN_STATES = frozenset(('completed', 'cancelled', 'aborted', 'paused', 'failed', 'resuming', 'reopened'))
ACTIVE_RUN_STATES = frozenset(('active', 'running', 'waiting', 'ready'))

MIN_GRANT_TTL_SECONDS = 30
MAX_GRANT_TTL_SECONDS = 8 * 3600
DEFAULT_GRANT_TTL_SECONDS = 3600

# Process-unique boot nonce: live grants CANNOT survive a process restart or replay across processes.
PROCESS_BOOT_NONCE = secrets.token_hex(16)

_HEX32 = re.compile(r'^[a-f0-9]{32}$')
_HEX64 = re.compile(r'^[a-f0-9]{64}$')
_SSH_FP_RE = re.compile(r'^SHA256:[A-Za-z0-9+/]{43}=?$')

# Hard denylist roots for isolated self-development workspace validation.
_FORBIDDEN_SYSTEM_ROOTS = (
    '/etc', '/proc', '/sys', '/dev', '/boot', '/root',
    '/usr', '/var', '/lib', '/lib64', '/bin', '/sbin', '/run',
)
_FORBIDDEN_HOME_REL = (
    '.local/share/rehkc',
    '.local/share/keyrings',
    '.local/bin',
    '.config',
    '.ssh',
    '.gnupg',
    '.codex',
    '.gemini',
    '.aws',
    '.kube',
    '.pki',
)
_FORBIDDEN_PATH_TOKENS = (
    '/etc/pve',
    '/.codex',
    '/.ssh',
    '/.gnupg',
    '.local/share/rehkc',
    'ankare-product-stage',
    'ankare-role-model-evaluation',
    'ankare-agentic-x64dbg',
    'ankare-full-lab-intervention',
    'ankare-opus-independent-qa',
    'ankare-argon-role-harness',
    'ankare-os-first-worker-onboarding',
    'ankare-proxmox-lab-wizard',
)
# Known original main checkout path (never targeted by self-dev grant).
DEFAULT_PROTECTED_MAIN_ROOTS = (
    '/home/poyrazhkc/Documents/Codex/2026-10-26/kanka-imdi-bizim-githubda-rehkc-adl/work/rehkc',
)

# Secret redaction patterns for durable audit records.
_SECRET_PATTERNS = (
    (re.compile(r'PVEAPIToken=[^\s\'";,]+', re.IGNORECASE), 'PVEAPIToken=<redacted>'),
    (re.compile(r'(?i)(Authorization\s*:\s*)(?:Bearer\s+|Basic\s+|PVEAPIToken=)?[^\r\n]+'), r'\1<redacted>'),
    (re.compile(r'(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}'), 'Bearer <redacted>'),
    (re.compile(r'\bsk-[A-Za-z0-9_-]{12,}'), '<redacted-api-key>'),
    (re.compile(r'\bAIza[0-9A-Za-z_-]{20,}'), '<redacted-google-key>'),
    (re.compile(r'\bgh[pousr]_[A-Za-z0-9]{16,}'), '<redacted-gh-token>'),
    (re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----'), '<redacted-private-key>'),
    (re.compile(r'(?i)\b(password|passwd|secret|token|api_key|apikey|client_secret)\s*[:=]\s*[^\s\'",;}{]+'), r'\1=<redacted>'),
)
_CONFIDENTIAL_CONTENT_KEYS = frozenset((
    'content', 'file_content', 'raw_content', 'new_text', 'body', 'secret', 'secrets',
    'token', 'token_secret', 'password', 'passwd', 'private_key', 'api_key', 'authorization',
    'stdin', 'stdout_raw', 'stderr_raw', 'env_secrets',
))


class PrivilegeDenied(PermissionError):
    """Fail-closed privilege enforcement rejection with a structured machine-readable code."""

    def __init__(self, code: str, message: str, *, details=None):
        self.code = str(code or 'privilege_denied')
        self.details = copy.deepcopy(details) if isinstance(details, dict) else {}
        super().__init__(f'[{self.code}] {message}')


def _utc_now_iso(now=None) -> str:
    ts = time.time() if now is None else float(now)
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace('+00:00', 'Z')


def redact_secrets_in_text(text) -> str:
    out = '' if text is None else str(text)
    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out


def redact_audit_payload(obj, *, _depth=0):
    """Recursively redact secrets and confidential file/content fields from audit records."""
    if _depth > 8:
        return '<redacted-depth-limit>'
    if isinstance(obj, str):
        return redact_secrets_in_text(obj)[:1200]
    if isinstance(obj, bytes):
        return {
            'redacted': True,
            'kind': 'bytes',
            'bytes': len(obj),
            'sha256': hashlib.sha256(obj).hexdigest(),
        }
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in _CONFIDENTIAL_CONTENT_KEYS or kl.endswith(('_secret', '_token', '_password', '_key', '_content')):
                if v is None:
                    out[k] = None
                else:
                    raw = v if isinstance(v, bytes) else str(v).encode('utf-8', 'replace')
                    out[k] = {
                        'redacted': True,
                        'bytes': len(raw),
                        'sha256': hashlib.sha256(raw).hexdigest(),
                    }
            else:
                out[k] = redact_audit_payload(v, _depth=_depth + 1)
        return out
    if isinstance(obj, (list, tuple)):
        return [redact_audit_payload(x, _depth=_depth + 1) for x in obj[:64]]
    if obj is None or isinstance(obj, (bool, int, float)):
        return obj
    return redact_secrets_in_text(str(obj))[:400]


def _is_subpath(path: Path, ancestor: Path) -> bool:
    try:
        path.relative_to(ancestor)
        return True
    except ValueError:
        return False


def _open_dir_nofollow(dir_path: Path):
    """Open an existing directory without following symlinks at any component; verify UID & mode."""
    raw = str(dir_path)
    if not raw or '\x00' in raw:
        raise PrivilegeDenied('invalid_workspace_path', 'Geçersiz dizin yolu')
    p = Path(raw)
    if not p.is_absolute():
        raise PrivilegeDenied('invalid_workspace_path', 'Çalışma alanı yolu mutlak olmalıdır')
    if '..' in p.parts:
        raise PrivilegeDenied('path_traversal', 'Dizin yolunda ".." geçişi yasaktır')
    cur = Path(p.anchor)
    for part in p.parts[1:]:
        cur = cur / part
        try:
            st_l = os.lstat(cur)
        except OSError as exc:
            raise PrivilegeDenied('workspace_missing', f'Dizin bileşeni bulunamadı: {cur}') from exc
        if stat.S_ISLNK(st_l.st_mode):
            raise PrivilegeDenied('symlink_escape', f'Symlink dizin bileşeni reddedildi: {cur}')
        if not stat.S_ISDIR(st_l.st_mode):
            raise PrivilegeDenied('invalid_workspace_path', f'Dizin beklenirken özel/dosya düğümü bulundu: {cur}')
    fd = os.open(raw, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise PrivilegeDenied('invalid_workspace_path', f'Dizin değil: {raw}')
        if st.st_uid != os.getuid():
            raise PrivilegeDenied('workspace_owner_mismatch', f'Dizin sahibi mevcut kullanıcı değil: {raw}')
        if st.st_mode & 0o002:
            raise PrivilegeDenied('world_writable_workspace', f'Herkese yazılabilir dizin reddedildi: {raw}')
        return fd, st
    except BaseException:
        os.close(fd)
        raise


def assess_lab_transport_support(transport_kind: str, *, worker_authenticated: bool = True,
                                 host_key_pinned: bool = True) -> dict:
    """Honest transport capability check for full in-guest LAB authority (fail closed)."""
    tk = str(transport_kind or 'unknown').strip().lower()
    if not worker_authenticated:
        return {
            'supported': False,
            'status': 'blocked_unsupported_transport',
            'transport_kind': tk,
            'reason': (
                'Kimliği doğrulanmış AnkaRe LAB Worker olmadan seçili LAB tam yetkisi açılamaz '
                '(pasif Proxmox QGA veya ham SSH tek başına yetki taşımaz).'
            ),
        }
    if tk in UNSUPPORTED_LAB_TRANSPORTS or tk not in SUPPORTED_LAB_FULL_TRANSPORTS:
        return {
            'supported': False,
            'status': 'blocked_unsupported_transport',
            'transport_kind': tk,
            'reason': (
                f'Taşıma kanalı ({tk}) seçili LAB tam yetkisini güvenli biçimde zorlayamaz; '
                'yalnız kimliği doğrulanmış Worker HMAC RPC veya sabitlenmiş SSH konuk adaptörleri desteklenir.'
            ),
        }
    if tk in ('pinned_ssh_powershell', 'pinned_ssh_posix') and not host_key_pinned:
        return {
            'supported': False,
            'status': 'blocked_unsupported_transport',
            'transport_kind': tk,
            'reason': 'SSH host anahtarı sabitlenmeden (pinned SHA-256) seçili LAB tam yetkisi açılamaz.',
        }
    return {
        'supported': True,
        'status': 'full_in_guest_supported',
        'transport_kind': tk,
        'reason': f'Doğrulanmış konuk taşıması hazır ({tk}); hipervizör ve Kubuntu host dışarıdadır.',
    }


def durable_privilege_audit_path(path) -> Path:
    """Resolve the canonical durable 0o600 run-bound privilege-audit SQLite path (refusing symlinks).

    Accepts a durable job directory, `<job_dir>/state.sqlite`, or `<job_dir>/privilege-audit.sqlite`.
    """
    if path is None or not str(path).strip():
        raise PrivilegeDenied('missing_audit_path', 'Kalıcı yetki denetim yolu belirtilmedi')
    p = Path(path)
    if p.is_symlink():
        raise PrivilegeDenied('symlink_escape', f'Symlink denetim veritabanı yolu reddedildi: {p}')
    if p.parent.exists() and p.parent.is_symlink():
        raise PrivilegeDenied('symlink_escape', f'Symlink denetim dizini reddedildi: {p.parent}')
    if p.name == PRIVILEGE_AUDIT_FILENAME:
        target = p
    elif p.name == 'state.sqlite':
        target = p.parent / PRIVILEGE_AUDIT_FILENAME
    elif p.exists() and p.is_dir():
        target = p / PRIVILEGE_AUDIT_FILENAME
    elif p.suffix == '.sqlite':
        target = p
    else:
        target = p / PRIVILEGE_AUDIT_FILENAME
    if target.is_symlink():
        raise PrivilegeDenied('symlink_escape', f'Symlink denetim veritabanı dosyası reddedildi: {target}')
    return target.resolve()


def build_immutable_guest_identity(
    *,
    lab_id: str,
    enrollment_sha256: str,
    worker_id: str,
    machine_id: str,
    worker_manifest_sha256: str,
    guest_os_family: str,
    transport_kind: str = 'worker_hmac_rpc',
    ssh_host_key_sha256: str | None = None,
    worker_authenticated: bool = True,
    guest_network_isolation_verified: bool = False,
    network_isolation_attestation: dict | None = None,
    network_isolation_receipt: dict | None = None,
    trusted_verifier_public_key_pem: str | None = None,
    trusted_verifier_public_key_path: str | Path | None = None,
    expected_network_perimeter_id: str | None = None,
    expected_proxmox_mgmt_cidr: str | None = None,
    expected_verifier_pubkey_sha256: str | None = None,
    expected_measurer_pubkey_sha256: str | None = None,
    lab_authority_mode: str = LAB_AUTHORITY_MODE_ADVANCED_ATTESTED,
    require_live_probe: bool = True,
    display_label: str = '',
    proxmox_vm_hint: dict | None = None,
    now=None,
) -> dict:
    """Build an immutable cryptographic guest identity (NOT merely editable label or VMID).

    The canonical `guest_identity_sha256` binds lab_id, enrollment_sha256, worker_id,
    machine_id, worker_manifest_sha256, guest_os_family, transport_kind, ssh_host_key_sha256,
    and cryptographically verified `guest_network_isolation_verified`.
    Self-declared `guest_network_isolation_verified=True` without an independently verified Ed25519
    signed `network_isolation_receipt` + trusted verifier public key is REJECTED fail-closed.
    """
    if not isinstance(lab_id, str) or not _HEX32.fullmatch(lab_id):
        raise PrivilegeDenied('invalid_guest_identity', 'Geçerli 32-hex LAB kimliği (lab_id) gerekli')
    if not isinstance(enrollment_sha256, str) or not _HEX64.fullmatch(enrollment_sha256):
        raise PrivilegeDenied('invalid_guest_identity', 'Geçerli 64-hex enrollment_sha256 gerekli')
    if not isinstance(worker_id, str) or not _HEX32.fullmatch(worker_id):
        raise PrivilegeDenied('invalid_guest_identity', 'Geçerli 32-hex worker_id gerekli')
    if not isinstance(machine_id, str) or not _HEX32.fullmatch(machine_id) or machine_id == 'local':
        raise PrivilegeDenied('invalid_guest_identity', 'Geçerli uzak konuk machine_id gerekli (yerel Kubuntu yasak)')
    if not isinstance(worker_manifest_sha256, str) or not _HEX64.fullmatch(worker_manifest_sha256):
        raise PrivilegeDenied('invalid_guest_identity', 'Geçerli 64-hex worker_manifest_sha256 gerekli')
    fam = str(guest_os_family or '').strip().lower()
    if fam not in ('windows', 'linux'):
        raise PrivilegeDenied('unsupported_guest_os', f'Desteklenmeyen konuk işletim sistemi ailesi: {guest_os_family!r}')
    if ssh_host_key_sha256 is not None:
        if not isinstance(ssh_host_key_sha256, str) or not _SSH_FP_RE.fullmatch(ssh_host_key_sha256):
            raise PrivilegeDenied('invalid_guest_identity', 'Geçersiz SSH host_key_sha256 pini')
    if type(guest_network_isolation_verified) is not bool:
        raise PrivilegeDenied('invalid_guest_identity', 'guest_network_isolation_verified bool olmalıdır')
    eff_mode = str(lab_authority_mode or LAB_AUTHORITY_MODE_ADVANCED_ATTESTED).strip().lower()
    if eff_mode not in ALLOWED_LAB_AUTHORITY_MODES:
        raise PrivilegeDenied('invalid_lab_authority_mode', f'Desteklenmeyen LAB yetki modu: {lab_authority_mode!r}')
    canonical_hint_vmid = assert_not_protected_lab_vm(
        labels=(display_label,),
        proxmox_vm_hint=proxmox_vm_hint,
    )
    support = assess_lab_transport_support(
        transport_kind,
        worker_authenticated=worker_authenticated,
        host_key_pinned=(ssh_host_key_sha256 is not None) if transport_kind.startswith('pinned_ssh') else True,
    )
    if not support['supported']:
        raise PrivilegeDenied('unsupported_transport', support['reason'], details=support)

    # Mode-aware network-isolation verification:
    # - `disposable_lab_full_guest`: simple operator-authorized disposable VM full-guest mode (NO external
    #   Ed25519 receipt/verifier/HSM required; host/Proxmox/VM114/VM116 isolation relies on Proxmox VM/network setup).
    # - `advanced_attested_lab`: optional high-assurance mode requiring signed Ed25519 receipt verification.
    verified_net_iso = False
    verified_receipt_sha = ''
    verified_expires_utc = 0
    verified_meta = None
    verified_pubkey_pem = None
    if eff_mode == LAB_AUTHORITY_MODE_ADVANCED_ATTESTED and (guest_network_isolation_verified or network_isolation_receipt is not None):
        from rea_lab_guest_privilege import verify_network_isolation_receipt
        ver = verify_network_isolation_receipt(
            network_isolation_receipt,
            trusted_public_key_pem=trusted_verifier_public_key_pem,
            trusted_public_key_path=trusted_verifier_public_key_path,
            expected_machine_id=machine_id,
            expected_os_family=fam,
            expected_ssh_host_key_sha256=ssh_host_key_sha256,
            expected_worker_manifest_sha256=worker_manifest_sha256,
            expected_network_perimeter_id=expected_network_perimeter_id,
            expected_proxmox_mgmt_cidr=expected_proxmox_mgmt_cidr,
            expected_public_key_sha256=expected_verifier_pubkey_sha256,
            expected_measurer_public_key_sha256=expected_measurer_pubkey_sha256,
            require_live_probe=bool(require_live_probe),
            now=now,
        )
        verified_net_iso = True
        verified_receipt_sha = ver['receipt_sha256']
        verified_expires_utc = ver['expires_utc']
        verified_pubkey_pem = ver['trusted_public_key_pem']
        verified_meta = {
            'receipt_sha256': ver['receipt_sha256'],
            'receipt_id': ver['receipt_id'],
            'receipt_sequence': ver.get('receipt_sequence', 0),
            'verifier_id': ver['verifier_id'],
            'public_key_sha256': ver['public_key_sha256'],
            'public_key_file_pin': copy.deepcopy(ver.get('public_key_file_pin')),
            'measurer_public_key_sha256': ver.get('measurer_public_key_sha256'),
            'boundary_kind': ver['boundary_kind'],
            'network_perimeter_id': ver['network_perimeter_id'],
            'proxmox_mgmt_cidr': ver['proxmox_mgmt_cidr'],
            'issued_utc': ver['issued_utc'],
            'expires_utc': ver['expires_utc'],
            'fixture_attestation': ver['fixture_attestation'],
            'live_network_probe_performed': ver['live_network_probe_performed'],
            'attestation_classification': ver.get('attestation_classification', 'unverified'),
            'live_eligible': bool(ver.get('live_eligible', False)),
        }

    core = {
        'lab_id': lab_id,
        'enrollment_sha256': enrollment_sha256,
        'worker_id': worker_id,
        'machine_id': machine_id,
        'worker_manifest_sha256': worker_manifest_sha256,
        'guest_os_family': fam,
        'transport_kind': support['transport_kind'],
        'ssh_host_key_sha256': ssh_host_key_sha256,
        'guest_network_isolation_verified': verified_net_iso,
    }
    if eff_mode == LAB_AUTHORITY_MODE_DISPOSABLE_FULL:
        core['lab_authority_mode'] = LAB_AUTHORITY_MODE_DISPOSABLE_FULL
    ident = dict(core)
    ident['lab_authority_mode'] = eff_mode
    ident['guest_identity_sha256'] = fingerprint(core)
    ident['network_isolation_receipt_sha256'] = verified_receipt_sha
    ident['network_isolation_expires_utc'] = verified_expires_utc
    ident['rollback_guaranteed'] = False
    if eff_mode == LAB_AUTHORITY_MODE_DISPOSABLE_FULL:
        ident['host_isolation_model'] = 'proxmox_network_and_vm_boundary_only'
    if verified_meta is not None:
        ident['network_isolation_attestation'] = verified_meta
        ident['network_isolation_receipt'] = copy.deepcopy(network_isolation_receipt)
        if verified_pubkey_pem is not None:
            ident['trusted_verifier_public_key_pem'] = verified_pubkey_pem
        if trusted_verifier_public_key_path is not None:
            ident['trusted_verifier_public_key_path'] = str(trusted_verifier_public_key_path)
    elif isinstance(network_isolation_attestation, dict):
        ident['network_isolation_attestation'] = redact_audit_payload(network_isolation_attestation)
    # Informational metadata ONLY — never part of trust equivalence alone.
    ident['display_label'] = str(display_label or '')[:120]
    if isinstance(proxmox_vm_hint, dict):
        ident['proxmox_vm_hint'] = {
            'node': str(proxmox_vm_hint.get('node', ''))[:64],
            'vmid': canonical_hint_vmid,
            'name': str(proxmox_vm_hint.get('name', proxmox_vm_hint.get('last_observed_name', '')))[:120],
            'hypervisor_control_granted': False,
        }
    return ident


def guest_identity_from_lab_selection(selection: dict, *, guest_os_family: str | None = None,
                                      transport_kind: str = 'worker_hmac_rpc',
                                      ssh_host_key_sha256: str | None = None,
                                      guest_network_isolation_verified: bool | None = None,
                                      network_isolation_attestation: dict | None = None,
                                      network_isolation_receipt: dict | None = None,
                                      trusted_verifier_public_key_pem: str | None = None,
                                      trusted_verifier_public_key_path: str | Path | None = None,
                                      expected_network_perimeter_id: str | None = None,
                                      expected_proxmox_mgmt_cidr: str | None = None,
                                      expected_verifier_pubkey_sha256: str | None = None,
                                      expected_measurer_pubkey_sha256: str | None = None,
                                      lab_authority_mode: str = LAB_AUTHORITY_MODE_ADVANCED_ATTESTED,
                                      require_live_probe: bool = True,
                                      display_label: str = '',
                                      proxmox_vm_hint: dict | None = None) -> dict:
    """Extract immutable guest identity from a verified `lab_selection` dict."""
    if not isinstance(selection, dict):
        raise PrivilegeDenied('no_selected_lab', 'Seçili LAB bulunamadı')
    binding = selection.get('binding') if 'binding' in selection else selection
    if not isinstance(binding, dict) or not isinstance(binding.get('worker'), dict):
        raise PrivilegeDenied('no_selected_lab', 'Doğrulanmış LAB Worker bağlaması eksik')
    w = binding['worker']
    fam = guest_os_family
    if not fam:
        raw_os = str(w.get('os') or '').lower()
        fam = 'windows' if 'win' in raw_os else ('linux' if 'linux' in raw_os else 'unknown')
    net_iso = bool(guest_network_isolation_verified is True)
    return build_immutable_guest_identity(
        lab_id=binding.get('lab_id', ''),
        enrollment_sha256=binding.get('enrollment_sha256', ''),
        worker_id=w.get('worker_id', ''),
        machine_id=w.get('machine_id', ''),
        worker_manifest_sha256=w.get('manifest_sha256', ''),
        guest_os_family=fam,
        transport_kind=transport_kind,
        ssh_host_key_sha256=ssh_host_key_sha256,
        worker_authenticated=True,
        guest_network_isolation_verified=net_iso,
        network_isolation_attestation=network_isolation_attestation,
        network_isolation_receipt=network_isolation_receipt,
        trusted_verifier_public_key_pem=trusted_verifier_public_key_pem,
        trusted_verifier_public_key_path=trusted_verifier_public_key_path,
        expected_network_perimeter_id=expected_network_perimeter_id,
        expected_proxmox_mgmt_cidr=expected_proxmox_mgmt_cidr,
        expected_verifier_pubkey_sha256=expected_verifier_pubkey_sha256,
        expected_measurer_pubkey_sha256=expected_measurer_pubkey_sha256,
        lab_authority_mode=lab_authority_mode,
        require_live_probe=bool(require_live_probe),
        display_label=display_label or str(selection.get('label', '')),
        proxmox_vm_hint=proxmox_vm_hint,
    )


def validate_isolated_dev_workspace(
    workspace_root,
    *,
    workspace_kind: str = 'isolated_dev_copy',
    protected_main_roots=(),
) -> dict:
    """Validate and pin ONE explicitly approved isolated development worktree/copy.

    Hard-denies original main checkout, installed stable REHKC, prior acceptance archives,
    sibling LABs, host secrets (~/.codex, ~/.ssh, ~/.gnupg, ~/.config, etc.), and system roots.
    Pins canonical path AND (st_dev, st_ino) to detect directory swap attacks.
    """
    if workspace_kind not in VALID_WORKSPACE_KINDS:
        raise PrivilegeDenied('invalid_workspace_kind', f'Geçersiz çalışma alanı türü: {workspace_kind!r}')
    if not isinstance(workspace_root, (str, Path)) or not str(workspace_root).strip():
        raise PrivilegeDenied('no_isolated_workspace', 'Onaylı izole geliştirme worktree/kopya dizini seçilmelidir')
    raw_path = Path(str(workspace_root))
    fd, st = _open_dir_nofollow(raw_path)
    os.close(fd)
    resolved = raw_path.resolve(strict=True)
    res_str = str(resolved)
    res_low = res_str.lower()

    if resolved == Path('/'):
        raise PrivilegeDenied('workspace_denied', 'Kök dosya sistemi (/) geliştirme alanı olamaz')
    home = Path.home().resolve()
    if resolved == home:
        raise PrivilegeDenied('workspace_denied', 'Kullanıcı ana dizini ($HOME) doğrudan geliştirme alanı olamaz')
    for sys_root in _FORBIDDEN_SYSTEM_ROOTS:
        sr = Path(sys_root)
        if resolved == sr or _is_subpath(resolved, sr):
            raise PrivilegeDenied('workspace_denied', f'Sistem dizini geliştirme alanı olamaz: {res_str}')
    for rel_bad in _FORBIDDEN_HOME_REL:
        bad_dir = (home / rel_bad).resolve()
        if resolved == bad_dir or _is_subpath(resolved, bad_dir) or _is_subpath(bad_dir, resolved):
            raise PrivilegeDenied('workspace_denied', f'Korunan kurulum/sır/yapılandırma dizini reddedildi: {rel_bad}')
    for tok in _FORBIDDEN_PATH_TOKENS:
        if tok in res_low:
            raise PrivilegeDenied('workspace_denied', f'Korunan arşiv/sınır yolu geliştirme alanı olamaz ({tok})')

    all_protected = list(DEFAULT_PROTECTED_MAIN_ROOTS) + [str(p) for p in (protected_main_roots or ()) if p]
    for prot in all_protected:
        try:
            prot_res = Path(prot).resolve()
        except OSError:
            continue
        if resolved == prot_res or _is_subpath(resolved, prot_res) or _is_subpath(prot_res, resolved):
            raise PrivilegeDenied(
                'workspace_is_protected_main',
                f'Orijinal main/korunan depo kopyası geliştirme hedefi olamaz; ayrı izole worktree/kopya seçin: {res_str}',
            )

    # Check if this directory looks like a git worktree vs isolated copy when workspace_kind == isolated_git_worktree
    base_commit_sha = None
    git_marker = resolved / '.git'
    if workspace_kind == 'isolated_git_worktree':
        # A linked git worktree has a `.git` FILE (not a primary `.git` directory of main checkout).
        if not git_marker.exists():
            raise PrivilegeDenied(
                'not_isolated_worktree',
                'isolated_git_worktree türü için geçerli bir git worktree (.git dosyası) gereklidir',
            )
        if git_marker.is_dir():
            raise PrivilegeDenied(
                'primary_repo_not_isolated_worktree',
                'Ana git deposu (.git dizini) doğrudan hedef alınamaz; izole git worktree veya ayrı kopya kullanın',
            )

    core = {
        'workspace_root': res_str,
        'workspace_kind': workspace_kind,
        'workspace_dev': int(st.st_dev),
        'workspace_ino': int(st.st_ino),
    }
    out = dict(core)
    out['workspace_sha256'] = fingerprint(core)
    out['base_commit_sha'] = base_commit_sha
    return out


def verify_workspace_inode_unchanged(pinned_workspace: dict) -> Path:
    """Re-verify the isolated workspace directory exists without symlinks and has identical (dev, ino)."""
    if not isinstance(pinned_workspace, dict) or not pinned_workspace.get('workspace_root'):
        raise PrivilegeDenied('invalid_workspace', 'Sabitlenmiş çalışma alanı bilgisi eksik')
    root = Path(pinned_workspace['workspace_root'])
    fd, st = _open_dir_nofollow(root)
    os.close(fd)
    if int(st.st_dev) != pinned_workspace.get('workspace_dev') or int(st.st_ino) != pinned_workspace.get('workspace_ino'):
        raise PrivilegeDenied(
            'workspace_swapped',
            'İzole çalışma alanı dizini (dev/inode) yetkilendirme sonrası değişti; işlem reddedildi',
        )
    return root.resolve(strict=True)


class PrivilegeGrantManager:
    """Authoritative run-bound privilege grant issuer, enforcer, revoker, and durable SQLite auditor.

    Live grants are held strictly in memory bound to `process_boot_nonce` and active run lifecycle.
    SQLite stores ONLY the tamper-evident redacted audit trail, monotonic epoch counter, revocation
    flags, and Yardımcı Mühendis development requests — NEVER auto-restoring live privilege!
    """

    def __init__(self, db_path, *, process_boot_nonce=None, evidence_store=None):
        raw_p = Path(db_path)
        if raw_p.is_symlink():
            raise PrivilegeDenied('symlink_escape', f'Symlink denetim veritabanı reddedildi: {raw_p}')
        if raw_p.parent.exists() and raw_p.parent.is_symlink():
            raise PrivilegeDenied('symlink_escape', f'Symlink denetim dizini reddedildi: {raw_p.parent}')
        self.db_path = raw_p.resolve()
        self.db_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            os.chmod(self.db_path.parent, 0o700)
        except OSError:
            pass
        self.process_boot_nonce = process_boot_nonce or PROCESS_BOOT_NONCE
        self._evidence_store = evidence_store
        self._lock = threading.RLock()
        self._db = sqlite3.connect(str(self.db_path), check_same_thread=False)
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass
        self._db.row_factory = sqlite3.Row
        self._db.execute('PRAGMA busy_timeout=5000')
        self._db.execute('PRAGMA synchronous=FULL')
        self._init_schema()
        # Live in-memory state (ALWAYS starts EMPTY -> DEFAULT OFF on every fresh process/instance!)
        self._active_by_slot = {}    # (grant_type, run_id) -> grant_dict
        self._grants_by_id = {}      # grant_id -> grant_dict
        self._inflight = {}          # grant_id -> {op_id: cancel_fn}
        self._queued = {}            # grant_id -> {op_id: cancel_fn}

    def _init_schema(self):
        with self._lock:
            self._db.executescript('''
                BEGIN IMMEDIATE;
                CREATE TABLE IF NOT EXISTS privilege_grant_epochs (
                    run_id TEXT PRIMARY KEY,
                    epoch INTEGER NOT NULL DEFAULT 0,
                    updated_utc REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS privilege_grant_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    grant_id TEXT,
                    grant_type TEXT,
                    event_kind TEXT NOT NULL,
                    approval_epoch INTEGER NOT NULL DEFAULT 0,
                    actor TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    created_utc REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS privilege_revocations (
                    grant_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    grant_type TEXT NOT NULL,
                    revoked_epoch INTEGER NOT NULL,
                    reason TEXT NOT NULL,
                    revoked_utc REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS engineer_dev_requests (
                    request_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    target_sha256 TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    created_utc REAL NOT NULL,
                    resolved_utc REAL,
                    resolution_reason TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_pge_run ON privilege_grant_events(run_id, seq);
                CREATE INDEX IF NOT EXISTS idx_pge_grant ON privilege_grant_events(grant_id, seq);
                CREATE INDEX IF NOT EXISTS idx_edr_run ON engineer_dev_requests(run_id, created_utc);
                COMMIT;
            ''')

    def close(self):
        with self._lock:
            # Closing/tearing down process revokes in-memory handles cleanly.
            self._active_by_slot.clear()
            self._inflight.clear()
            self._queued.clear()
            try:
                self._db.close()
            except Exception:
                pass

    def _next_epoch(self, run_id: str) -> int:
        now = time.time()
        row = self._db.execute(
            'SELECT epoch FROM privilege_grant_epochs WHERE run_id=?', (run_id,),
        ).fetchone()
        nxt = (int(row['epoch']) + 1) if row is not None else 1
        self._db.execute(
            'INSERT OR REPLACE INTO privilege_grant_epochs(run_id, epoch, updated_utc) VALUES(?,?,?)',
            (run_id, nxt, now),
        )
        return nxt

    def current_epoch(self, run_id: str) -> int:
        with self._lock:
            row = self._db.execute(
                'SELECT epoch FROM privilege_grant_epochs WHERE run_id=?', (run_id,),
            ).fetchone()
            return int(row['epoch']) if row is not None else 0

    def _record_event_locked(self, run_id: str, grant_id, grant_type, event_kind: str,
                             approval_epoch: int, actor: str, payload: dict, *, target_sha256=None):
        redacted = redact_audit_payload(payload)
        encoded = canonical(redacted)
        digest = fingerprint(redacted)
        now = time.time()
        cur = self._db.execute(
            'INSERT INTO privilege_grant_events '
            '(run_id, grant_id, grant_type, event_kind, approval_epoch, actor, payload_json, payload_sha256, created_utc) '
            'VALUES(?,?,?,?,?,?,?,?,?)',
            (run_id, grant_id, grant_type, event_kind, int(approval_epoch), str(actor), encoded, digest, now),
        )
        seq = cur.lastrowid
        if self._evidence_store is not None and isinstance(target_sha256, str) and _HEX64.fullmatch(target_sha256):
            try:
                self._evidence_store.append(
                    run_id, target_sha256, 'privilege-enforcer', f'privilege_{event_kind}', redacted, [],
                )
            except Exception:
                pass
        return seq

    def record_audit_event(self, run_id: str, grant_id, grant_type, event_kind: str,
                           payload: dict, *, approval_epoch: int = 0, actor: str = 'enforcer',
                           target_sha256=None):
        with self._lock:
            self._db.execute('BEGIN IMMEDIATE')
            try:
                seq = self._record_event_locked(
                    run_id, grant_id, grant_type, event_kind, approval_epoch, actor, payload,
                    target_sha256=target_sha256,
                )
                self._db.commit()
                return seq
            except BaseException:
                self._db.rollback()
                raise

    @staticmethod
    def _validate_common_issue_inputs(run_id, target_sha256, reason, consent_acknowledged,
                                      gesture_source, actor, run_lifecycle_fence, ttl_seconds, run_state):
        if not isinstance(run_id, str) or not _HEX32.fullmatch(run_id):
            raise PrivilegeDenied('invalid_run_id', 'Geçerli aktif 32-hex run_id gereklidir')
        if not isinstance(target_sha256, str) or not _HEX64.fullmatch(target_sha256):
            raise PrivilegeDenied('invalid_target_sha256', 'Geçerli 64-hex target_sha256 gereklidir')
        if run_state not in ACTIVE_RUN_STATES:
            raise PrivilegeDenied(
                'run_not_active',
                f'Etkin olmayan görev durumunda ({run_state}) yetki verilemez',
            )
        if actor != 'operator':
            raise PrivilegeDenied('non_operator_actor', f'Yalnız operatör yetki verebilir (alınan: {actor!r})')
        if gesture_source in FORBIDDEN_AUTO_SOURCES or gesture_source not in ALLOWED_OPERATOR_GESTURE_SOURCES:
            raise PrivilegeDenied(
                'auto_grant_forbidden',
                f'Otomatik veya model/profil/yedek kaynaklı yetki açılması yasaktır ({gesture_source!r})',
            )
        if consent_acknowledged is not True:
            raise PrivilegeDenied('consent_not_acknowledged', 'Açık operatör onay bildirimi işaretlenmeden yetki verilemez')
        if not isinstance(reason, str) or not 3 <= len(reason.strip()) <= 500:
            raise PrivilegeDenied('invalid_reason', 'Yetki gerekçesi 3–500 karakter olmalıdır')
        if type(run_lifecycle_fence) is not int or run_lifecycle_fence < 1:
            raise PrivilegeDenied('invalid_lifecycle_fence', 'Geçerli görev yaşam döngüsü çiti (fence >= 1) gerekli')
        if type(ttl_seconds) is not int or not MIN_GRANT_TTL_SECONDS <= ttl_seconds <= MAX_GRANT_TTL_SECONDS:
            raise PrivilegeDenied(
                'invalid_ttl',
                f'Yetki süresi {MIN_GRANT_TTL_SECONDS}–{MAX_GRANT_TTL_SECONDS} saniye aralığında olmalıdır',
            )

    def issue_lab_full_grant(
        self,
        *,
        run_id: str,
        target_sha256: str,
        guest_identity: dict,
        reason: str,
        consent_acknowledged: bool,
        gesture_source: str,
        actor: str = 'operator',
        run_lifecycle_fence: int = 1,
        ttl_seconds: int = DEFAULT_GRANT_TTL_SECONDS,
        run_state: str = 'active',
        require_live_probe: bool = True,
        now=None,
    ) -> dict:
        """Issue an operator-confirmed run-bound `Seçili LAB'da Tam Yetki` grant."""
        self._validate_common_issue_inputs(
            run_id, target_sha256, reason, consent_acknowledged, gesture_source,
            actor, run_lifecycle_fence, ttl_seconds, run_state,
        )
        if not isinstance(guest_identity, dict) or not guest_identity.get('guest_identity_sha256'):
            raise PrivilegeDenied('no_selected_lab', 'Değişmez konuk VM kimliği doğrulanmadan LAB tam yetkisi açılamaz')
        # Re-validate guest identity immutably (never trust pre-computed digest blindly).
        att_meta = (
            guest_identity.get('network_isolation_attestation')
            if isinstance(guest_identity.get('network_isolation_attestation'), dict)
            else {}
        )
        # S6E-F05: If loaded from a verifier key file with recorded (st_dev, st_ino, sha256) pin,
        # verify the pinned file was NOT swapped/mutated on disk before issuing the grant!
        file_pin = att_meta.get('public_key_file_pin') if isinstance(att_meta.get('public_key_file_pin'), dict) else None
        if guest_identity.get('guest_network_isolation_verified') and file_pin and file_pin.get('path'):
            from rea_lab_guest_privilege import _load_trusted_verifier_pubkey
            _, disk_sha, _, disk_pin = _load_trusted_verifier_pubkey(None, file_pin['path'])
            if (not disk_pin
                    or disk_pin['st_dev'] != file_pin.get('st_dev')
                    or disk_pin['st_ino'] != file_pin.get('st_ino')
                    or not hmac.compare_digest(disk_sha, str(file_pin.get('sha256') or ''))):
                raise PrivilegeDenied(
                    'verifier_key_file_mutated',
                    'Sabitlenen doğrulayıcı genel anahtar dosyası (dev/inode/SHA-256) doğrulama sonrası değiştirildi',
                )
        eff_mode = guest_identity.get('lab_authority_mode') or LAB_AUTHORITY_MODE_ADVANCED_ATTESTED
        verified_guest = build_immutable_guest_identity(
            lab_id=guest_identity.get('lab_id', ''),
            enrollment_sha256=guest_identity.get('enrollment_sha256', ''),
            worker_id=guest_identity.get('worker_id', ''),
            machine_id=guest_identity.get('machine_id', ''),
            worker_manifest_sha256=guest_identity.get('worker_manifest_sha256', ''),
            guest_os_family=guest_identity.get('guest_os_family', ''),
            transport_kind=guest_identity.get('transport_kind', ''),
            ssh_host_key_sha256=guest_identity.get('ssh_host_key_sha256'),
            worker_authenticated=True,
            guest_network_isolation_verified=bool(guest_identity.get('guest_network_isolation_verified', False)),
            network_isolation_attestation=guest_identity.get('network_isolation_attestation'),
            network_isolation_receipt=guest_identity.get('network_isolation_receipt'),
            trusted_verifier_public_key_pem=guest_identity.get('trusted_verifier_public_key_pem'),
            trusted_verifier_public_key_path=(
                None if guest_identity.get('trusted_verifier_public_key_pem') is not None
                else guest_identity.get('trusted_verifier_public_key_path')
            ),
            expected_network_perimeter_id=att_meta.get('network_perimeter_id') if guest_identity.get('guest_network_isolation_verified') else None,
            expected_proxmox_mgmt_cidr=att_meta.get('proxmox_mgmt_cidr') if guest_identity.get('guest_network_isolation_verified') else None,
            expected_verifier_pubkey_sha256=att_meta.get('public_key_sha256') if guest_identity.get('guest_network_isolation_verified') else None,
            expected_measurer_pubkey_sha256=att_meta.get('measurer_public_key_sha256') if guest_identity.get('guest_network_isolation_verified') else None,
            lab_authority_mode=eff_mode,
            require_live_probe=bool(require_live_probe),
            display_label=guest_identity.get('display_label', ''),
            proxmox_vm_hint=guest_identity.get('proxmox_vm_hint'),
            now=now,
        )
        if verified_guest['guest_identity_sha256'] != guest_identity.get('guest_identity_sha256'):
            raise PrivilegeDenied('guest_identity_tampered', 'Konuk kimlik özeti uyuşmuyor')

        ts = time.time() if now is None else float(now)
        with self._lock:
            # If an older grant for the same slot exists, revoke it first so only ONE active grant exists.
            prev = self._active_by_slot.get((GRANT_TYPE_LAB_FULL, run_id))
            if prev is not None and prev.get('state') == 'active':
                self.revoke_grant(prev['grant_id'], reason='superseded_by_new_operator_grant', actor=actor)

            self._db.execute('BEGIN IMMEDIATE')
            try:
                epoch = self._next_epoch(run_id)
                grant_id = uuid.uuid4().hex
                body = {
                    'schema': PRIVILEGE_GRANT_SCHEMA,
                    'grant_id': grant_id,
                    'grant_type': GRANT_TYPE_LAB_FULL,
                    'ui_title': GRANT_UI_TITLES[GRANT_TYPE_LAB_FULL],
                    'run_id': run_id,
                    'target_sha256': target_sha256,
                    'actor': actor,
                    'gesture_source': gesture_source,
                    'consent_acknowledged': True,
                    'reason': redact_secrets_in_text(reason.strip()),
                    'approval_epoch': epoch,
                    'run_lifecycle_fence': run_lifecycle_fence,
                    'process_boot_nonce': self.process_boot_nonce,
                    'guest_identity': verified_guest,
                    'capabilities': list(LAB_FULL_CAPABILITIES),
                    'hard_exclusions': list(LAB_HARD_EXCLUSIONS),
                    'issued_ts': round(ts, 6),
                    'expires_ts': round(ts + ttl_seconds, 6),
                    'issued_utc': _utc_now_iso(ts),
                    'expires_utc': _utc_now_iso(ts + ttl_seconds),
                    'persisted_live_across_restart': False,
                }
                grant = dict(body, grant_sha256=fingerprint(body), state='active', revoked_utc=None, revoked_reason=None)
                self._record_event_locked(
                    run_id, grant_id, GRANT_TYPE_LAB_FULL, 'grant_issued', epoch, actor,
                    {
                        'grant_id': grant_id,
                        'grant_sha256': grant['grant_sha256'],
                        'grant_type': GRANT_TYPE_LAB_FULL,
                        'run_id': run_id,
                        'target_sha256': target_sha256,
                        'guest_identity_sha256': verified_guest['guest_identity_sha256'],
                        'lab_id': verified_guest['lab_id'],
                        'worker_id': verified_guest['worker_id'],
                        'machine_id': verified_guest['machine_id'],
                        'guest_os_family': verified_guest['guest_os_family'],
                        'transport_kind': verified_guest['transport_kind'],
                        'reason': grant['reason'],
                        'gesture_source': gesture_source,
                        'approval_epoch': epoch,
                        'run_lifecycle_fence': run_lifecycle_fence,
                        'expires_utc': grant['expires_utc'],
                        'hard_exclusions': list(LAB_HARD_EXCLUSIONS),
                    },
                    target_sha256=target_sha256,
                )
                self._db.commit()
            except BaseException:
                self._db.rollback()
                raise
            self._grants_by_id[grant_id] = grant
            self._active_by_slot[(GRANT_TYPE_LAB_FULL, run_id)] = grant
            return copy.deepcopy(grant)

    def issue_self_dev_grant(
        self,
        *,
        run_id: str,
        target_sha256: str,
        workspace_root,
        workspace_kind: str = 'isolated_dev_copy',
        reason: str,
        consent_acknowledged: bool,
        gesture_source: str,
        actor: str = 'operator',
        run_lifecycle_fence: int = 1,
        ttl_seconds: int = DEFAULT_GRANT_TTL_SECONDS,
        run_state: str = 'active',
        protected_main_roots=(),
        os_sandbox_status: dict | None = None,
        now=None,
    ) -> dict:
        """Issue an operator-confirmed run-bound `AnkaRe'yi Geliştirme Yetkisi` grant.

        Strictly independent of `lab_full_authority`; NEVER authorizes promotion/merge/install/push.
        """
        self._validate_common_issue_inputs(
            run_id, target_sha256, reason, consent_acknowledged, gesture_source,
            actor, run_lifecycle_fence, ttl_seconds, run_state,
        )
        pinned_ws = validate_isolated_dev_workspace(
            workspace_root,
            workspace_kind=workspace_kind,
            protected_main_roots=protected_main_roots,
        )
        if os_sandbox_status is None:
            from rea_self_dev_executor import probe_os_sandbox_capability
            os_sandbox_status = probe_os_sandbox_capability()
        sandbox_avail = bool(isinstance(os_sandbox_status, dict) and os_sandbox_status.get('available'))
        enforcement_mode = 'full_os_sandbox' if sandbox_avail else 'limited_no_os_sandbox'

        ts = time.time() if now is None else float(now)
        with self._lock:
            prev = self._active_by_slot.get((GRANT_TYPE_SELF_DEV, run_id))
            if prev is not None and prev.get('state') == 'active':
                self.revoke_grant(prev['grant_id'], reason='superseded_by_new_operator_grant', actor=actor)

            self._db.execute('BEGIN IMMEDIATE')
            try:
                epoch = self._next_epoch(run_id)
                grant_id = uuid.uuid4().hex
                body = {
                    'schema': PRIVILEGE_GRANT_SCHEMA,
                    'grant_id': grant_id,
                    'grant_type': GRANT_TYPE_SELF_DEV,
                    'ui_title': GRANT_UI_TITLES[GRANT_TYPE_SELF_DEV],
                    'run_id': run_id,
                    'target_sha256': target_sha256,
                    'actor': actor,
                    'gesture_source': gesture_source,
                    'consent_acknowledged': True,
                    'reason': redact_secrets_in_text(reason.strip()),
                    'approval_epoch': epoch,
                    'run_lifecycle_fence': run_lifecycle_fence,
                    'process_boot_nonce': self.process_boot_nonce,
                    'isolated_workspace': pinned_ws,
                    'os_sandbox_available': sandbox_avail,
                    'os_sandbox_engine': os_sandbox_status.get('engine') if isinstance(os_sandbox_status, dict) else None,
                    'enforcement_mode': enforcement_mode,
                    'promotion_authorized': False,
                    'capabilities': (
                        list(SELF_DEV_CAPABILITIES) if sandbox_avail else ['isolated_source_edit']
                    ),
                    'hard_exclusions': list(SELF_DEV_HARD_EXCLUSIONS),
                    'issued_ts': round(ts, 6),
                    'expires_ts': round(ts + ttl_seconds, 6),
                    'issued_utc': _utc_now_iso(ts),
                    'expires_utc': _utc_now_iso(ts + ttl_seconds),
                    'persisted_live_across_restart': False,
                }
                grant = dict(body, grant_sha256=fingerprint(body), state='active', revoked_utc=None, revoked_reason=None)
                self._record_event_locked(
                    run_id, grant_id, GRANT_TYPE_SELF_DEV, 'grant_issued', epoch, actor,
                    {
                        'grant_id': grant_id,
                        'grant_sha256': grant['grant_sha256'],
                        'grant_type': GRANT_TYPE_SELF_DEV,
                        'run_id': run_id,
                        'target_sha256': target_sha256,
                        'workspace_root': pinned_ws['workspace_root'],
                        'workspace_kind': pinned_ws['workspace_kind'],
                        'workspace_sha256': pinned_ws['workspace_sha256'],
                        'os_sandbox_available': sandbox_avail,
                        'enforcement_mode': enforcement_mode,
                        'promotion_authorized': False,
                        'reason': grant['reason'],
                        'gesture_source': gesture_source,
                        'approval_epoch': epoch,
                        'run_lifecycle_fence': run_lifecycle_fence,
                        'expires_utc': grant['expires_utc'],
                        'hard_exclusions': list(SELF_DEV_HARD_EXCLUSIONS),
                    },
                    target_sha256=target_sha256,
                )
                self._db.commit()
            except BaseException:
                self._db.rollback()
                raise
            self._grants_by_id[grant_id] = grant
            self._active_by_slot[(GRANT_TYPE_SELF_DEV, run_id)] = grant
            return copy.deepcopy(grant)

    def _is_revoked_in_db(self, grant_id: str) -> bool:
        row = self._db.execute(
            'SELECT 1 FROM privilege_revocations WHERE grant_id=?', (grant_id,),
        ).fetchone()
        return row is not None

    def _deny_and_audit(self, run_id: str, grant_id, grant_type: str, code: str, message: str,
                        *, target_sha256=None, action_summary=None):
        try:
            self.record_audit_event(
                run_id or '0' * 32, grant_id, grant_type, 'grant_denied',
                {
                    'code': code,
                    'message': message,
                    'action': action_summary,
                },
                approval_epoch=self.current_epoch(run_id) if run_id else 0,
                actor='enforcer',
                target_sha256=target_sha256,
            )
        except Exception:
            pass
        raise PrivilegeDenied(code, message)

    def _verify_common(
        self,
        expected_type: str,
        grant_id,
        *,
        run_id: str,
        target_sha256: str,
        run_lifecycle_fence=None,
        run_state: str = 'active',
        approval_epoch=None,
        action_summary=None,
        now=None,
    ) -> dict:
        ts = time.time() if now is None else float(now)
        with self._lock:
            if not isinstance(grant_id, str) or not grant_id:
                self._deny_and_audit(
                    run_id, None, expected_type, 'default_off',
                    f'{GRANT_UI_TITLES[expected_type]} kapalı (varsayılan KAPALI; açık operatör onayı gerekli)',
                    target_sha256=target_sha256, action_summary=action_summary,
                )
            if self._is_revoked_in_db(grant_id):
                self._deny_and_audit(
                    run_id, grant_id, expected_type, 'grant_revoked',
                    'Yetki operatör tarafından iptal edildi; yeni/kuyruklu/yinelenen işlem reddedildi',
                    target_sha256=target_sha256, action_summary=action_summary,
                )
            grant = self._grants_by_id.get(grant_id)
            if grant is None:
                # Never revive grants from historical SQLite rows on restart/reopen/resume!
                self._deny_and_audit(
                    run_id, grant_id, expected_type, 'restart_requires_renewal',
                    'Canlı yetki bu süreçte etkin değil (yeniden başlatma/devam/açma yeni operatör onayı gerektirir)',
                    target_sha256=target_sha256, action_summary=action_summary,
                )
            if grant.get('grant_type') != expected_type:
                self._deny_and_audit(
                    run_id, grant_id, expected_type, 'cross_grant_bleed',
                    f'Yetki türü uyuşmazlığı: {grant.get("grant_type")!r} yetkisi {expected_type!r} yerine kullanılamaz',
                    target_sha256=target_sha256, action_summary=action_summary,
                )
            if grant.get('state') != 'active':
                self._deny_and_audit(
                    run_id, grant_id, expected_type, 'grant_not_active',
                    f'Yetki artık etkin değil (durum={grant.get("state")})',
                    target_sha256=target_sha256, action_summary=action_summary,
                )
            if grant.get('process_boot_nonce') != self.process_boot_nonce:
                self._deny_and_audit(
                    run_id, grant_id, expected_type, 'restart_requires_renewal',
                    'Süreç başlatma kimliği uyuşmuyor; yetki yeniden onay gerektirir',
                    target_sha256=target_sha256, action_summary=action_summary,
                )
            if run_state not in ACTIVE_RUN_STATES:
                self.invalidate_on_run_lifecycle_change(run_id, run_state)
                self._deny_and_audit(
                    run_id, grant_id, expected_type, 'run_not_active',
                    f'Görev yaşam döngüsü etkin değil ({run_state}); yetki sonlandırıldı',
                    target_sha256=target_sha256, action_summary=action_summary,
                )
            if grant.get('run_id') != run_id:
                self._deny_and_audit(
                    run_id, grant_id, expected_type, 'run_id_mismatch',
                    'Yetki başka bir görev/RUN kimliğine bağlı (run_id uyuşmazlığı)',
                    target_sha256=target_sha256, action_summary=action_summary,
                )
            if grant.get('target_sha256') != target_sha256:
                self._deny_and_audit(
                    run_id, grant_id, expected_type, 'target_sha256_mismatch',
                    'Yetki başka bir hedef dosya SHA-256 özetine bağlı',
                    target_sha256=target_sha256, action_summary=action_summary,
                )
            if run_lifecycle_fence is not None and grant.get('run_lifecycle_fence') != run_lifecycle_fence:
                self._deny_and_audit(
                    run_id, grant_id, expected_type, 'lifecycle_fence_mismatch',
                    'Görev yaşam döngüsü çiti (resume/restart) değişti; yeni operatör onayı gereklidir',
                    target_sha256=target_sha256, action_summary=action_summary,
                )
            if approval_epoch is not None and grant.get('approval_epoch') != approval_epoch:
                self._deny_and_audit(
                    run_id, grant_id, expected_type, 'stale_epoch',
                    'Eski/uyuşmayan onay dönemi (approval_epoch) reddedildi',
                    target_sha256=target_sha256, action_summary=action_summary,
                )
            if ts >= grant['expires_ts']:
                grant['state'] = 'expired'
                if self._active_by_slot.get((expected_type, run_id)) is grant:
                    self._active_by_slot.pop((expected_type, run_id), None)
                self.record_audit_event(
                    run_id, grant_id, expected_type, 'grant_expired',
                    {'grant_id': grant_id, 'expired_utc': grant['expires_utc']},
                    approval_epoch=grant['approval_epoch'], actor='enforcer', target_sha256=target_sha256,
                )
                self._deny_and_audit(
                    run_id, grant_id, expected_type, 'grant_expired',
                    'Yetki süresi doldu; yeni operatör onayı gereklidir',
                    target_sha256=target_sha256, action_summary=action_summary,
                )
            # Verify active slot points to this exact grant (rejects superseded/stale grants).
            slot_grant = self._active_by_slot.get((expected_type, run_id))
            if slot_grant is None or slot_grant.get('grant_id') != grant_id:
                self._deny_and_audit(
                    run_id, grant_id, expected_type, 'stale_grant',
                    'Yetki geçerliliğini yitirdi veya yenisiyle değiştirildi',
                    target_sha256=target_sha256, action_summary=action_summary,
                )
            return copy.deepcopy(grant)

    def verify_lab_full_grant(
        self,
        grant_id,
        *,
        run_id: str,
        target_sha256: str,
        guest_identity: dict,
        run_lifecycle_fence=None,
        run_state: str = 'active',
        approval_epoch=None,
        action_summary=None,
        now=None,
    ) -> dict:
        """Fail-closed enforcement check before EVERY privileged in-guest LAB operation."""
        grant = self._verify_common(
            GRANT_TYPE_LAB_FULL, grant_id,
            run_id=run_id, target_sha256=target_sha256,
            run_lifecycle_fence=run_lifecycle_fence, run_state=run_state,
            approval_epoch=approval_epoch, action_summary=action_summary, now=now,
        )
        if not isinstance(guest_identity, dict):
            self._deny_and_audit(
                run_id, grant_id, GRANT_TYPE_LAB_FULL, 'no_selected_lab',
                'Konuk VM kimliği eksik', target_sha256=target_sha256, action_summary=action_summary,
            )
        pinned = grant['guest_identity']
        # Re-compute canonical guest digest from caller-supplied live identity fields (never trust display_label/VMID).
        live_core = {
            'lab_id': guest_identity.get('lab_id'),
            'enrollment_sha256': guest_identity.get('enrollment_sha256'),
            'worker_id': guest_identity.get('worker_id'),
            'machine_id': guest_identity.get('machine_id'),
            'worker_manifest_sha256': guest_identity.get('worker_manifest_sha256'),
            'guest_os_family': guest_identity.get('guest_os_family'),
            'transport_kind': guest_identity.get('transport_kind'),
            'ssh_host_key_sha256': guest_identity.get('ssh_host_key_sha256'),
            'guest_network_isolation_verified': bool(guest_identity.get('guest_network_isolation_verified', False)),
        }
        if (guest_identity.get('lab_authority_mode') or LAB_AUTHORITY_MODE_ADVANCED_ATTESTED) == LAB_AUTHORITY_MODE_DISPOSABLE_FULL:
            live_core['lab_authority_mode'] = LAB_AUTHORITY_MODE_DISPOSABLE_FULL
        if fingerprint(live_core) != pinned['guest_identity_sha256']:
            self._deny_and_audit(
                run_id, grant_id, GRANT_TYPE_LAB_FULL, 'guest_identity_mismatch',
                'Konuk VM kimliği (lab_id/worker_id/machine_id/manifest/SSH pin) yetkilendirilen konukla uyuşmuyor',
                target_sha256=target_sha256, action_summary=action_summary,
            )
        if pinned.get('guest_network_isolation_verified') is True:
            ts_chk = time.time() if now is None else float(now)
            pinned_rsha = pinned.get('network_isolation_receipt_sha256') or ''
            live_rsha = guest_identity.get('network_isolation_receipt_sha256') or ''
            pinned_exp = int(pinned.get('network_isolation_expires_utc') or 0)
            if not pinned_rsha or live_rsha != pinned_rsha or ts_chk >= pinned_exp:
                self._deny_and_audit(
                    run_id, grant_id, GRANT_TYPE_LAB_FULL, 'guest_network_isolation_unverified',
                    'İmzalı ağ izolasyonu makbuzu süresi dolmuş veya uyuşmuyor (fail-closed)',
                    target_sha256=target_sha256, action_summary=action_summary,
                )
        return grant

    def verify_self_dev_grant(
        self,
        grant_id,
        *,
        run_id: str,
        target_sha256: str,
        workspace_root,
        run_lifecycle_fence=None,
        run_state: str = 'active',
        approval_epoch=None,
        require_os_sandbox: bool = False,
        action_summary=None,
        now=None,
    ) -> dict:
        """Fail-closed enforcement check before EVERY isolated self-dev edit or sandboxed command."""
        grant = self._verify_common(
            GRANT_TYPE_SELF_DEV, grant_id,
            run_id=run_id, target_sha256=target_sha256,
            run_lifecycle_fence=run_lifecycle_fence, run_state=run_state,
            approval_epoch=approval_epoch, action_summary=action_summary, now=now,
        )
        pinned_ws = grant['isolated_workspace']
        try:
            req_resolved = str(Path(str(workspace_root)).resolve(strict=True))
        except OSError:
            self._deny_and_audit(
                run_id, grant_id, GRANT_TYPE_SELF_DEV, 'workspace_missing',
                'Hedef çalışma alanı bulunamadı', target_sha256=target_sha256, action_summary=action_summary,
            )
        if req_resolved != pinned_ws['workspace_root']:
            self._deny_and_audit(
                run_id, grant_id, GRANT_TYPE_SELF_DEV, 'workspace_mismatch',
                'İşlem onaylı izole çalışma alanının dışındaki bir dizini hedefliyor',
                target_sha256=target_sha256, action_summary=action_summary,
            )
        try:
            verify_workspace_inode_unchanged(pinned_ws)
        except PrivilegeDenied as exc:
            self._deny_and_audit(
                run_id, grant_id, GRANT_TYPE_SELF_DEV, exc.code, str(exc),
                target_sha256=target_sha256, action_summary=action_summary,
            )
        if require_os_sandbox and not grant.get('os_sandbox_available'):
            self._deny_and_audit(
                run_id, grant_id, GRANT_TYPE_SELF_DEV, 'os_sandbox_unavailable',
                'OS düzeyinde sandbox (bubblewrap) kullanılamıyor; sınırsız kod-komut çalıştırma fail-closed engellendi',
                target_sha256=target_sha256, action_summary=action_summary,
            )
        return grant

    def register_queued(self, grant_id: str, op_id: str, cancel_fn):
        with self._lock:
            self._queued.setdefault(grant_id, {})[op_id] = cancel_fn

    def unregister_queued(self, grant_id: str, op_id: str):
        with self._lock:
            bucket = self._queued.get(grant_id)
            if bucket:
                bucket.pop(op_id, None)

    def register_inflight(self, grant_id: str, op_id: str, cancel_fn):
        with self._lock:
            self._inflight.setdefault(grant_id, {})[op_id] = cancel_fn

    def unregister_inflight(self, grant_id: str, op_id: str):
        with self._lock:
            bucket = self._inflight.get(grant_id)
            if bucket:
                bucket.pop(op_id, None)

    def revoke_grant(self, grant_id: str, *, reason: str = 'operator_revoked', actor: str = 'operator') -> dict:
        """Immediately revoke a grant, block new/queued/retry work, and best-effort cancel in-flight ops."""
        now = time.time()
        queued_cbs = []
        inflight_cbs = []
        with self._lock:
            grant = self._grants_by_id.get(grant_id)
            if grant is None:
                return {
                    'revoked': False,
                    'grant_id': grant_id,
                    'reason': 'grant_not_active_in_process',
                    'new_work_blocked': True,
                    'queued_cancelled': [],
                    'in_flight_cancel_attempted': [],
                    'cancellation_semantics': 'best_effort_local_signal_only_remote_rollback_not_guaranteed',
                    'rollback_guaranteed': False,
                }
            run_id = grant['run_id']
            gtype = grant['grant_type']
            target_sha = grant['target_sha256']
            clean_reason = redact_secrets_in_text(reason or 'operator_revoked')[:300]
            grant['state'] = 'revoked'
            grant['revoked_utc'] = _utc_now_iso(now)
            grant['revoked_reason'] = clean_reason
            if self._active_by_slot.get((gtype, run_id)) is grant:
                self._active_by_slot.pop((gtype, run_id), None)
            queued_cbs = list((self._queued.pop(grant_id, None) or {}).items())
            inflight_cbs = list((self._inflight.pop(grant_id, None) or {}).items())

            self._db.execute('BEGIN IMMEDIATE')
            try:
                new_epoch = self._next_epoch(run_id)
                self._db.execute(
                    'INSERT OR REPLACE INTO privilege_revocations '
                    '(grant_id, run_id, grant_type, revoked_epoch, reason, revoked_utc) VALUES(?,?,?,?,?,?)',
                    (grant_id, run_id, gtype, new_epoch, clean_reason, now),
                )
                self._record_event_locked(
                    run_id, grant_id, gtype, 'grant_revoked', new_epoch, actor,
                    {
                        'grant_id': grant_id,
                        'grant_type': gtype,
                        'reason': clean_reason,
                        'revoked_epoch': new_epoch,
                        'queued_count': len(queued_cbs),
                        'inflight_count': len(inflight_cbs),
                        'cancellation_semantics': 'best_effort_local_signal_only_remote_rollback_not_guaranteed',
                        'rollback_guaranteed': False,
                    },
                    target_sha256=target_sha,
                )
                self._db.commit()
            except BaseException:
                self._db.rollback()
                raise

        # Invoke queued & in-flight cancel handlers outside the DB transaction.
        queued_results = []
        for op_id, fn in queued_cbs:
            try:
                res = fn()
                queued_results.append({'op_id': op_id, 'status': 'cancelled_before_dispatch', 'detail': redact_audit_payload(res)})
            except Exception as exc:
                queued_results.append({'op_id': op_id, 'status': 'cancel_error', 'detail': redact_secrets_in_text(str(exc))[:200]})

        inflight_results = []
        for op_id, fn in inflight_cbs:
            try:
                res = fn()
                inflight_results.append({
                    'op_id': op_id,
                    'status': 'cancel_signal_sent_best_effort',
                    'rollback_guaranteed': False,
                    'detail': redact_audit_payload(res),
                })
            except Exception as exc:
                inflight_results.append({
                    'op_id': op_id,
                    'status': 'cancel_signal_error',
                    'rollback_guaranteed': False,
                    'detail': redact_secrets_in_text(str(exc))[:200],
                })

        if queued_results or inflight_results:
            self.record_audit_event(
                run_id, grant_id, gtype, 'action_cancel_requested',
                {
                    'grant_id': grant_id,
                    'queued_cancelled': queued_results,
                    'in_flight_cancel_attempted': inflight_results,
                    'cancellation_semantics': 'best_effort_local_signal_only_remote_rollback_not_guaranteed',
                    'rollback_guaranteed': False,
                },
                approval_epoch=new_epoch, actor=actor, target_sha256=target_sha,
            )

        return {
            'revoked': True,
            'grant_id': grant_id,
            'grant_type': gtype,
            'run_id': run_id,
            'revoked_epoch': new_epoch,
            'reason': clean_reason,
            'new_work_blocked': True,
            'queued_cancelled': queued_results,
            'in_flight_cancel_attempted': inflight_results,
            'cancellation_semantics': 'best_effort_local_signal_only_remote_rollback_not_guaranteed',
            'rollback_guaranteed': False,
        }

    def revoke_all_for_run(self, run_id: str, *, reason: str = 'run_ended', actor: str = 'system') -> list:
        with self._lock:
            active_ids = [
                g['grant_id']
                for (gt, rid), g in list(self._active_by_slot.items())
                if rid == run_id and g.get('state') == 'active'
            ]
        return [self.revoke_grant(gid, reason=reason, actor=actor) for gid in active_ids]

    def invalidate_on_run_lifecycle_change(self, run_id: str, new_state: str) -> list:
        """Auto-revoke live grants when a run completes, cancels, pauses, aborts, fails, or reopens."""
        if new_state in INACTIVE_RUN_STATES:
            return self.revoke_all_for_run(run_id, reason=f'run_lifecycle_{new_state}', actor='system')
        return []

    def active_grant(self, grant_type: str, run_id: str):
        """Return active in-memory grant for (grant_type, run_id), or None (default OFF)."""
        if grant_type not in VALID_GRANT_TYPES:
            return None
        with self._lock:
            g = self._active_by_slot.get((grant_type, run_id))
            if g is None or g.get('state') != 'active':
                return None
            if time.time() >= g['expires_ts']:
                g['state'] = 'expired'
                self._active_by_slot.pop((grant_type, run_id), None)
                return None
            return copy.deepcopy(g)

    def status_matrix(self, run_id: str) -> dict:
        """Report exact independent state of both privileges for a run (all 4 combinations)."""
        lab_g = self.active_grant(GRANT_TYPE_LAB_FULL, run_id) if run_id else None
        dev_g = self.active_grant(GRANT_TYPE_SELF_DEV, run_id) if run_id else None
        lab_on = lab_g is not None
        dev_on = dev_g is not None
        combo = (
            'both' if (lab_on and dev_on) else
            'lab_only' if lab_on else
            'self_dev_only' if dev_on else
            'neither'
        )
        return {
            'run_id': run_id,
            'combination': combo,
            'lab_full_authority': {
                'enabled': lab_on,
                'ui_title': GRANT_UI_TITLES[GRANT_TYPE_LAB_FULL],
                'grant_id': lab_g['grant_id'] if lab_on else None,
                'approval_epoch': lab_g['approval_epoch'] if lab_on else None,
                'guest_identity_sha256': lab_g['guest_identity']['guest_identity_sha256'] if lab_on else None,
                'machine_id': lab_g['guest_identity']['machine_id'] if lab_on else None,
                'worker_id': lab_g['guest_identity']['worker_id'] if lab_on else None,
                'expires_utc': lab_g['expires_utc'] if lab_on else None,
            },
            'ankare_self_development': {
                'enabled': dev_on,
                'ui_title': GRANT_UI_TITLES[GRANT_TYPE_SELF_DEV],
                'grant_id': dev_g['grant_id'] if dev_on else None,
                'approval_epoch': dev_g['approval_epoch'] if dev_on else None,
                'workspace_root': dev_g['isolated_workspace']['workspace_root'] if dev_on else None,
                'enforcement_mode': dev_g['enforcement_mode'] if dev_on else None,
                'promotion_authorized': False,
                'expires_utc': dev_g['expires_utc'] if dev_on else None,
            },
        }

    def export_worker_grant_token(self, grant_id: str, hmac_key: bytes, *, worker_session: str | None = None) -> dict:
        """Produce an HMAC-signed run-bound token for Worker-side enforcement verification."""
        if not isinstance(hmac_key, (bytes, bytearray)) or len(hmac_key) < 16:
            raise PrivilegeDenied('invalid_hmac_key', 'Worker HMAC anahtarı geçersiz')
        with self._lock:
            g = self._grants_by_id.get(grant_id)
            if g is None or g.get('state') != 'active' or g.get('grant_type') != GRANT_TYPE_LAB_FULL:
                raise PrivilegeDenied('grant_not_active', 'Aktif LAB tam yetkisi bulunamadı')
            gi = g['guest_identity']
            claims = {
                'schema': 'rea.worker-lab-full-grant-token/1',
                'grant_id': g['grant_id'],
                'grant_type': GRANT_TYPE_LAB_FULL,
                'grant_sha256': g['grant_sha256'],
                'run_id': g['run_id'],
                'target_sha256': g['target_sha256'],
                'actor': g['actor'],
                'gesture_source': g['gesture_source'],
                'consent_acknowledged': True,
                'approval_epoch': g['approval_epoch'],
                'run_lifecycle_fence': g['run_lifecycle_fence'],
                'process_boot_nonce': g['process_boot_nonce'],
                'guest_identity_sha256': gi['guest_identity_sha256'],
                'lab_id': gi['lab_id'],
                'enrollment_sha256': gi['enrollment_sha256'],
                'worker_id': gi['worker_id'],
                'machine_id': gi['machine_id'],
                'worker_manifest_sha256': gi['worker_manifest_sha256'],
                'worker_session': str(worker_session or ''),
                'guest_os_family': gi['guest_os_family'],
                'transport_kind': gi['transport_kind'],
                'ssh_host_key_sha256': gi['ssh_host_key_sha256'] or '',
                'guest_network_isolation_verified': bool(gi.get('guest_network_isolation_verified', False)),
                'network_isolation_receipt_sha256': str(gi.get('network_isolation_receipt_sha256') or ''),
                'network_isolation_expires_utc': int(gi.get('network_isolation_expires_utc') or 0),
                'lab_authority_mode': str(gi.get('lab_authority_mode') or LAB_AUTHORITY_MODE_ADVANCED_ATTESTED),
                'capabilities': list(g['capabilities']),
                'hard_exclusions': list(g['hard_exclusions']),
                'issued_ts': int(g['issued_ts']),
                'expires_ts': int(g['expires_ts']),
            }
            mac = hmac.new(bytes(hmac_key), canonical(claims).encode('utf-8'), hashlib.sha256).hexdigest()
            return {'claims': claims, 'mac': mac}

    def record_engineer_dev_request(
        self,
        *,
        run_id: str,
        target_sha256: str,
        proposed_feature_or_fix: str,
        reason: str,
        intended_workspace: str,
        proposed_files,
        scope_summary: str,
        requested_by: str = 'assistant-engineer',
    ) -> dict:
        """Record a Yardımcı Mühendis request to modify AnkaRe; NEVER self-approves or enables grant."""
        if not isinstance(run_id, str) or not _HEX32.fullmatch(run_id):
            raise ValueError('Geçerli 32-hex run_id gerekli')
        if not isinstance(target_sha256, str) or not _HEX64.fullmatch(target_sha256):
            raise ValueError('Geçerli 64-hex target_sha256 gerekli')
        if not isinstance(proposed_feature_or_fix, str) or not 3 <= len(proposed_feature_or_fix.strip()) <= 400:
            raise ValueError('Önerilen özellik/düzeltme açıklaması gerekli (3–400 karakter)')
        if not isinstance(reason, str) or not 3 <= len(reason.strip()) <= 600:
            raise ValueError('Gerekçe gerekli (3–600 karakter)')
        if not isinstance(intended_workspace, str) or not intended_workspace.strip():
            raise ValueError('Hedeflenen izole çalışma alanı belirtilmelidir')
        if not isinstance(proposed_files, (list, tuple)) or not 1 <= len(proposed_files) <= 32:
            raise ValueError('En az 1 önerilen dosya yolu belirtilmelidir')
        files_clean = [redact_secrets_in_text(str(f).strip())[:256] for f in proposed_files if str(f).strip()]
        if not files_clean:
            raise ValueError('Önerilen dosya listesi boş olamaz')

        req_id = uuid.uuid4().hex
        now = time.time()
        doc = {
            'schema': ENGINEER_DEV_REQUEST_SCHEMA,
            'request_id': req_id,
            'run_id': run_id,
            'target_sha256': target_sha256,
            'requested_by': str(requested_by)[:64],
            'self_approved': False,
            'auto_grant_enabled': False,
            'proposed_feature_or_fix': redact_secrets_in_text(proposed_feature_or_fix.strip()),
            'reason': redact_secrets_in_text(reason.strip()),
            'intended_workspace': redact_secrets_in_text(intended_workspace.strip()),
            'proposed_files': files_clean,
            'scope_summary': redact_secrets_in_text(str(scope_summary or '').strip())[:600],
            'status': 'pending_operator',
            'created_utc': _utc_now_iso(now),
        }
        encoded = canonical(doc)
        digest = fingerprint(doc)
        with self._lock:
            self._db.execute('BEGIN IMMEDIATE')
            try:
                self._db.execute(
                    'INSERT INTO engineer_dev_requests '
                    '(request_id, run_id, target_sha256, status, payload_json, payload_sha256, created_utc) '
                    'VALUES(?,?,?,?,?,?,?)',
                    (req_id, run_id, target_sha256, 'pending_operator', encoded, digest, now),
                )
                self._record_event_locked(
                    run_id, None, GRANT_TYPE_SELF_DEV, 'engineer_dev_request',
                    self.current_epoch(run_id), requested_by, doc, target_sha256=target_sha256,
                )
                self._db.commit()
            except BaseException:
                self._db.rollback()
                raise
        return copy.deepcopy(doc)

    def list_engineer_dev_requests(self, run_id: str | None = None) -> list:
        with self._lock:
            if run_id is not None:
                rows = self._db.execute(
                    'SELECT * FROM engineer_dev_requests WHERE run_id=? ORDER BY created_utc ASC', (run_id,),
                ).fetchall()
            else:
                rows = self._db.execute(
                    'SELECT * FROM engineer_dev_requests ORDER BY created_utc ASC',
                ).fetchall()
        out = []
        for r in rows:
            doc = json.loads(r['payload_json'])
            doc['status'] = r['status']
            doc['resolution_reason'] = r['resolution_reason']
            out.append(doc)
        return out

    def resolve_engineer_dev_request(self, request_id: str, decision: str, *, reason: str = '',
                                     actor: str = 'operator') -> dict:
        if actor != 'operator':
            raise PrivilegeDenied('non_operator_actor', 'Geliştirme isteği yalnızca operatör tarafından karara bağlanabilir')
        if decision not in ('rejected', 'acknowledged_for_manual_grant'):
            raise ValueError('Karar yalnız "rejected" veya "acknowledged_for_manual_grant" olabilir')
        now = time.time()
        clean_reason = redact_secrets_in_text(reason or decision)[:300]
        with self._lock:
            row = self._db.execute(
                'SELECT * FROM engineer_dev_requests WHERE request_id=?', (request_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f'Bilinmeyen geliştirme isteği: {request_id}')
            doc = json.loads(row['payload_json'])
            self._db.execute('BEGIN IMMEDIATE')
            try:
                self._db.execute(
                    'UPDATE engineer_dev_requests SET status=?, resolved_utc=?, resolution_reason=? WHERE request_id=?',
                    (decision, now, clean_reason, request_id),
                )
                self._record_event_locked(
                    row['run_id'], None, GRANT_TYPE_SELF_DEV, f'engineer_dev_request_{decision}',
                    self.current_epoch(row['run_id']), actor,
                    {'request_id': request_id, 'decision': decision, 'reason': clean_reason},
                    target_sha256=row['target_sha256'],
                )
                self._db.commit()
            except BaseException:
                self._db.rollback()
                raise
            doc['status'] = decision
            doc['resolution_reason'] = clean_reason
            return doc

    def read_audit_events(self, *, run_id: str | None = None, grant_id: str | None = None, limit: int = 200) -> list:
        with self._lock:
            clauses = []
            params = []
            if run_id is not None:
                clauses.append('run_id=?')
                params.append(run_id)
            if grant_id is not None:
                clauses.append('grant_id=?')
                params.append(grant_id)
            where = ('WHERE ' + ' AND '.join(clauses)) if clauses else ''
            params.append(int(limit))
            rows = self._db.execute(
                f'SELECT * FROM privilege_grant_events {where} ORDER BY seq ASC LIMIT ?', params,
            ).fetchall()
        out = []
        for r in rows:
            payload = json.loads(r['payload_json'])
            if fingerprint(payload) != r['payload_sha256']:
                raise PrivilegeDenied('audit_integrity_error', f'Denetim kaydı bütünlüğü bozulmuş (seq={r["seq"]})')
            out.append({
                'seq': r['seq'],
                'run_id': r['run_id'],
                'grant_id': r['grant_id'],
                'grant_type': r['grant_type'],
                'event_kind': r['event_kind'],
                'approval_epoch': r['approval_epoch'],
                'actor': r['actor'],
                'payload': payload,
                'payload_sha256': r['payload_sha256'],
                'created_utc': r['created_utc'],
            })
        return out

    def issue_lab_full_grant_from_trusted_lab_policy(
        self,
        *,
        run_id: str,
        target_sha256: str,
        trust_store: 'TrustedLabPolicyStore',
        enrollment_path,
        enrollment_sha256: str,
        lab_id: str,
        live_capabilities: dict,
        run_lifecycle_fence: int = 1,
        run_state: str = 'active',
        ttl_seconds: int = DEFAULT_GRANT_TTL_SECONDS,
        vmid=None,
        proxmox_vm_hint: dict | None = None,
        labels=(),
        now=None,
    ) -> dict:
        """Mint an ordinary fresh per-run, session-bound `lab_full_authority` grant from a verified per-LAB trust pin.

        - Re-verifies the 0o600 per-LAB `rea.lab-trusted-full-guest/1` record against live authenticated
          Worker capabilities, enrollment SHA-256, and protected VM114/VM116 hard guard.
        - Preserves the original Worker HMAC token schema and `ALLOWED_OPERATOR_GESTURE_SOURCES` unchanged
          by forwarding the operator's recorded explicit gesture source (`explicit_gui_operator_gesture` or
          `explicit_cli_operator_gesture`), while auditing `authorization_source='operator_trusted_lab_policy'`
          and `trusted_lab_policy_id` durably in `<job_dir>/privilege-audit.sqlite`.
        - Fails closed on untrusted, revoked, tampered, protected, or drifted LABs.
        """
        if not isinstance(trust_store, TrustedLabPolicyStore):
            raise PrivilegeDenied('invalid_trust_store', 'Geçerli TrustedLabPolicyStore gereklidir')
        record, verified_guest = trust_store.verify_for_live_worker(
            enrollment_path=enrollment_path,
            enrollment_sha256=enrollment_sha256,
            lab_id=lab_id,
            live_capabilities=live_capabilities,
            vmid=vmid,
            proxmox_vm_hint=proxmox_vm_hint,
            labels=labels,
        )
        reason = (
            f"Operator-trusted per-LAB policy ({record['trust_id'][:12]} · "
            f"lab={record['lab_id'][:12]} · os={record['guest_os_family']})"
        )
        grant = self.issue_lab_full_grant(
            run_id=run_id,
            target_sha256=target_sha256,
            guest_identity=verified_guest,
            reason=reason,
            consent_acknowledged=True,
            gesture_source=record['granted_gesture_source'],
            actor='operator',
            run_lifecycle_fence=run_lifecycle_fence,
            ttl_seconds=ttl_seconds,
            run_state=run_state,
            require_live_probe=False,
            now=now,
        )
        policy_meta = {
            'authorization_source': TRUSTED_LAB_POLICY_MODE,
            'trusted_lab_policy_id': record['trust_id'],
            'trusted_lab_policy_sha256': record['record_sha256'],
            'allowed_roles': list(record['allowed_roles']),
            'require_per_action_confirmation': False,
        }
        with self._lock:
            live = self._grants_by_id.get(grant['grant_id'])
            if live is not None:
                live.update(policy_meta)
        grant.update(policy_meta)
        self.record_audit_event(
            run_id,
            grant['grant_id'],
            GRANT_TYPE_LAB_FULL,
            'trusted_lab_policy_grant_activated',
            {
                'grant_id': grant['grant_id'],
                'trust_id': record['trust_id'],
                'trust_record_sha256': record['record_sha256'],
                'enrollment_sha256': record['enrollment_sha256'],
                'lab_id': record['lab_id'],
                'worker_id': record['worker_id'],
                'machine_id': record['machine_id'],
                'worker_manifest_sha256': record['worker_manifest_sha256'],
                'guest_os_family': record['guest_os_family'],
                'allowed_roles': list(record['allowed_roles']),
                'require_per_action_confirmation': False,
                'rollback_guaranteed': False,
            },
            approval_epoch=grant['approval_epoch'],
            actor='operator',
            target_sha256=target_sha256,
        )
        return grant


def _trusted_lab_default_dir() -> Path:
    from rehkc_paths import config_dir
    return config_dir() / 'lab-trust'


def _assert_no_embedded_secrets_in_record(doc: dict):
    """Reject accidental credential/key material inside a secret-free trust pin record."""
    raw = canonical(doc)
    redacted = redact_secrets_in_text(raw)
    if redacted != raw:
        raise PrivilegeDenied(
            'secret_in_trust_record',
            'Kalıcı LAB güven kaydı sır/anahtar/parola içeremez (secret-free zorunludur)',
        )


class TrustedLabPolicyStore:
    """Private 0o700/0o600 per-LAB persistent trust store (`rea.lab-trusted-full-guest/1`).

    Security model (honest semantics):
    - `record_sha256` is an integrity checksum against accidental edits or partial writes — NOT
      cryptographic authenticity against a malicious local admin with root/UID access.
    - Actual trust rests on local operator OS account boundaries, private `0o700`/`0o600`
      permissions (`O_NOFOLLOW`), explicit first-attach operator gesture, protected VM114/VM116
      denylist, and fresh live authenticated Worker TLS/HMAC identity verification on every attach.
    - Strictly per pinned LAB (`<enrollment_sha256>.json`); zero global 'trust all labs' wildcard.
    """

    def __init__(self, directory=None):
        self.directory = Path(directory) if directory is not None else _trusted_lab_default_dir()

    def _ensure_private_dir(self) -> Path:
        raw = self.directory
        if raw.exists() and raw.is_symlink():
            raise PrivilegeDenied('symlink_escape', f'Symlink LAB güven dizini reddedildi: {raw}')
        for anc in (raw, *raw.parents):
            if anc.exists() and anc.is_symlink():
                raise PrivilegeDenied('symlink_escape', f'Symlink üst dizini reddedildi: {anc}')
        raw.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            os.chmod(raw, 0o700)
        except OSError:
            pass
        st = os.lstat(raw)
        if not stat.S_ISDIR(st.st_mode):
            raise PrivilegeDenied('invalid_path', f'LAB güven yolu dizin değil: {raw}')
        if os.name == 'posix' and (st.st_mode & 0o077) != 0:
            raise PrivilegeDenied('unsafe_permissions', f'LAB güven dizini izinleri 0700 olmalıdır: {raw}')
        return raw.resolve(strict=True)

    def _record_path(self, enrollment_sha256: str) -> Path:
        if not isinstance(enrollment_sha256, str) or not _HEX64.fullmatch(enrollment_sha256):
            raise PrivilegeDenied('invalid_enrollment_sha256', 'Geçerli 64-hex enrollment_sha256 gereklidir')
        return self.directory / f'{enrollment_sha256}.json'

    def _atomic_write_record(self, path: Path, doc: dict):
        parent = self._ensure_private_dir()
        target = parent / path.name
        if target.exists() and target.is_symlink():
            raise PrivilegeDenied('symlink_escape', f'Symlink güven kaydı reddedildi: {target}')
        _assert_no_embedded_secrets_in_record(doc)
        payload = (canonical(doc) + '\n').encode('utf-8')
        tmp_name = f'.tmp-trust-{uuid.uuid4().hex}.json'
        tmp_path = parent / tmp_name
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, 'O_NOFOLLOW'):
            flags |= os.O_NOFOLLOW
        fd = os.open(str(tmp_path), flags, 0o600)
        try:
            os.chmod(tmp_path, 0o600)
            with os.fdopen(fd, 'wb') as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(str(tmp_path), str(target))
            os.chmod(target, 0o600)
        except BaseException:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    @staticmethod
    def _validate_record_structure(doc: dict, expected_sha256: str) -> dict:
        if not isinstance(doc, dict):
            raise PrivilegeDenied('trusted_lab_corrupt', 'Kalıcı LAB güven kaydı geçersiz JSON nesnesi')
        if doc.get('schema') != TRUSTED_LAB_POLICY_SCHEMA:
            raise PrivilegeDenied('trusted_lab_corrupt', f"Desteklenmeyen LAB güven şeması: {doc.get('schema')!r}")
        if doc.get('mode') != TRUSTED_LAB_POLICY_MODE:
            raise PrivilegeDenied('trusted_lab_corrupt', f"Desteklenmeyen LAB güven modu: {doc.get('mode')!r}")
        rec_sha = doc.get('record_sha256')
        body = {k: v for k, v in doc.items() if k != 'record_sha256'}
        if not isinstance(rec_sha, str) or not _HEX64.fullmatch(rec_sha) or not hmac.compare_digest(rec_sha, fingerprint(body)):
            raise PrivilegeDenied('trusted_lab_tampered', 'Kalıcı LAB güven kaydı bütünlük özeti uyuşmuyor')
        if doc.get('enrollment_sha256') != expected_sha256:
            raise PrivilegeDenied('trusted_lab_tampered', 'Güven kaydı enrollment_sha256 değeri dosya adıyla uyuşmuyor')
        if not isinstance(doc.get('trust_id'), str) or not _HEX32.fullmatch(doc['trust_id']):
            raise PrivilegeDenied('trusted_lab_corrupt', 'Geçersiz trust_id')
        for field in ('lab_id', 'worker_id', 'machine_id'):
            if not isinstance(doc.get(field), str) or not _HEX32.fullmatch(doc[field]):
                raise PrivilegeDenied('trusted_lab_corrupt', f'Geçersiz {field}')
        if not isinstance(doc.get('worker_manifest_sha256'), str) or not _HEX64.fullmatch(doc['worker_manifest_sha256']):
            raise PrivilegeDenied('trusted_lab_corrupt', 'Geçersiz worker_manifest_sha256')
        if doc.get('guest_os_family') not in ('windows', 'linux'):
            raise PrivilegeDenied('trusted_lab_corrupt', f"Geçersiz guest_os_family: {doc.get('guest_os_family')!r}")
        if doc.get('granted_by') != 'operator':
            raise PrivilegeDenied('non_operator_actor', 'Güven kaydı yalnız operatör tarafından oluşturulabilir')
        gsrc = doc.get('granted_gesture_source')
        if gsrc in FORBIDDEN_AUTO_SOURCES or gsrc not in ALLOWED_OPERATOR_GESTURE_SOURCES:
            raise PrivilegeDenied('auto_grant_forbidden', f'Geçersiz güven jest kaynağı: {gsrc!r}')
        roles = doc.get('allowed_roles')
        if not isinstance(roles, list) or not roles or any(r not in TRUSTED_LAB_ALL_ROLES for r in roles):
            raise PrivilegeDenied('trusted_lab_corrupt', 'Geçersiz allowed_roles listesi')
        if type(doc.get('enabled')) is not bool:
            raise PrivilegeDenied('trusted_lab_corrupt', 'Geçersiz enabled alanı')
        assert_not_protected_lab_vm(
            vmid=doc.get('vmid'),
            labels=(doc.get('display_label') or '', doc.get('enrollment_path') or ''),
        )
        return copy.deepcopy(doc)

    def load(self, enrollment_sha256: str) -> dict | None:
        """Read and verify one per-LAB `0o600` trust record; returns None if absent, raises on tamper/unsafe mode."""
        from rea_lab_guest_privilege import open_regular_file_nofollow_dirfd

        if not isinstance(enrollment_sha256, str) or not _HEX64.fullmatch(enrollment_sha256):
            raise PrivilegeDenied('invalid_enrollment_sha256', 'Geçerli 64-hex enrollment_sha256 gereklidir')
        if not self.directory.exists():
            return None
        if self.directory.is_symlink():
            raise PrivilegeDenied('symlink_escape', f'Symlink LAB güven dizini reddedildi: {self.directory}')
        st_dir = os.lstat(self.directory)
        if os.name == 'posix' and (st_dir.st_mode & 0o077) != 0:
            raise PrivilegeDenied('unsafe_permissions', f'LAB güven dizini izinleri 0700 olmalıdır: {self.directory}')
        path = (self.directory.resolve(strict=True)) / f'{enrollment_sha256}.json'
        if not path.exists() and not path.is_symlink():
            return None
        raw, _st, _resolved = open_regular_file_nofollow_dirfd(
            path,
            max_bytes=65536,
            missing_code='trusted_lab_missing',
            unsafe_mode_code='unsafe_permissions',
            size_code='trusted_lab_corrupt',
            require_private_mode=True,
        )
        try:
            doc = json.loads(raw.decode('utf-8'))
        except Exception as exc:
            raise PrivilegeDenied('trusted_lab_corrupt', f'Kalıcı LAB güven kaydı ayrıştırılamadı: {exc}') from exc
        return self._validate_record_structure(doc, enrollment_sha256)

    def trust_lab(
        self,
        *,
        enrollment_path,
        enrollment_sha256: str,
        lab_id: str,
        worker_identity: dict,
        guest_os_family: str,
        actor: str = 'operator',
        consent_acknowledged: bool = False,
        gesture_source: str = '',
        vmid=None,
        proxmox_vm_hint: dict | None = None,
        display_label: str = '',
        labels=(),
        allowed_roles=None,
        now=None,
    ) -> dict:
        """Persist ONE explicit per-LAB full-guest trust decision at 0o600 after live disposable Worker verification."""
        if actor != 'operator':
            raise PrivilegeDenied('non_operator_actor', 'Kalıcı LAB güveni yalnız operatör tarafından verilebilir')
        if consent_acknowledged is not True:
            raise PrivilegeDenied('consent_not_acknowledged', 'Açık operatör onayı olmadan LAB güveni kaydedilemez')
        if gesture_source in FORBIDDEN_AUTO_SOURCES or gesture_source not in ALLOWED_OPERATOR_GESTURE_SOURCES:
            raise PrivilegeDenied('auto_grant_forbidden', f'Otomatik/model kaynaklı LAB güveni yasaktır ({gesture_source!r})')
        if not isinstance(enrollment_sha256, str) or not _HEX64.fullmatch(enrollment_sha256):
            raise PrivilegeDenied('invalid_enrollment_sha256', 'Geçerli 64-hex enrollment_sha256 gereklidir')
        if not isinstance(lab_id, str) or not _HEX32.fullmatch(lab_id):
            raise PrivilegeDenied('invalid_lab_id', 'Geçerli 32-hex lab_id gereklidir')
        if not isinstance(worker_identity, dict):
            raise PrivilegeDenied('no_selected_lab', 'Doğrulanmış Worker kimliği gerekli')
        w_id = worker_identity.get('worker_id', '')
        m_id = worker_identity.get('machine_id', '')
        man_sha = worker_identity.get('manifest_sha256', '')
        if not _HEX32.fullmatch(str(w_id)) or not _HEX32.fullmatch(str(m_id)) or not _HEX64.fullmatch(str(man_sha)):
            raise PrivilegeDenied('invalid_worker_identity', 'Worker kimlik pinleri (worker_id/machine_id/manifest_sha256) geçersiz')
        if m_id == 'local':
            raise PrivilegeDenied('local_host_forbidden', 'Yerel Kubuntu makinesi güvenilen LAB olarak eklenemez')
        if guest_os_family not in ('windows', 'linux'):
            raise PrivilegeDenied('unsupported_guest_os', f'Yalnız doğrulanmış Windows veya Linux LAB desteklenir ({guest_os_family!r})')

        gp = worker_identity.get('guest_privilege')
        if not (
            isinstance(gp, dict)
            and gp.get('production_backend') is True
            and gp.get('authority_mode') == LAB_AUTHORITY_MODE_DISPOSABLE_FULL
            and gp.get('disposable_guest_confirmed') is True
        ):
            raise PrivilegeDenied(
                'disposable_guest_unconfirmed',
                'Yalnız doğrulanmış tek kullanımlık (disposable_lab_full_guest) LAB Worker kalıcı güven listesine eklenebilir',
            )

        enr_path_str = ''
        if enrollment_path is not None:
            ep = Path(str(enrollment_path))
            if not ep.is_absolute():
                raise PrivilegeDenied('invalid_path', 'Enrollment yolu mutlak olmalıdır')
            if ep.is_symlink():
                raise PrivilegeDenied('symlink_escape', 'Symlink enrollment dosyası reddedildi')
            if not ep.is_file():
                raise PrivilegeDenied('missing_enrollment_file', f'Enrollment dosyası bulunamadı: {ep}')
            from rea_lab_selection import enrollment as load_enrollment
            _prof, actual_lab_id, actual_sha = load_enrollment(ep)
            if actual_sha != enrollment_sha256 or actual_lab_id != lab_id:
                raise PrivilegeDenied(
                    'enrollment_pin_mismatch',
                    'Enrollment dosyası SHA-256 veya lab_id pini değişmiş; kalıcı güven reddedildi',
                )
            enr_path_str = str(ep.resolve(strict=True))

        eff_vmid = assert_not_protected_lab_vm(
            vmid=vmid,
            labels=(display_label, enr_path_str, *(labels or ())),
            proxmox_vm_hint=proxmox_vm_hint,
        )

        roles_list = list(TRUSTED_LAB_ALL_ROLES) if allowed_roles is None else [str(r) for r in allowed_roles]
        if not roles_list or any(r not in TRUSTED_LAB_ALL_ROLES for r in roles_list):
            raise PrivilegeDenied('invalid_roles', 'Geçersiz allowed_roles listesi')

        ts = time.time() if now is None else float(now)
        body = {
            'schema': TRUSTED_LAB_POLICY_SCHEMA,
            'trust_id': uuid.uuid4().hex,
            'enabled': True,
            'mode': TRUSTED_LAB_POLICY_MODE,
            'enrollment_sha256': enrollment_sha256,
            'enrollment_path': enr_path_str,
            'lab_id': lab_id,
            'worker_id': w_id,
            'machine_id': m_id,
            'worker_manifest_sha256': man_sha,
            'guest_os_family': guest_os_family,
            'vmid': eff_vmid,
            'display_label': redact_secrets_in_text(str(display_label or '')[:120]),
            'allowed_roles': roles_list,
            'require_per_action_confirmation': False,
            'rollback_guaranteed': False,
            'granted_by': 'operator',
            'granted_gesture_source': gesture_source,
            'granted_utc': _utc_now_iso(ts),
            'revoked_utc': None,
            'revoked_reason': None,
        }
        doc = dict(body, record_sha256=fingerprint(body))
        self._atomic_write_record(self._record_path(enrollment_sha256), doc)
        return copy.deepcopy(doc)

    def revoke_lab(self, enrollment_sha256: str, *, reason: str = 'operator_revoked', actor: str = 'operator', now=None) -> dict:
        """Immediately revoke persistent trust for ONE pinned LAB (atomic 0o600 update)."""
        if actor != 'operator':
            raise PrivilegeDenied('non_operator_actor', 'Kalıcı LAB güveni yalnız operatör tarafından kaldırılabilir')
        existing = self.load(enrollment_sha256)
        if existing is None:
            return {'revoked': False, 'reason': 'not_trusted', 'enrollment_sha256': enrollment_sha256}
        ts = time.time() if now is None else float(now)
        body = {k: v for k, v in existing.items() if k != 'record_sha256'}
        body['enabled'] = False
        body['revoked_utc'] = _utc_now_iso(ts)
        body['revoked_reason'] = redact_secrets_in_text(str(reason or 'operator_revoked'))[:300]
        doc = dict(body, record_sha256=fingerprint(body))
        self._atomic_write_record(self._record_path(enrollment_sha256), doc)
        return {
            'revoked': True,
            'trust_id': doc['trust_id'],
            'enrollment_sha256': enrollment_sha256,
            'revoked_utc': doc['revoked_utc'],
            'reason': body['revoked_reason'],
        }

    def verify_for_live_worker(
        self,
        *,
        enrollment_path=None,
        enrollment_sha256: str,
        lab_id: str,
        live_capabilities: dict,
        vmid=None,
        proxmox_vm_hint: dict | None = None,
        labels=(),
    ) -> tuple[dict, dict]:
        """Verify stored per-LAB trust pin against live authenticated Worker capabilities; fail closed on ANY drift."""
        rec = self.load(enrollment_sha256)
        if rec is None:
            raise PrivilegeDenied('untrusted_lab', 'Seçili LAB kalıcı güven listesinde değil')
        if rec.get('enabled') is not True or rec.get('revoked_utc') is not None:
            raise PrivilegeDenied('trusted_lab_revoked', 'Bu LAB için kalıcı güven kaldırılmış (iptal edildi)')

        if enrollment_path is not None:
            from rea_lab_selection import enrollment as load_enrollment
            ep = Path(str(enrollment_path))
            if ep.is_symlink() or not ep.is_file():
                raise PrivilegeDenied('missing_enrollment_file', 'Enrollment dosyası erişilemiyor veya symlink')
            _prof, disk_lab_id, disk_sha = load_enrollment(ep)
            if disk_sha != enrollment_sha256 or disk_lab_id != lab_id:
                raise PrivilegeDenied('enrollment_pin_mismatch', 'Enrollment dosyası kimlik pini değişmiş (fail-closed)')

        if rec['lab_id'] != lab_id:
            raise PrivilegeDenied('trusted_lab_pin_mismatch', 'LAB kimliği (lab_id) kalıcı güven kaydıyla uyuşmuyor')
        if not isinstance(live_capabilities, dict):
            raise PrivilegeDenied('worker_capabilities_missing', 'Canlı doğrulanmış Worker yetenekleri eksik')
        w_id = live_capabilities.get('worker_id', '')
        m_id = live_capabilities.get('machine_id', '')
        man_sha = live_capabilities.get('manifest_sha256', '')
        if (w_id != rec['worker_id']
                or m_id != rec['machine_id']
                or man_sha != rec['worker_manifest_sha256']):
            raise PrivilegeDenied(
                'trusted_lab_pin_mismatch',
                'Canlı Worker kimliği (worker_id/machine_id/manifest_sha256) kalıcı güven kaydıyla uyuşmuyor',
            )
        inv = live_capabilities.get('inventory') if isinstance(live_capabilities.get('inventory'), dict) else {}
        raw_os = str(inv.get('os') or live_capabilities.get('os') or '').lower()
        live_fam = 'windows' if 'win' in raw_os else ('linux' if 'linux' in raw_os else 'unknown')
        if live_fam != rec['guest_os_family']:
            raise PrivilegeDenied(
                'trusted_lab_pin_mismatch',
                f"Canlı konuk OS ailesi ({live_fam}) kalıcı güven kaydıyla ({rec['guest_os_family']}) uyuşmuyor",
            )
        gp = live_capabilities.get('guest_privilege')
        if not (
            isinstance(gp, dict)
            and gp.get('production_backend') is True
            and gp.get('authority_mode') == LAB_AUTHORITY_MODE_DISPOSABLE_FULL
            and gp.get('disposable_guest_confirmed') is True
        ):
            raise PrivilegeDenied(
                'disposable_guest_unconfirmed',
                'Canlı Worker artık onaylı tek kullanımlık tam konuk yetkisi sunmuyor (fail-closed)',
            )

        eff_vmid = assert_not_protected_lab_vm(
            vmid=vmid if vmid is not None else rec.get('vmid'),
            labels=(rec.get('display_label') or '', *(labels or ())),
            proxmox_vm_hint=proxmox_vm_hint,
        )
        hint = copy.deepcopy(proxmox_vm_hint) if isinstance(proxmox_vm_hint, dict) else (
            {'vmid': eff_vmid} if eff_vmid is not None else None
        )
        verified_guest = build_immutable_guest_identity(
            lab_id=lab_id,
            enrollment_sha256=enrollment_sha256,
            worker_id=w_id,
            machine_id=m_id,
            worker_manifest_sha256=man_sha,
            guest_os_family=live_fam,
            transport_kind='worker_hmac_rpc',
            worker_authenticated=True,
            guest_network_isolation_verified=False,
            lab_authority_mode=LAB_AUTHORITY_MODE_DISPOSABLE_FULL,
            require_live_probe=False,
            display_label=rec.get('display_label', ''),
            proxmox_vm_hint=hint,
        )
        return rec, verified_guest

    def inspect_status(
        self,
        *,
        enrollment_sha256: str | None,
        enrollment_path=None,
        lab_id: str | None = None,
        live_capabilities: dict | None = None,
        vmid=None,
        proxmox_vm_hint: dict | None = None,
    ) -> dict:
        """Non-throwing status inspection for GUI/CLI display (always fails closed on any error)."""
        if not enrollment_sha256 or not _HEX64.fullmatch(str(enrollment_sha256)):
            return {'trusted': False, 'reason': 'no_enrollment_sha256', 'record': None}
        try:
            rec = self.load(enrollment_sha256)
        except PrivilegeDenied as exc:
            return {'trusted': False, 'reason': exc.code, 'error': str(exc), 'record': None}
        if rec is None:
            return {'trusted': False, 'reason': 'untrusted_lab', 'record': None}
        if rec.get('enabled') is not True or rec.get('revoked_utc') is not None:
            return {'trusted': False, 'reason': 'trusted_lab_revoked', 'record': rec}
        if live_capabilities is not None and lab_id:
            try:
                rec, gi = self.verify_for_live_worker(
                    enrollment_path=enrollment_path,
                    enrollment_sha256=enrollment_sha256,
                    lab_id=lab_id,
                    live_capabilities=live_capabilities,
                    vmid=vmid,
                    proxmox_vm_hint=proxmox_vm_hint,
                )
                return {'trusted': True, 'reason': 'verified_live', 'record': rec, 'guest_identity': gi}
            except PrivilegeDenied as exc:
                return {'trusted': False, 'reason': exc.code, 'error': str(exc), 'record': rec}
        return {'trusted': True, 'reason': 'stored_pin_pending_live_check', 'record': rec}

    def list_trusted(self) -> list[dict]:
        """List all valid stored per-LAB trust records (no wildcard entries)."""
        if not self.directory.exists() or self.directory.is_symlink():
            return []
        out = []
        for path in sorted(self.directory.glob('*.json')):
            if not _HEX64.fullmatch(path.stem):
                continue
            try:
                rec = self.load(path.stem)
                if rec is not None:
                    out.append(rec)
            except PrivilegeDenied:
                continue
        return out
