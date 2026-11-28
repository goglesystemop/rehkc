"""Worker-side and transport-side enforcement for full in-guest LAB authority (`lab.guest.*`).

Security & enforcement invariants:
- Every `lab.guest.*` operation (file CRUD, package install/remove, arbitrary guest command,
  OS config/services/registry, optional guest admin/root if separately available/authorized inside
  that guest) MUST carry an HMAC-verified, unrevoked, unexpired, run-bound `lab_full_authority`
  grant token matching the EXACT Worker identity (`worker_id`, `machine_id`, `manifest_sha256`),
  `run_id`, `target_sha256`, and non-stale `approval_epoch`.
- Checked at Worker RPC `submit`, re-checked at `_dispatch` before `_execute`, and checked via
  `cancel_event` during execution.
- Immediate revocation via `revoke_privilege` RPC cancels queued `lab.guest.*` operations and
  signals active in-flight cancellation events with transparent `best_effort` status.
- HONEST NETWORK-ISOLATION BOUNDARY:
  Literal forbidden-substring checks (`_HYPERVISOR_ESCAPE_PATTERNS`) are defense-in-depth hygiene
  ONLY and are NOT a real barrier against reaching Proxmox or the management network from arbitrary
  guest shell commands or networked package managers. Therefore, production guest backends
  (`LinuxGuestPrivilegeBackend`, `WindowsGuestPrivilegeBackend`) and Worker production admission
  FAIL CLOSED (`guest_network_isolation_unverified`) for `lab.guest.command_exec` and networked
  `lab.guest.package_manage` unless independently verified guest-network / management-plane
  isolation is attested on BOTH the trusted guest Worker profile AND the signed grant token.
- Production registration (`maybe_register_production_guest_privilege`) is DEFAULT OFF and ONLY
  activates on an explicitly configured `host_role == 'trusted_guest_vm'` Worker — NEVER on
  `local_host`, `proxmox_host`, `hypervisor`, or passive QGA.
"""
import base64
import copy
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import threading
import time

from rea_model_adapter import object_schema, validate
from rea_operations import Operation, canonical, fingerprint
from rea_privilege_grants import (
    ALLOWED_LAB_AUTHORITY_MODES,
    ALLOWED_OPERATOR_GESTURE_SOURCES,
    GRANT_TYPE_LAB_FULL,
    LAB_AUTHORITY_MODE_ADVANCED_ATTESTED,
    LAB_AUTHORITY_MODE_DISPOSABLE_FULL,
    LAB_HARD_EXCLUSIONS,
    PROTECTED_LAB_VMIDS,
    PrivilegeDenied,
    redact_audit_payload,
    redact_secrets_in_text,
)

GUEST_PRIVILEGE_PROFILE_SCHEMA = 'rea.lab-guest-privilege-profile/1'
NETWORK_ISOLATION_RECEIPT_SCHEMA = 'rea.network-isolation-receipt/1'
MAX_NETWORK_ISOLATION_TTL_SECONDS = 86400
MAX_LIVE_RECEIPT_TTL_SECONDS = 3600
MAX_MEASUREMENT_AGE_SECONDS = 120
ALLOWED_TRUSTED_GUEST_HOST_ROLE = 'trusted_guest_vm'
FORBIDDEN_HOST_ROLES = frozenset(('local_host', 'proxmox_host', 'hypervisor', 'qga', 'qga_passive', 'unknown', ''))
FIXTURE_NETWORK_ISOLATION_BOUNDARY = 'controlled_test_isolated_fixture'
LIVE_NETWORK_ISOLATION_BOUNDARIES = frozenset((
    'vlan_firewall_verified',
    'isolated_vswitch_no_mgmt_route',
    'host_firewall_verified_no_proxmox_mgmt',
))
ALLOWED_NETWORK_ISOLATION_BOUNDARIES = frozenset((
    *LIVE_NETWORK_ISOLATION_BOUNDARIES,
    FIXTURE_NETWORK_ISOLATION_BOUNDARY,
))
ALLOWED_INDEPENDENT_MEASUREMENT_SOURCES = frozenset((
    'hypervisor_firewall_and_drop_probe',
    'independent_vlan_probe_vantage',
))
ATTESTATION_CLASS_LIVE = 'independently_measured_live'
ATTESTATION_CLASS_FIXTURE = 'test_fixture_only'
ATTESTATION_CLASS_UNVERIFIED = 'unverified'
_HEX32 = re.compile(r'^[a-f0-9]{32}$')
_HEX64 = re.compile(r'^[a-f0-9]{64}$')
_SAFE_SERVICE_NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}$')
_SAFE_REG_KEY = re.compile(r'^(?:HKLM|HKCU|HKCR|HKU)\\[A-Za-z0-9_\\.\-\s]{1,220}$')
_SAFE_OS_SETTING_KEY = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_./:-]{0,127}$')
_SAFE_WIN_OS_SETTING_PATH = re.compile(r'^(?:(?:HKLM|HKCU):[\\/])?[A-Za-z0-9][A-Za-z0-9_.\-/\\]{0,127}$')
_SAFE_OS_SETTING_VALUE = re.compile(r'^[A-Za-z0-9_.:/@+-]{0,256}$')
_VOLATILE_GUEST_PRIVILEGE_IDENTITY_KEYS = frozenset((
    'network_isolation_verified',
    'network_isolation_boundary',
    'network_isolation_receipt_sha256',
    'network_isolation_receipt_id',
    'network_isolation_receipt_sequence',
    'network_isolation_verifier_pubkey_sha256',
    'network_isolation_expires_utc',
    'network_isolation_perimeter_id',
    'network_isolation_proxmox_mgmt_cidr',
    'network_isolation_fixture_attestation',
    'network_isolation_live_probe_performed',
    'network_isolation_attestation_classification',
    'network_isolation_failure_code',
))
MAX_GUEST_CMD_STDOUT = 131072
MAX_GUEST_CMD_STDERR = 65536
MAX_GUEST_FILE_BYTES = 262144


def static_guest_privilege_identity(identity: dict) -> dict:
    """Return the receipt-invariant static capability/identity fields hashed into `LabService.manifest`.

    Volatile attestation state (receipt hash, expiry, live/fixture probe flags, failure code)
    is intentionally excluded from `LabService.manifest` so a live Ed25519 receipt can bind
    `claims['worker_manifest_sha256'] == service.manifest` without SHA-256 circularity and
    renewing a short-TTL receipt never churns the Worker manifest.
    """
    if not isinstance(identity, dict):
        return {}
    return {
        k: copy.deepcopy(v)
        for k, v in identity.items()
        if k not in _VOLATILE_GUEST_PRIVILEGE_IDENTITY_KEYS
    }


def _ps_b64_var(var_name: str, literal_value: str) -> str:
    """Bind a literal UTF-8 string inside PowerShell via Base64 decoding (zero expression injection)."""
    if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,31}', var_name):
        raise ValueError(f'Invalid PowerShell variable name: {var_name!r}')
    b64 = base64.b64encode(literal_value.encode('utf-8')).decode('ascii')
    return f"${var_name}=[System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{b64}'))"


def _powershell_encoded_script(script_text: str) -> list[str]:
    """Encode a static PowerShell script as UTF-16LE `-EncodedCommand` argv (no shell interpolation)."""
    encoded = base64.b64encode(script_text.encode('utf-16le')).decode('ascii')
    return ['powershell.exe', '-NoProfile', '-NonInteractive', '-EncodedCommand', encoded]


def generate_verifier_keypair_pem() -> tuple[str, str]:
    """Generate an Ed25519 keypair (PEM strings) for independent network-isolation verifier / signed test fixtures."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode('ascii')
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode('ascii')
    return priv_pem, pub_pem


def public_key_sha256_from_pem(public_key_pem: str | bytes) -> str:
    """Compute canonical SHA-256 over the raw 32-byte Ed25519 public key."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    raw_pem = public_key_pem.encode('ascii') if isinstance(public_key_pem, str) else bytes(public_key_pem)
    pub = serialization.load_pem_public_key(raw_pem)
    if not isinstance(pub, Ed25519PublicKey):
        raise PrivilegeDenied('network_isolation_invalid_pubkey', 'Yalnız Ed25519 genel anahtarı desteklenir')
    raw_bytes = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw_bytes).hexdigest()


def sign_network_isolation_receipt(private_key_pem: str | bytes, claims: dict) -> dict:
    """Sign a canonical `rea.network-isolation-receipt/1` claims dict with an Ed25519 verifier private key.

    Used by optional `advanced_attested_lab` mode and offline tests. Default `disposable_lab_full_guest`
    mode does NOT require signed network-isolation receipts.
    """
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    raw_pem = private_key_pem.encode('ascii') if isinstance(private_key_pem, str) else bytes(private_key_pem)
    priv = serialization.load_pem_private_key(raw_pem, password=None)
    if not isinstance(priv, Ed25519PrivateKey):
        raise PrivilegeDenied('network_isolation_invalid_privkey', 'Yalnız Ed25519 özel anahtarı desteklenir')
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    doc_claims = copy.deepcopy(claims)
    doc_claims.setdefault('schema', NETWORK_ISOLATION_RECEIPT_SCHEMA)
    doc_claims['public_key_sha256'] = hashlib.sha256(pub_raw).hexdigest()
    sig = priv.sign(canonical(doc_claims).encode('utf-8'))
    return {
        'claims': doc_claims,
        'signature_alg': 'ed25519',
        'signature_b64': base64.b64encode(sig).decode('ascii'),
    }


def open_regular_file_nofollow_dirfd(
    path,
    *,
    max_bytes: int,
    missing_code: str,
    unsafe_mode_code: str,
    size_code: str,
    require_private_mode: bool = True,
) -> tuple[bytes, os.stat_result, Path]:
    """Safely open & read a regular file step-by-step using dir_fd + O_DIRECTORY | O_NOFOLLOW (zero TOCTOU).

    Rejects relative paths, '..' traversal, NUL/control characters, symlinked parent or leaf components,
    non-regular files, wrong UID, unsafe permissions (0o077 for private mode, 0o022 otherwise), and oversize files.
    """
    import errno as _errno

    if not isinstance(path, (str, Path)) or not str(path).strip():
        raise PrivilegeDenied(missing_code, 'Dosya yolu boş olamaz')
    raw_str = str(path)
    if '\x00' in raw_str or any(ord(ch) < 32 for ch in raw_str):
        raise PrivilegeDenied('invalid_path', 'Dosya yolunda kontrol/NUL karakteri yasaktır')
    p = Path(raw_str)
    if not p.is_absolute():
        raise PrivilegeDenied('invalid_path', 'Güven dosyası yolu mutlak olmalıdır (göreli yol yasak)')
    if '..' in p.parts:
        raise PrivilegeDenied('path_traversal', 'Dosya yolunda ".." geçişi yasaktır')
    parts = p.parts[1:]
    if not parts:
        raise PrivilegeDenied('invalid_path', 'Kök dizin normal dosya olarak okunamaz')

    dir_flags = os.O_RDONLY
    if hasattr(os, 'O_DIRECTORY'):
        dir_flags |= os.O_DIRECTORY
    if hasattr(os, 'O_NOFOLLOW'):
        dir_flags |= os.O_NOFOLLOW
    leaf_flags = os.O_RDONLY
    if hasattr(os, 'O_NOFOLLOW'):
        leaf_flags |= os.O_NOFOLLOW

    cur_fd = os.open(p.anchor or '/', os.O_RDONLY | (os.O_DIRECTORY if hasattr(os, 'O_DIRECTORY') else 0))
    fd = None
    try:
        for comp in parts[:-1]:
            try:
                nxt_fd = os.open(comp, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError as exc:
                raise PrivilegeDenied(missing_code, f'Dosya dizin bileşeni bulunamadı: {p.name}') from exc
            except OSError as exc:
                if exc.errno in (_errno.ELOOP,):
                    raise PrivilegeDenied('symlink_escape', f'Symlink dizin bileşeni reddedildi: {comp}') from exc
                if exc.errno in (_errno.ENOTDIR,):
                    # On Linux, O_DIRECTORY|O_NOFOLLOW on a symlink returns ELOOP or ENOTDIR depending on kernel/fs.
                    try:
                        st_chk = os.lstat(comp, dir_fd=cur_fd)
                        if stat.S_ISLNK(st_chk.st_mode):
                            raise PrivilegeDenied('symlink_escape', f'Symlink dizin bileşeni reddedildi: {comp}') from exc
                    except PrivilegeDenied:
                        raise
                    except OSError:
                        pass
                    raise PrivilegeDenied('invalid_path', f'Dizin beklenirken dosya/özel düğüm bulundu: {comp}') from exc
                raise PrivilegeDenied(missing_code, f'Dizin bileşeni açılamadı: {exc}') from exc
            os.close(cur_fd)
            cur_fd = nxt_fd

        leaf = parts[-1]
        try:
            fd = os.open(leaf, leaf_flags, dir_fd=cur_fd)
        except FileNotFoundError as exc:
            raise PrivilegeDenied(missing_code, f'Dosya bulunamadı: {p.name}') from exc
        except OSError as exc:
            if exc.errno in (_errno.ELOOP,):
                raise PrivilegeDenied('symlink_escape', f'Symlink dosyası reddedildi: {p.name}') from exc
            raise PrivilegeDenied(missing_code, f'Dosya açılamadı: {exc}') from exc
    finally:
        try:
            os.close(cur_fd)
        except OSError:
            pass

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PrivilegeDenied('invalid_path', 'Yalnız normal dosya kabul edilir (dizin/FIFO/aygıt reddedildi)')
        if hasattr(os, 'getuid') and st.st_uid != os.getuid():
            raise PrivilegeDenied(unsafe_mode_code, 'Dosya sahibi mevcut kullanıcı değil')
        if require_private_mode:
            if st.st_mode & 0o077:
                raise PrivilegeDenied(
                    unsafe_mode_code,
                    'Güvenilen doğrulayıcı genel anahtar dosyası yalnızca sahibe özel (0600/0400) olmalıdır',
                )
        else:
            if st.st_mode & 0o022:
                raise PrivilegeDenied(
                    unsafe_mode_code,
                    'Grup veya herkese yazılabilir güven dosyası reddedildi',
                )
        if st.st_size <= 0 or st.st_size > max_bytes:
            raise PrivilegeDenied(size_code, f'Dosya boyutu geçersiz (1–{max_bytes} bayt olmalıdır)')
        data = b''
        while len(data) <= max_bytes:
            chunk = os.read(fd, max_bytes + 1 - len(data))
            if not chunk:
                break
            data += chunk
        if not data or len(data) > max_bytes:
            raise PrivilegeDenied(size_code, f'Dosya boyutu sınırı ({max_bytes} bayt) aşıldı')
        return data, st, p
    finally:
        os.close(fd)


def classify_network_isolation_claims(claims: dict) -> dict:
    """Single canonical classifier distinguishing independently measured LIVE receipts from test fixtures.

    A receipt is classified `independently_measured_live` (`live_eligible=True`) ONLY when ALL
    live measurement-binding, approved independent source, freshness, sequence >= 1, and
    short-TTL (<= 3600s) invariants hold. Mere boolean flags NEVER qualify as live!
    """
    if not isinstance(claims, dict):
        return {'classification': ATTESTATION_CLASS_UNVERIFIED, 'live_eligible': False}
    fixture_flag = claims.get('fixture_attestation')
    live_flag = claims.get('live_network_probe_performed')
    boundary = claims.get('boundary_kind')
    if fixture_flag is True and live_flag is False and boundary == FIXTURE_NETWORK_ISOLATION_BOUNDARY:
        return {'classification': ATTESTATION_CLASS_FIXTURE, 'live_eligible': False}

    issued = claims.get('issued_utc')
    expires = claims.get('expires_utc')
    measured = claims.get('measured_utc')
    seq = claims.get('receipt_sequence')
    manifest = claims.get('worker_manifest_sha256')
    c_nonce = claims.get('challenge_nonce')
    ev_sha = claims.get('measurement_evidence_sha256')
    m_src = claims.get('measurement_source')
    m_pub_sha = claims.get('measurer_public_key_sha256')

    if (
        fixture_flag is False
        and live_flag is True
        and boundary in LIVE_NETWORK_ISOLATION_BOUNDARIES
        and isinstance(manifest, str) and _HEX64.fullmatch(manifest)
        and isinstance(c_nonce, str) and _HEX32.fullmatch(c_nonce)
        and isinstance(ev_sha, str) and _HEX64.fullmatch(ev_sha)
        and isinstance(m_pub_sha, str) and _HEX64.fullmatch(m_pub_sha)
        and isinstance(m_src, str) and m_src in ALLOWED_INDEPENDENT_MEASUREMENT_SOURCES
        and type(issued) is int and type(expires) is int
        and 1 <= (expires - issued) <= MAX_LIVE_RECEIPT_TTL_SECONDS
        and type(measured) is int
        and measured <= issued + 15
        and (issued - measured) <= MAX_MEASUREMENT_AGE_SECONDS
        and type(seq) is int and seq >= 1
    ):
        return {'classification': ATTESTATION_CLASS_LIVE, 'live_eligible': True}
    return {'classification': ATTESTATION_CLASS_UNVERIFIED, 'live_eligible': False}


def _load_trusted_verifier_pubkey(trusted_public_key_pem=None, trusted_public_key_path=None):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    file_pin = None
    if trusted_public_key_pem is not None:
        raw_pem = trusted_public_key_pem.encode('ascii') if isinstance(trusted_public_key_pem, str) else bytes(trusted_public_key_pem)
    elif trusted_public_key_path is not None and str(trusted_public_key_path).strip():
        raw_pem, st, p = open_regular_file_nofollow_dirfd(
            trusted_public_key_path,
            max_bytes=8192,
            missing_code='network_isolation_verifier_key_missing',
            unsafe_mode_code='unsafe_verifier_key_file',
            size_code='verifier_key_file_size_invalid',
            require_private_mode=True,
        )
        file_pin = {
            'path': str(p),
            'st_dev': int(st.st_dev),
            'st_ino': int(st.st_ino),
        }
    else:
        raise PrivilegeDenied(
            'network_isolation_verifier_key_missing',
            'Bağımsız güvenilen doğrulayıcı Ed25519 genel anahtarı sağlanmadı; kendi beyan edilen ağ izolasyonu kabul edilmez',
        )
    if b'PRIVATE KEY-----' in raw_pem:
        raise PrivilegeDenied(
            'private_key_in_public_slot',
            'Özel anahtar (PRIVATE KEY) genel anahtar alanına yüklenemez',
        )
    try:
        pub = serialization.load_pem_public_key(raw_pem)
    except Exception as exc:
        raise PrivilegeDenied('network_isolation_invalid_pubkey', f'Geçersiz doğrulayıcı genel anahtarı: {exc}') from exc
    if not isinstance(pub, Ed25519PublicKey):
        raise PrivilegeDenied('network_isolation_invalid_pubkey', 'Yalnız Ed25519 genel anahtarı desteklenir')
    pub_raw = pub.public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
    pub_sha = hashlib.sha256(pub_raw).hexdigest()
    if file_pin is not None:
        file_pin['sha256'] = pub_sha
    return pub, pub_sha, raw_pem.decode('ascii'), file_pin


def verify_network_isolation_receipt(
    receipt,
    *,
    trusted_public_key_pem=None,
    trusted_public_key_path=None,
    expected_machine_id: str,
    expected_os_family: str,
    expected_ssh_host_key_sha256: str | None = None,
    expected_worker_manifest_sha256: str | None = None,
    expected_network_perimeter_id: str | None = None,
    expected_public_key_sha256: str | None = None,
    expected_measurer_public_key_sha256: str | None = None,
    expected_proxmox_mgmt_cidr: str | None = None,
    max_ttl_seconds: int | None = None,
    require_live_probe: bool = False,
    now=None,
) -> dict:
    """Cryptographically verify a signed, time-bounded `rea.network-isolation-receipt/1` attestation.

    NEVER accepts self-declared booleans, arbitrary hash strings, untrusted embedded keys, or
    unmeasured live receipts. When `require_live_probe=True`, enforces ONE canonical strict live
    measurement-binding contract: `challenge_nonce` (32-hex), `measurement_evidence_sha256` (64-hex),
    `measurer_public_key_sha256` (64-hex), approved independent `measurement_source`, fresh
    `measured_utc`, `receipt_sequence >= 1`, `worker_manifest_sha256` (64-hex), and TTL <= 3600s.
    """
    import base64
    import ipaddress
    from cryptography.exceptions import InvalidSignature

    pub, pub_sha, pub_pem_str, file_pin = _load_trusted_verifier_pubkey(trusted_public_key_pem, trusted_public_key_path)
    if expected_public_key_sha256 is not None and str(expected_public_key_sha256).strip():
        pin = str(expected_public_key_sha256).strip().lower()
        if not _HEX64.fullmatch(pin):
            raise PrivilegeDenied('network_isolation_pubkey_pin_invalid', 'Beklenen genel anahtar parmak izi 64-hex SHA-256 olmalıdır')
        if not hmac.compare_digest(pub_sha, pin):
            raise PrivilegeDenied('network_isolation_pubkey_pin_mismatch', 'Doğrulayıcı genel anahtar parmak izi sabitlenen pin ile uyuşmuyor')
    if not isinstance(receipt, dict) or set(receipt) != {'claims', 'signature_alg', 'signature_b64'}:
        raise PrivilegeDenied(
            'network_isolation_receipt_missing',
            'İmzalı ağ izolasyonu makbuzu (rea.network-isolation-receipt/1) eksik veya geçersiz; salt bool/SHA kabul edilmez',
        )
    if receipt.get('signature_alg') != 'ed25519':
        raise PrivilegeDenied('network_isolation_invalid_alg', f"Desteklenmeyen imza algoritması: {receipt.get('signature_alg')!r}")
    claims = receipt.get('claims')
    sig_b64 = receipt.get('signature_b64')
    if not isinstance(claims, dict) or not isinstance(sig_b64, str) or not sig_b64.strip():
        raise PrivilegeDenied('network_isolation_receipt_invalid', 'Ağ izolasyonu makbuzu claims/signature alanları geçersiz')
    try:
        sig_bytes = base64.b64decode(sig_b64, validate=True)
    except Exception as exc:
        raise PrivilegeDenied('network_isolation_signature_invalid', 'Ağ izolasyonu imzası geçerli base64 değil') from exc
    if len(sig_bytes) != 64:
        raise PrivilegeDenied('network_isolation_signature_invalid', 'Ed25519 imza uzunluğu 64 bayt olmalıdır')

    try:
        pub.verify(sig_bytes, canonical(claims).encode('utf-8'))
    except InvalidSignature as exc:
        raise PrivilegeDenied(
            'network_isolation_signature_invalid',
            'Ağ izolasyonu makbuzu Ed25519 imzası güvenilen genel anahtarla doğrulanamadı (sahte/değiştirilmiş makbuz)',
        ) from exc

    if claims.get('schema') != NETWORK_ISOLATION_RECEIPT_SCHEMA:
        raise PrivilegeDenied('network_isolation_receipt_invalid', 'Geçersiz ağ izolasyonu makbuzu şeması')
    if claims.get('public_key_sha256') != pub_sha:
        raise PrivilegeDenied('network_isolation_pubkey_mismatch', 'Makbuzdaki public_key_sha256 güvenilen anahtarla uyuşmuyor')
    rid = claims.get('receipt_id')
    if not isinstance(rid, str) or not _HEX32.fullmatch(rid):
        raise PrivilegeDenied('network_isolation_receipt_invalid', 'Geçerli 32-hex receipt_id gerekli')
    if not isinstance(claims.get('verifier_id'), str) or not 2 <= len(claims['verifier_id'].strip()) <= 128:
        raise PrivilegeDenied('network_isolation_receipt_invalid', 'Geçerli verifier_id gerekli')
    if claims.get('proxmox_mgmt_unreachable_verified') is not True:
        raise PrivilegeDenied('network_isolation_unverified', 'Makbuz Proxmox yönetim ağına erişilemezliği doğrulamıyor')
    bk = claims.get('boundary_kind')
    if bk not in ALLOWED_NETWORK_ISOLATION_BOUNDARIES:
        raise PrivilegeDenied('network_isolation_boundary_invalid', f'Desteklenmeyen ağ izolasyonu sınırı: {bk!r}')
    perim = claims.get('network_perimeter_id')
    if not isinstance(perim, str) or not 2 <= len(perim.strip()) <= 128:
        raise PrivilegeDenied('network_isolation_perimeter_invalid', 'Geçerli network_perimeter_id gerekli')
    cidr = claims.get('proxmox_mgmt_cidr')
    if not isinstance(cidr, str) or not 4 <= len(cidr.strip()) <= 64 or '/' not in cidr:
        raise PrivilegeDenied('network_isolation_perimeter_invalid', 'Geçerli proxmox_mgmt_cidr gerekli')
    try:
        net = ipaddress.ip_network(cidr.strip(), strict=False)
    except ValueError as exc:
        raise PrivilegeDenied('network_isolation_perimeter_invalid', f'Geçersiz proxmox_mgmt_cidr: {cidr!r}') from exc
    if net.prefixlen <= 0:
        raise PrivilegeDenied('network_isolation_perimeter_invalid', 'Geniş /0 proxmox_mgmt_cidr reddedildi')
    if expected_proxmox_mgmt_cidr is not None and str(expected_proxmox_mgmt_cidr).strip():
        try:
            exp_net = ipaddress.ip_network(str(expected_proxmox_mgmt_cidr).strip(), strict=False)
        except ValueError as exc:
            raise PrivilegeDenied('network_isolation_perimeter_invalid', f'Geçersiz beklenen proxmox_mgmt_cidr: {expected_proxmox_mgmt_cidr!r}') from exc
        if exp_net.prefixlen <= 0:
            raise PrivilegeDenied('network_isolation_perimeter_invalid', 'Geniş /0 beklenen proxmox_mgmt_cidr reddedildi')
        if str(net) != str(exp_net):
            raise PrivilegeDenied(
                'network_isolation_cidr_mismatch',
                f'Makbuzdaki proxmox_mgmt_cidr ({net}) beklenen yönetim ağı ({exp_net}) ile uyuşmuyor',
            )

    # Time-bounded freshness checks (prevent replay / stale attestation)
    issued = claims.get('issued_utc')
    expires = claims.get('expires_utc')
    if type(issued) is not int or type(expires) is not int:
        raise PrivilegeDenied('network_isolation_timestamp_invalid', 'issued_utc ve expires_utc tamsayı UNIX zaman damgası olmalıdır')

    fixture_flag = bool(claims.get('fixture_attestation', False))
    live_probe_flag = bool(claims.get('live_network_probe_performed', False))

    eff_max_ttl = MAX_LIVE_RECEIPT_TTL_SECONDS if require_live_probe else MAX_NETWORK_ISOLATION_TTL_SECONDS
    if max_ttl_seconds is not None:
        if type(max_ttl_seconds) is not int or not 1 <= max_ttl_seconds <= MAX_NETWORK_ISOLATION_TTL_SECONDS:
            raise PrivilegeDenied('network_isolation_ttl_invalid', 'Geçersiz max_ttl_seconds sınırı')
        eff_max_ttl = min(eff_max_ttl, max_ttl_seconds)
    ttl = expires - issued
    if ttl <= 0 or ttl > eff_max_ttl:
        raise PrivilegeDenied('network_isolation_ttl_invalid', f'Ağ izolasyonu makbuzu TTL süresi 1–{eff_max_ttl} sn olmalıdır')
    ts = int(time.time() if now is None else now)
    if issued > ts + 60:
        raise PrivilegeDenied('network_isolation_future_dated', 'Gelecek tarihli ağ izolasyonu makbuzu reddedildi')
    if ts >= expires:
        raise PrivilegeDenied('network_isolation_expired', 'Ağ izolasyonu makbuzunun süresi dolmuş (stale/replay reddedildi)')

    if require_live_probe:
        if fixture_flag or not live_probe_flag or bk == FIXTURE_NETWORK_ISOLATION_BOUNDARY:
            raise PrivilegeDenied(
                'network_isolation_fixture_rejected_in_live_mode',
                'Canlı konuk Worker için test fixture makbuzu kabul edilmez; gerçek canlı ağ doğrulaması '
                '(live_network_probe_performed=True, fixture_attestation=False) gereklidir',
            )
        manifest_claim = claims.get('worker_manifest_sha256')
        if not isinstance(manifest_claim, str) or not _HEX64.fullmatch(manifest_claim):
            raise PrivilegeDenied(
                'network_isolation_manifest_missing',
                'Canlı ağ izolasyonu makbuzu geçerli 64-hex worker_manifest_sha256 içermelidir',
            )
        m_src = claims.get('measurement_source')
        if not isinstance(m_src, str) or m_src not in ALLOWED_INDEPENDENT_MEASUREMENT_SOURCES:
            raise PrivilegeDenied(
                'untrusted_measurement_source',
                f'Canlı makbuz onaylı bağımsız ölçüm kaynağı içermelidir (reddedilen: {m_src!r})',
            )
        c_nonce = claims.get('challenge_nonce')
        ev_sha = claims.get('measurement_evidence_sha256')
        m_pub_sha = claims.get('measurer_public_key_sha256')
        if (not isinstance(c_nonce, str) or not _HEX32.fullmatch(c_nonce)
                or not isinstance(ev_sha, str) or not _HEX64.fullmatch(ev_sha)
                or not isinstance(m_pub_sha, str) or not _HEX64.fullmatch(m_pub_sha)):
            raise PrivilegeDenied(
                'network_isolation_measurement_binding_missing',
                'Canlı makbuz geçerli challenge_nonce (32-hex), measurement_evidence_sha256 (64-hex) ve measurer_public_key_sha256 (64-hex) içermelidir',
            )
        if expected_measurer_public_key_sha256 is not None and str(expected_measurer_public_key_sha256).strip():
            mpin = str(expected_measurer_public_key_sha256).strip().lower()
            if not _HEX64.fullmatch(mpin) or not hmac.compare_digest(m_pub_sha, mpin):
                raise PrivilegeDenied(
                    'measurer_pubkey_pin_mismatch',
                    'Canlı makbuzdaki sensör genel anahtar parmak izi sabitlenen pin ile uyuşmuyor',
                )
        m_utc = claims.get('measured_utc')
        if type(m_utc) is not int or m_utc > issued + 15 or (issued - m_utc) > MAX_MEASUREMENT_AGE_SECONDS:
            raise PrivilegeDenied(
                'measurement_stale',
                'Canlı makbuz measured_utc zaman damgası eksik, geçersiz veya bayat',
            )
        seq = claims.get('receipt_sequence')
        if type(seq) is not int or seq < 1:
            raise PrivilegeDenied(
                'network_isolation_sequence_invalid',
                'Canlı makbuz geçerli receipt_sequence >= 1 tamsayısı içermelidir',
            )

    # Identity & perimeter binding checks
    if claims.get('guest_machine_id') != expected_machine_id or expected_machine_id == 'local':
        raise PrivilegeDenied('network_isolation_machine_mismatch', 'Ağ izolasyonu makbuzu farklı bir konuk machine_id için imzalanmış')
    if claims.get('guest_os_family') != expected_os_family:
        raise PrivilegeDenied('network_isolation_os_mismatch', 'Ağ izolasyonu makbuzu farklı bir konuk OS için imzalanmış')
    if expected_ssh_host_key_sha256 is not None:
        if claims.get('ssh_host_key_sha256') != expected_ssh_host_key_sha256:
            raise PrivilegeDenied('network_isolation_ssh_key_mismatch', 'Ağ izolasyonu makbuzu SSH host anahtarı ile uyuşmuyor')
    manifest_claim = claims.get('worker_manifest_sha256')
    if manifest_claim is not None:
        if not isinstance(manifest_claim, str) or not _HEX64.fullmatch(manifest_claim):
            raise PrivilegeDenied('network_isolation_manifest_mismatch', 'Ağ izolasyonu makbuzu geçersiz worker_manifest_sha256 içeriyor')
        if expected_worker_manifest_sha256 is not None and manifest_claim != expected_worker_manifest_sha256:
            raise PrivilegeDenied('network_isolation_manifest_mismatch', 'Ağ izolasyonu makbuzu Worker manifest özeti ile uyuşmuyor')
    if expected_network_perimeter_id is not None and perim != expected_network_perimeter_id:
        raise PrivilegeDenied('network_isolation_perimeter_mismatch', 'Konuk ağ çevresi (network_perimeter_id) makbuzdan sonra değişti')

    cls_info = classify_network_isolation_claims(claims)
    seq_val = claims.get('receipt_sequence')
    return {
        'verified': True,
        'receipt_sha256': fingerprint(receipt),
        'receipt_id': rid,
        'receipt_sequence': seq_val if type(seq_val) is int and seq_val >= 1 else 0,
        'verifier_id': claims['verifier_id'].strip(),
        'public_key_sha256': pub_sha,
        'trusted_public_key_pem': pub_pem_str,
        'public_key_file_pin': copy.deepcopy(file_pin),
        'measurer_public_key_sha256': claims.get('measurer_public_key_sha256'),
        'measurement_source': claims.get('measurement_source'),
        'measured_utc': claims.get('measured_utc'),
        'challenge_nonce': claims.get('challenge_nonce'),
        'measurement_evidence_sha256': claims.get('measurement_evidence_sha256'),
        'boundary_kind': bk,
        'network_perimeter_id': perim,
        'proxmox_mgmt_cidr': str(net),
        'issued_utc': issued,
        'expires_utc': expires,
        'fixture_attestation': fixture_flag,
        'live_network_probe_performed': live_probe_flag,
        'attestation_classification': cls_info['classification'],
        'live_eligible': cls_info['live_eligible'],
        'claims': copy.deepcopy(claims),
    }

GUEST_OP_PREFIX = 'lab.guest.'
GUEST_OP_FILE_WRITE = 'lab.guest.file_write'
GUEST_OP_FILE_READ = 'lab.guest.file_read'
GUEST_OP_FILE_DELETE = 'lab.guest.file_delete'
GUEST_OP_FILE_LIST = 'lab.guest.file_list'
GUEST_OP_PACKAGE_MANAGE = 'lab.guest.package_manage'
GUEST_OP_COMMAND_EXEC = 'lab.guest.command_exec'
GUEST_OP_OS_CONFIG = 'lab.guest.os_config'

GUEST_OPERATIONS = (
    GUEST_OP_FILE_WRITE,
    GUEST_OP_FILE_READ,
    GUEST_OP_FILE_DELETE,
    GUEST_OP_FILE_LIST,
    GUEST_OP_PACKAGE_MANAGE,
    GUEST_OP_COMMAND_EXEC,
    GUEST_OP_OS_CONFIG,
)
GUEST_OBSERVATION_KIND = 'lab_guest_privilege_observation'


def guest_op_requires_network_isolation(operation: str, parameters: dict | None = None) -> bool:
    """Single source of truth: fail-closed network-isolation requirement for `lab.guest.*` ops.

    Truly read-only operations (`file_read`, `file_list`, `package_manage(query)`, `os_config(get)`)
    do not execute arbitrary code or mutate guest execution state. ALL operations that execute
    commands, install/remove packages, mutate OS config/services/registry, or write/delete guest
    files (which can enable code execution or alter guest networking/services) REQUIRE an
    independently verified signed Ed25519 network-isolation receipt.
    """
    params = parameters if isinstance(parameters, dict) else {}
    if operation in (GUEST_OP_FILE_READ, GUEST_OP_FILE_LIST):
        return False
    if operation == GUEST_OP_PACKAGE_MANAGE:
        return params.get('action') != 'query'
    if operation == GUEST_OP_OS_CONFIG:
        return params.get('action') != 'get'
    if operation in (GUEST_OP_COMMAND_EXEC, GUEST_OP_FILE_WRITE, GUEST_OP_FILE_DELETE):
        return True
    # Fail closed for any unknown operation under `lab.guest.*`.
    return True

_GRANT_CLAIMS_SCHEMA = object_schema({
    'schema': {'type': 'string', 'enum': ['rea.worker-lab-full-grant-token/1']},
    'grant_id': {'type': 'string', 'minLength': 32, 'maxLength': 32},
    'grant_type': {'type': 'string', 'enum': [GRANT_TYPE_LAB_FULL]},
    'grant_sha256': {'type': 'string', 'minLength': 64, 'maxLength': 64},
    'run_id': {'type': 'string', 'minLength': 32, 'maxLength': 32},
    'target_sha256': {'type': 'string', 'minLength': 64, 'maxLength': 64},
    'actor': {'type': 'string', 'enum': ['operator']},
    'gesture_source': {'type': 'string', 'minLength': 1, 'maxLength': 64},
    'consent_acknowledged': {'type': 'boolean'},
    'approval_epoch': {'type': 'integer', 'minimum': 1},
    'run_lifecycle_fence': {'type': 'integer', 'minimum': 1},
    'process_boot_nonce': {'type': 'string', 'minLength': 16, 'maxLength': 64},
    'guest_identity_sha256': {'type': 'string', 'minLength': 64, 'maxLength': 64},
    'lab_id': {'type': 'string', 'minLength': 32, 'maxLength': 32},
    'enrollment_sha256': {'type': 'string', 'minLength': 64, 'maxLength': 64},
    'worker_id': {'type': 'string', 'minLength': 32, 'maxLength': 32},
    'machine_id': {'type': 'string', 'minLength': 32, 'maxLength': 32},
    'worker_manifest_sha256': {'type': 'string', 'minLength': 64, 'maxLength': 64},
    'worker_session': {'type': 'string', 'maxLength': 64},
    'guest_os_family': {'type': 'string', 'enum': ['windows', 'linux']},
    'transport_kind': {'type': 'string', 'minLength': 1, 'maxLength': 64},
    'ssh_host_key_sha256': {'type': 'string', 'maxLength': 128},
    'guest_network_isolation_verified': {'type': 'boolean'},
    'network_isolation_receipt_sha256': {'type': 'string', 'maxLength': 64},
    'network_isolation_expires_utc': {'type': 'integer', 'minimum': 0},
    'lab_authority_mode': {'type': 'string', 'enum': ['disposable_lab_full_guest', 'advanced_attested_lab']},
    'capabilities': {'type': 'array', 'items': {'type': 'string', 'maxLength': 64}, 'maxItems': 16},
    'hard_exclusions': {'type': 'array', 'items': {'type': 'string', 'maxLength': 64}, 'maxItems': 16},
    'issued_ts': {'type': 'integer', 'minimum': 0},
    'expires_ts': {'type': 'integer', 'minimum': 1},
})
_GRANT_CLAIMS_SCHEMA['required'] = [k for k in _GRANT_CLAIMS_SCHEMA['required'] if k != 'lab_authority_mode']
_GRANT_TOKEN_SCHEMA = object_schema({
    'claims': _GRANT_CLAIMS_SCHEMA,
    'mac': {'type': 'string', 'minLength': 64, 'maxLength': 64},
})

# Hypervisor / host-escape patterns that are ALWAYS excluded from in-guest LAB full authority.
_HYPERVISOR_ESCAPE_PATTERNS = (
    '/api2/json/nodes',
    '/api2/json/cluster',
    '/etc/pve',
    'pveapitoken',
    'qm destroy',
    'qm stop',
    'qm shutdown',
    'qm snapshot',
    'qm set',
    'pct destroy',
    'pct stop',
    'pct set',
    'pvesh ',
)

GUEST_PARAM_SCHEMAS = {
    GUEST_OP_FILE_WRITE: object_schema({
        'path': {'type': 'string', 'minLength': 1, 'maxLength': 512},
        'content': {'type': 'string', 'maxLength': 262144},
        'overwrite': {'type': 'boolean'},
        'use_guest_elevation': {'type': 'boolean'},
        'grant_token': _GRANT_TOKEN_SCHEMA,
    }),
    GUEST_OP_FILE_READ: object_schema({
        'path': {'type': 'string', 'minLength': 1, 'maxLength': 512},
        'max_bytes': {'type': 'integer', 'minimum': 1, 'maximum': 262144},
        'use_guest_elevation': {'type': 'boolean'},
        'grant_token': _GRANT_TOKEN_SCHEMA,
    }),
    GUEST_OP_FILE_DELETE: object_schema({
        'path': {'type': 'string', 'minLength': 1, 'maxLength': 512},
        'use_guest_elevation': {'type': 'boolean'},
        'grant_token': _GRANT_TOKEN_SCHEMA,
    }),
    GUEST_OP_FILE_LIST: object_schema({
        'path': {'type': 'string', 'minLength': 1, 'maxLength': 512},
        'use_guest_elevation': {'type': 'boolean'},
        'grant_token': _GRANT_TOKEN_SCHEMA,
    }),
    GUEST_OP_PACKAGE_MANAGE: object_schema({
        'action': {'type': 'string', 'enum': ['install', 'remove', 'query']},
        'package_name': {'type': 'string', 'minLength': 1, 'maxLength': 128, 'pattern': r'^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$'},
        'manager': {'type': 'string', 'enum': ['apt', 'dnf', 'pacman', 'choco', 'winget', 'msi', 'fixture']},
        'use_guest_elevation': {'type': 'boolean'},
        'grant_token': _GRANT_TOKEN_SCHEMA,
    }),
    GUEST_OP_COMMAND_EXEC: object_schema({
        'shell': {'type': 'string', 'enum': ['powershell', 'cmd', 'sh', 'bash']},
        'command': {'type': 'string', 'minLength': 1, 'maxLength': 8192},
        'working_dir': {'type': 'string', 'maxLength': 512},
        'timeout_seconds': {'type': 'integer', 'minimum': 1, 'maximum': 120},
        'use_guest_elevation': {'type': 'boolean'},
        'grant_token': _GRANT_TOKEN_SCHEMA,
    }),
    GUEST_OP_OS_CONFIG: object_schema({
        'target_kind': {'type': 'string', 'enum': ['service', 'registry', 'os_setting']},
        'target_name': {'type': 'string', 'minLength': 1, 'maxLength': 256},
        'action': {'type': 'string', 'enum': ['get', 'set', 'start', 'stop', 'restart', 'delete']},
        'value': {'type': 'string', 'maxLength': 4096},
        'use_guest_elevation': {'type': 'boolean'},
        'grant_token': _GRANT_TOKEN_SCHEMA,
    }),
}

# Fields that are strictly controller-owned and NEVER allowed in model-visible schemas or model actions.
FORBIDDEN_MODEL_GUEST_FIELDS = frozenset((
    'grant_token',
    'claims',
    'mac',
    'hmac_key',
    'grant_id',
    'grant_sha256',
    'approval_epoch',
    'gesture_source',
    'consent_acknowledged',
    'worker_session',
    'process_boot_nonce',
    'lab_id',
    'enrollment_sha256',
    'worker_id',
    'machine_id',
))


def model_guest_param_schema(operation: str, *, guest_os_family: str | None = None) -> dict:
    """Return a strict parameter schema for `operation` with ALL grant/HMAC/approval fields stripped."""
    if operation not in GUEST_PARAM_SCHEMAS:
        raise PrivilegeDenied('unknown_guest_operation', f'Kayıtlı olmayan konuk işlemi: {operation!r}')
    raw = copy.deepcopy(GUEST_PARAM_SCHEMAS[operation])
    props = {k: v for k, v in raw.get('properties', {}).items() if k not in FORBIDDEN_MODEL_GUEST_FIELDS}
    if operation == GUEST_OP_COMMAND_EXEC and guest_os_family in ('windows', 'linux'):
        props['shell'] = {
            'type': 'string',
            'enum': ['powershell', 'cmd'] if guest_os_family == 'windows' else ['sh', 'bash'],
        }
    elif operation == GUEST_OP_PACKAGE_MANAGE and guest_os_family in ('windows', 'linux'):
        props['manager'] = {
            'type': 'string',
            'enum': ['winget', 'choco', 'msi', 'fixture'] if guest_os_family == 'windows' else ['apt', 'dnf', 'pacman', 'fixture'],
        }
    elif operation == GUEST_OP_OS_CONFIG and guest_os_family == 'linux':
        props['target_kind'] = {'type': 'string', 'enum': ['service', 'os_setting']}
    return object_schema(props)


def model_guest_action_schemas(available_ops=None, *, guest_os_family: str | None = None) -> list[dict]:
    """Build model-facing `actions.items.anyOf` schemas for authorized `lab.guest.*` ops (zero auth/token fields)."""
    allowed = tuple(GUEST_OPERATIONS) if available_ops is None else tuple(
        op for op in GUEST_OPERATIONS if op in available_ops
    )
    out = []
    for op in allowed:
        ps = model_guest_param_schema(op, guest_os_family=guest_os_family)
        props = {'operation': {'type': 'string', 'enum': [op]}, **ps['properties']}
        out.append(object_schema(props))
    return out


def validate_model_guest_action(action: dict, *, guest_os_family: str | None = None, available_ops=None) -> tuple[str, dict]:
    """Validate a model-proposed `lab.guest.*` action fail-closed; reject forged tokens or host escapes."""
    if not isinstance(action, dict):
        raise PrivilegeDenied('invalid_parameters', 'Konuk işlemi geçerli bir nesne olmalıdır')
    bad_keys = sorted(k for k in action if k in FORBIDDEN_MODEL_GUEST_FIELDS)
    if bad_keys:
        raise PrivilegeDenied(
            'model_forged_grant_token',
            f'Model yetki/HMAC/belirteç alanı gönderemez ({", ".join(bad_keys)})',
        )
    op = action.get('operation')
    if not isinstance(op, str) or op not in GUEST_OPERATIONS:
        raise PrivilegeDenied('unknown_guest_operation', f'Desteklenmeyen konuk işlemi: {op!r}')
    if available_ops is not None and op not in available_ops:
        raise PrivilegeDenied(
            'unsupported_transport',
            f'Seçili LAB Worker bu konuk işlemini ({op}) sunmuyor',
        )
    params = {k: v for k, v in action.items() if k != 'operation'}
    schema = model_guest_param_schema(op, guest_os_family=guest_os_family)
    try:
        validate(params, schema)
    except Exception as exc:
        raise PrivilegeDenied('invalid_parameters', f'Geçersiz konuk işlem parametreleri ({op}): {exc}') from exc
    check_no_hypervisor_or_host_escape(op, params)
    validate_guest_operation_parameters(op, params, guest_os_family=guest_os_family)
    return op, params


def check_no_hypervisor_or_host_escape(operation: str, parameters: dict):
    """Reject any payload attempting to pivot to Proxmox hypervisor APIs or Kubuntu host controls."""
    if not isinstance(parameters, dict):
        raise PrivilegeDenied('invalid_parameters', 'Geçersiz konuk işlem parametreleri')
    for field in ('path', 'command', 'working_dir', 'target_name', 'value'):
        val = parameters.get(field)
        if not isinstance(val, str):
            continue
        if '\x00' in val:
            raise PrivilegeDenied('null_byte_denied', f'NUL karakteri yasaktır ({field})')
        low = val.lower()
        for bad in _HYPERVISOR_ESCAPE_PATTERNS:
            if bad in low:
                raise PrivilegeDenied(
                    'hypervisor_denied',
                    f'Hipervizör / Proxmox / host kontrol kalıbı ({bad}) seçili LAB tam yetkisi dışındadır',
                )
        # Reject host Kubuntu user home references when targeting a guest
        if '/home/poyrazhkc/.local/share/rehkc' in low or '/home/poyrazhkc/.codex' in low:
            raise PrivilegeDenied(
                'host_escape_denied',
                'Kubuntu host kurulum veya sır dizinleri seçili LAB tam yetkisi dışındadır',
            )


def validate_guest_operation_parameters(operation: str, params: dict, *, guest_os_family: str | None = None):
    """Strict pre-admission parameter validation for production `lab.guest.*` ops (blocks injection before queuing)."""
    if not isinstance(params, dict):
        raise PrivilegeDenied('invalid_parameters', 'Geçersiz konuk işlem parametreleri')
    if operation == GUEST_OP_OS_CONFIG:
        kind = params.get('target_kind')
        name = params.get('target_name', '')
        act = params.get('action')
        val = params.get('value', '')
        if kind == 'service':
            if not isinstance(name, str) or not _SAFE_SERVICE_NAME.fullmatch(name):
                raise PrivilegeDenied('invalid_service_name', f'Geçersiz servis adı: {name!r}')
            if act not in ('get', 'start', 'stop', 'restart'):
                raise PrivilegeDenied('unsupported_service_action', f'Desteklenmeyen servis eylemi: {act!r}')
        elif kind == 'registry':
            if guest_os_family == 'linux':
                raise PrivilegeDenied('unsupported_on_linux_guest', 'Windows kayıt defteri (registry) Linux konukta desteklenmez')
            if not isinstance(name, str) or not _SAFE_REG_KEY.fullmatch(name):
                raise PrivilegeDenied('invalid_registry_key', f'Geçersiz Windows kayıt defteri yolu: {name!r}')
            key_path, _, val_name = name.rpartition('\\')
            if not key_path or not val_name:
                raise PrivilegeDenied('invalid_registry_key', f'Kayıt defteri yolu anahtar ve değer adı içermelidir: {name!r}')
            if act not in ('get', 'set', 'delete'):
                raise PrivilegeDenied('unsupported_registry_action', f'Desteklenmeyen kayıt defteri eylemi: {act!r}')
            if act == 'set' and (not isinstance(val, str) or any(ch in val for ch in ('\x00', '\r', '\n'))):
                raise PrivilegeDenied('invalid_registry_value', 'Kayıt defteri değerinde kontrol karakterleri yasaktır')
        elif kind == 'os_setting':
            if act not in ('get', 'set'):
                raise PrivilegeDenied('unsupported_os_setting_action', f'Desteklenmeyen OS ayar eylemi: {act!r}')
            if guest_os_family == 'windows':
                if not isinstance(name, str) or not _SAFE_WIN_OS_SETTING_PATH.fullmatch(name) or '..' in name:
                    raise PrivilegeDenied('invalid_os_setting', f'Geçersiz Windows OS ayar anahtarı: {name!r}')
            else:
                if not isinstance(name, str) or not _SAFE_OS_SETTING_KEY.fullmatch(name):
                    raise PrivilegeDenied('invalid_os_setting', f'Geçersiz OS ayar anahtarı: {name!r}')
            if act == 'set' and (not isinstance(val, str) or not _SAFE_OS_SETTING_VALUE.fullmatch(val)):
                raise PrivilegeDenied(
                    'invalid_os_setting_value',
                    'Geçersiz OS ayar değeri (kabuk/PowerShell ifade karakterleri reddedildi)',
                )
        else:
            raise PrivilegeDenied('invalid_parameters', f'Desteklenmeyen os_config target_kind: {kind!r}')


def verify_worker_guest_grant(
    grant_token: dict,
    hmac_key: bytes,
    *,
    expected_worker_id: str,
    expected_machine_id: str,
    expected_manifest_sha256: str,
    run_id: str,
    target_sha256: str,
    revoked_grants=(),
    min_epoch_by_run=None,
    expected_boot_nonce: str | None = None,
    expected_worker_session: str | None = None,
    expected_authority_mode: str | None = None,
    require_network_isolation: bool = False,
    now=None,
) -> dict:
    """Cryptographically verify a run-bound `lab_full_authority` token at Worker admission/dispatch."""
    if not isinstance(grant_token, dict) or set(grant_token) != {'claims', 'mac'}:
        raise PrivilegeDenied('default_off', 'Seçili LAB tam yetki belirteci (grant_token) eksik')
    claims = grant_token.get('claims')
    mac = grant_token.get('mac')
    if not isinstance(claims, dict) or not isinstance(mac, str):
        raise PrivilegeDenied('invalid_grant_token', 'Geçersiz yetki belirteci biçimi')

    expected_mac = hmac.new(bytes(hmac_key), canonical(claims).encode('utf-8'), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(mac, expected_mac):
        raise PrivilegeDenied('invalid_grant_mac', 'Yetki belirteci HMAC imzası geçersiz (sahte/değiştirilmiş yetki)')

    if claims.get('schema') != 'rea.worker-lab-full-grant-token/1':
        raise PrivilegeDenied('invalid_grant_schema', 'Desteklenmeyen yetki belirteci şeması')
    if claims.get('grant_type') != GRANT_TYPE_LAB_FULL:
        raise PrivilegeDenied(
            'cross_grant_bleed',
            f'Yanlış yetki türü ({claims.get("grant_type")!r}); yalnız {GRANT_TYPE_LAB_FULL!r} kabul edilir',
        )
    if claims.get('actor') != 'operator' or claims.get('consent_acknowledged') is not True:
        raise PrivilegeDenied('non_operator_grant', 'Açık operatör onayı olmayan yetki reddedildi')
    if claims.get('gesture_source') not in ALLOWED_OPERATOR_GESTURE_SOURCES:
        raise PrivilegeDenied('auto_grant_forbidden', 'Otomatik/model kaynaklı yetki Worker tarafından reddedildi')

    grant_id = claims.get('grant_id')
    if not isinstance(grant_id, str) or not re.fullmatch(r'^[a-f0-9]{32}$', grant_id):
        raise PrivilegeDenied('invalid_grant_id', 'Geçersiz grant_id')
    if grant_id in revoked_grants:
        raise PrivilegeDenied('grant_revoked', 'Yetki iptal edildi (Worker revocation listesi)')

    if claims.get('run_id') != run_id:
        raise PrivilegeDenied('run_id_mismatch', 'Yetki belirteci farklı bir run_id için düzenlenmiş')
    if claims.get('target_sha256') != target_sha256:
        raise PrivilegeDenied('target_sha256_mismatch', 'Yetki belirteci farklı bir hedef SHA-256 için düzenlenmiş')
    if claims.get('worker_id') != expected_worker_id:
        raise PrivilegeDenied('guest_identity_mismatch', 'Yetki belirteci farklı bir Worker kimliğine bağlı')
    if claims.get('machine_id') != expected_machine_id or expected_machine_id == 'local':
        raise PrivilegeDenied('guest_identity_mismatch', 'Yetki belirteci farklı bir konuk makine kimliğine bağlı')
    if claims.get('worker_manifest_sha256') != expected_manifest_sha256:
        raise PrivilegeDenied('guest_identity_mismatch', 'Worker manifest özeti değişmiş; yetki geçersiz')

    # Verify immutable guest_identity_sha256 & authority_mode match the claims' cryptographic fields!
    claim_mode = str(claims.get('lab_authority_mode') or LAB_AUTHORITY_MODE_ADVANCED_ATTESTED).strip().lower()
    if claim_mode not in ALLOWED_LAB_AUTHORITY_MODES:
        raise PrivilegeDenied('invalid_lab_authority_mode', f'Geçersiz yetki modu: {claim_mode!r}')
    if expected_authority_mode is not None and claim_mode != expected_authority_mode:
        raise PrivilegeDenied(
            'authority_mode_mismatch',
            f'Yetki belirteci modu ({claim_mode}) Worker yetki modu ({expected_authority_mode}) ile uyuşmuyor',
        )
    core_for_digest = {
        'lab_id': claims.get('lab_id'),
        'enrollment_sha256': claims.get('enrollment_sha256'),
        'worker_id': claims.get('worker_id'),
        'machine_id': claims.get('machine_id'),
        'worker_manifest_sha256': claims.get('worker_manifest_sha256'),
        'guest_os_family': claims.get('guest_os_family'),
        'transport_kind': claims.get('transport_kind'),
        'ssh_host_key_sha256': (claims.get('ssh_host_key_sha256') or None),
        'guest_network_isolation_verified': bool(claims.get('guest_network_isolation_verified', False)),
    }
    if claim_mode == LAB_AUTHORITY_MODE_DISPOSABLE_FULL:
        core_for_digest['lab_authority_mode'] = LAB_AUTHORITY_MODE_DISPOSABLE_FULL
    recomputed_guest = fingerprint(core_for_digest)
    if claims.get('guest_identity_sha256') != recomputed_guest:
        raise PrivilegeDenied('guest_identity_tampered', 'Konuk kimlik parmak izi uyuşmuyor')

    if require_network_isolation:
        if claims.get('guest_network_isolation_verified') is not True:
            raise PrivilegeDenied(
                'guest_network_isolation_unverified',
                'Konuk ağ / yönetim düzlemi izolasyonu güvenilen Ed25519 imzalı makbuzla doğrulanmadığından '
                '(metin kara listesi veya salt bool Proxmox erişimini engellemez) rastgele konuk komutu/ağlı paket işlemi fail-closed reddedildi',
            )
        rec_sha = claims.get('network_isolation_receipt_sha256') or ''
        rec_exp = claims.get('network_isolation_expires_utc', 0)
        ts_now = int(time.time() if now is None else now)
        if not isinstance(rec_sha, str) or not _HEX64.fullmatch(rec_sha) or type(rec_exp) is not int or ts_now >= rec_exp:
            raise PrivilegeDenied(
                'guest_network_isolation_unverified',
                'Ağ izolasyonu imzalı makbuz özeti eksik veya süresi dolmuş (fail-closed reddedildi)',
            )

    if tuple(claims.get('hard_exclusions') or ()) != LAB_HARD_EXCLUSIONS:
        raise PrivilegeDenied('exclusions_weakened', 'Hipervizör/host dışlama sınırları zayıflatılamaz')

    epoch = claims.get('approval_epoch')
    if type(epoch) is not int or epoch < 1:
        raise PrivilegeDenied('stale_epoch', 'Geçersiz approval_epoch')
    if isinstance(min_epoch_by_run, dict) and epoch < int(min_epoch_by_run.get(run_id, 0)):
        raise PrivilegeDenied('stale_epoch', 'Eski onay dönemi (approval_epoch) Worker tarafından reddedildi')

    if expected_boot_nonce is not None and claims.get('process_boot_nonce') != expected_boot_nonce:
        raise PrivilegeDenied('restart_requires_renewal', 'Önceki süreçten kalan yetki belirteci reddedildi')

    if expected_worker_session is not None:
        ws = claims.get('worker_session')
        if not isinstance(ws, str) or not _HEX32.fullmatch(ws) or ws != expected_worker_session:
            raise PrivilegeDenied(
                'worker_session_mismatch',
                'Yetki belirteci önceki/farklı Worker oturumuna bağlı; Worker yeniden başlatması sonrası yenileme gereklidir',
            )

    ts = time.time() if now is None else float(now)
    exp = claims.get('expires_ts')
    if type(exp) not in (int, float) or ts >= float(exp):
        raise PrivilegeDenied('grant_expired', 'Yetki belirtecinin süresi dolmuş')

    return copy.deepcopy(claims)


class ControlledGuestFixtureBackend:
    """Controlled in-guest fixture backend for safe positive/negative testing (zero host/VM114/VM116 mutation).

    Simulates an isolated guest filesystem, package database, services, Windows registry/OS config,
    command execution, and optional separate guest admin/root authorization inside a dedicated temp root.
    """

    def __init__(self, guest_root, *, guest_os_family='linux', guest_elevation_authorized=False,
                 command_delay_seconds=0.0):
        self.guest_root = Path(guest_root).resolve()
        self.guest_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.guest_os_family = guest_os_family
        self.guest_elevation_authorized = bool(guest_elevation_authorized)
        self.command_delay_seconds = float(command_delay_seconds)
        self.packages = {'base-tools': '1.0.0'}
        self.services = {'guest-agent': 'running', 'test-svc': 'stopped'}
        self.registry = {'HKLM\\Software\\AnkaReTest\\Mode': 'default'}
        self.os_settings = {'timezone': 'UTC'}
        self.command_log = []
        self._lock = threading.Lock()

    def _safe_guest_path(self, raw_path: str) -> Path:
        if not isinstance(raw_path, str) or not raw_path.strip() or '\x00' in raw_path:
            raise ValueError('Invalid guest path')
        # Normalize both Windows-style (C:\...) and POSIX-style (/...) inside the isolated guest_root fixture.
        cleaned = raw_path.replace('\\', '/')
        cleaned = re.sub(r'^[A-Za-z]:', '', cleaned)
        parts = [seg for seg in cleaned.split('/') if seg not in ('', '.')]
        if any(seg == '..' for seg in parts):
            raise PrivilegeDenied('path_traversal', 'Konuk içi yol geçişi (..) reddedildi')
        target = (self.guest_root / Path(*parts)) if parts else self.guest_root
        resolved_parent = target.parent.resolve()
        if resolved_parent != self.guest_root and self.guest_root not in resolved_parent.parents:
            raise PrivilegeDenied('path_traversal', 'Hedef yol konuk fixture kökünün dışına çıkıyor')
        if target.is_symlink():
            raise PrivilegeDenied('symlink_escape', 'Konuk fixture içinde symlink reddedildi')
        return target

    def _check_elevation(self, requested: bool) -> dict:
        if requested and not self.guest_elevation_authorized:
            raise PrivilegeDenied(
                'guest_elevation_not_authorized',
                'Konuk içi admin/root yetkisi bu konukta ayrıca yetkilendirilmemiş (ayrı onay/hesap gerekli)',
            )
        return {
            'guest_elevation_requested': bool(requested),
            'guest_elevation_used': bool(requested and self.guest_elevation_authorized),
            'guest_elevation_available': self.guest_elevation_authorized,
        }

    def execute(self, ctx, operation: str, params: dict, *, grant_claims: dict, cancel_event: threading.Event):
        elev = self._check_elevation(bool(params.get('use_guest_elevation')))
        if cancel_event.is_set():
            raise PrivilegeDenied('grant_revoked_in_flight', 'İşlem yürütme başlamadan iptal edildi')

        if operation == GUEST_OP_FILE_WRITE:
            p = self._safe_guest_path(params['path'])
            if p.exists() and not params.get('overwrite', False):
                raise FileExistsError(f'Guest file already exists: {params["path"]}')
            p.parent.mkdir(parents=True, exist_ok=True)
            data = params['content'].encode('utf-8')
            p.write_bytes(data)
            outcome = {
                'path': params['path'],
                'written_bytes': len(data),
                'sha256': hashlib.sha256(data).hexdigest(),
                **elev,
            }
        elif operation == GUEST_OP_FILE_READ:
            p = self._safe_guest_path(params['path'])
            raw = p.read_bytes()[:int(params['max_bytes'])]
            outcome = {
                'path': params['path'],
                'bytes': len(raw),
                'sha256': hashlib.sha256(raw).hexdigest(),
                'text': raw.decode('utf-8', 'replace'),
                **elev,
            }
        elif operation == GUEST_OP_FILE_DELETE:
            p = self._safe_guest_path(params['path'])
            if not p.exists():
                raise FileNotFoundError(f'Guest file not found: {params["path"]}')
            if p.is_dir():
                raise IsADirectoryError(f'Cannot delete directory via file_delete: {params["path"]}')
            p.unlink()
            outcome = {'path': params['path'], 'deleted': True, **elev}
        elif operation == GUEST_OP_FILE_LIST:
            p = self._safe_guest_path(params['path'])
            entries = sorted(x.name for x in p.iterdir()) if p.is_dir() else []
            outcome = {'path': params['path'], 'entries': entries[:200], **elev}
        elif operation == GUEST_OP_PACKAGE_MANAGE:
            pkg = params['package_name']
            act = params['action']
            with self._lock:
                if act == 'install':
                    self.packages[pkg] = '1.0.0-fixture'
                    state = 'installed'
                elif act == 'remove':
                    existed = self.packages.pop(pkg, None) is not None
                    state = 'removed' if existed else 'not_installed'
                else:
                    state = 'installed' if pkg in self.packages else 'not_installed'
            outcome = {'package_name': pkg, 'action': act, 'manager': params['manager'], 'state': state, **elev}
        elif operation == GUEST_OP_COMMAND_EXEC:
            # Support cooperative in-flight cancellation testing cleanly.
            delay = self.command_delay_seconds
            if delay > 0:
                deadline = time.monotonic() + delay
                while time.monotonic() < deadline:
                    if cancel_event.is_set():
                        return {
                            'shell': params['shell'],
                            'cancelled_best_effort': True,
                            'rollback_guaranteed': False,
                            'exit_code': -15,
                            'stdout': '',
                            'stderr': 'cancelled_in_flight_best_effort',
                            **elev,
                        }
                    time.sleep(0.01)
            with self._lock:
                self.command_log.append({
                    'shell': params['shell'],
                    'command': redact_secrets_in_text(params['command']),
                    'grant_id': grant_claims['grant_id'],
                    'run_id': grant_claims['run_id'],
                    'elevated': elev['guest_elevation_used'],
                })
            outcome = {
                'shell': params['shell'],
                'exit_code': 0,
                'cancelled_best_effort': False,
                'stdout': f"guest-fixture({self.guest_os_family},elev={elev['guest_elevation_used']}): {params['command'][:120]}",
                'stderr': '',
                **elev,
            }
        elif operation == GUEST_OP_OS_CONFIG:
            kind = params['target_kind']
            name = params['target_name']
            act = params['action']
            val = params.get('value', '')
            with self._lock:
                if kind == 'service':
                    if act in ('start', 'restart'):
                        self.services[name] = 'running'
                    elif act == 'stop':
                        self.services[name] = 'stopped'
                    elif act == 'set':
                        self.services[name] = val or 'configured'
                    elif act == 'delete':
                        self.services.pop(name, None)
                    cur = self.services.get(name, 'absent')
                elif kind == 'registry':
                    if act == 'set':
                        self.registry[name] = val
                    elif act == 'delete':
                        self.registry.pop(name, None)
                    cur = self.registry.get(name, 'absent')
                else:
                    if act == 'set':
                        self.os_settings[name] = val
                    elif act == 'delete':
                        self.os_settings.pop(name, None)
                    cur = self.os_settings.get(name, 'absent')
            outcome = {
                'target_kind': kind,
                'target_name': name,
                'action': act,
                'current_value': cur,
                **elev,
            }
        else:
            raise PrivilegeDenied('unknown_guest_operation', f'Bilinmeyen konuk işlemi: {operation}')

        obs = {
            'schema': 'rea.lab-guest-privilege-observation/1',
            'operation': operation,
            'guest_os_family': self.guest_os_family,
            'grant_id': grant_claims['grant_id'],
            'approval_epoch': grant_claims['approval_epoch'],
            'outcome': redact_audit_payload(outcome),
            'provenance': {
                'target_sha256': ctx.master.digest,
                'run_id': ctx.operation_identity['run'],
                'task_id': ctx.operation_identity['task'],
                'operation_id': ctx.operation_identity['operation_id'],
                'machine_id': grant_claims['machine_id'],
                'worker_id': grant_claims['worker_id'],
                'guest_identity_sha256': grant_claims['guest_identity_sha256'],
                'hypervisor_accessed': False,
                'host_kubuntu_accessed': False,
            },
        }
        ref = ctx.publish(GUEST_OBSERVATION_KIND, obs)
        return dict(outcome, evidence_ref=ref, grant_id=grant_claims['grant_id'])


def _looks_like_operator_or_hypervisor_host() -> bool:
    """Defense-in-depth guard: never run raw host-root guest commands on Proxmox or operator Kubuntu host."""
    return Path('/etc/pve').exists() or Path('/home/poyrazhkc/.local/share/rehkc').exists()


_WINDOWS_SAFE_ENV_KEYS = (
    'SYSTEMROOT',
    'WINDIR',
    'COMSPEC',
    'PATHEXT',
    'PATH',
    'TEMP',
    'TMP',
    'COMPUTERNAME',
    'USERNAME',
    'USERDOMAIN',
    'USERPROFILE',
    'PROGRAMDATA',
    'PROGRAMFILES',
    'PROGRAMFILES(X86)',
    'COMMONPROGRAMFILES',
    'COMMONPROGRAMFILES(X86)',
    'LOCALAPPDATA',
    'APPDATA',
    'PUBLIC',
    'HOMEDRIVE',
    'HOMEPATH',
    'NUMBER_OF_PROCESSORS',
    'PROCESSOR_ARCHITECTURE',
    'OS',
    'PSMODULEPATH',
)


def _clean_windows_guest_env(source_env=None) -> dict:
    """Build an allowlist-only Windows guest environment (preserves System32/PowerShell, strips secrets)."""
    src = os.environ if source_env is None else source_env
    by_upper = {str(k).upper(): (str(k), str(v)) for k, v in src.items()}
    env = {}
    for key in _WINDOWS_SAFE_ENV_KEYS:
        if key in by_upper:
            orig_k, orig_v = by_upper[key]
            env[orig_k] = orig_v
    sysroot = env.get('SystemRoot') or env.get('SYSTEMROOT') or r'C:\Windows'
    if not any(k.upper() == 'SYSTEMROOT' for k in env):
        env['SystemRoot'] = sysroot
    if not any(k.upper() == 'WINDIR' for k in env):
        env['windir'] = sysroot
    if not any(k.upper() == 'COMSPEC' for k in env):
        env['ComSpec'] = sysroot.rstrip('\\') + r'\System32\cmd.exe'
    if not any(k.upper() == 'PATHEXT' for k in env):
        env['PATHEXT'] = '.COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC'
    if not any(k.upper() == 'PATH' for k in env):
        sr = sysroot.rstrip('\\')
        env['PATH'] = f'{sr}\\System32;{sr};{sr}\\System32\\Wbem;{sr}\\System32\\WindowsPowerShell\\v1.0'
    return env


def _terminate_windows_process_tree(proc):
    """Best-effort Windows process-tree termination without POSIX os.killpg/SIGKILL."""
    if proc.poll() is not None:
        return
    try:
        subprocess.run(
            ['taskkill.exe', '/PID', str(proc.pid), '/T', '/F'],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3,
            check=False,
        )
    except Exception:
        pass
    if proc.poll() is None:
        try:
            proc.kill()
        except Exception:
            pass


def _default_windows_command_runner(argv, *, cwd=None, timeout=30, cancel_event=None, elevated=False):
    """Real Windows guest-side bounded command runner with safe Windows env and tree termination on cancel."""
    clean_env = _clean_windows_guest_env()
    creationflags = (
        getattr(subprocess, 'CREATE_NEW_PROCESS_GROUP', 0)
        | getattr(subprocess, 'CREATE_NO_WINDOW', 0)
    )
    proc = subprocess.Popen(
        list(argv),
        cwd=cwd or None,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=clean_env,
        creationflags=creationflags,
    )
    out_chunks = []
    err_chunks = []

    def _drain(stream, sink, limit):
        total = 0
        try:
            while True:
                blk = stream.read(4096)
                if not blk:
                    break
                if total < limit:
                    keep = blk[: max(0, limit - total)]
                    sink.append(keep)
                    total += len(keep)
        except Exception:
            pass

    t_out = threading.Thread(target=_drain, args=(proc.stdout, out_chunks, MAX_GUEST_CMD_STDOUT), daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr, err_chunks, MAX_GUEST_CMD_STDERR), daemon=True)
    t_out.start()
    t_err.start()

    t0 = time.monotonic()
    deadline = t0 + max(1, min(120, int(timeout)))
    cancelled = False
    timed_out = False
    try:
        while proc.poll() is None:
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                _terminate_windows_process_tree(proc)
                break
            if time.monotonic() >= deadline:
                timed_out = True
                _terminate_windows_process_tree(proc)
                break
            time.sleep(0.02)
        try:
            proc.wait(timeout=3)
        except Exception:
            _terminate_windows_process_tree(proc)
    finally:
        if proc.poll() is None:
            _terminate_windows_process_tree(proc)
            try:
                proc.wait(timeout=2)
            except Exception:
                pass
        t_out.join(timeout=2)
        t_err.join(timeout=2)
        for st in (proc.stdout, proc.stderr):
            try:
                if st is not None:
                    st.close()
            except Exception:
                pass
    out_raw = b''.join(out_chunks)
    err_raw = b''.join(err_chunks)
    return {
        'exit_code': -15 if cancelled else (-9 if timed_out else int(proc.returncode if proc.returncode is not None else -1)),
        'cancelled_best_effort': cancelled,
        'timed_out': timed_out,
        'stdout': out_raw[:MAX_GUEST_CMD_STDOUT].decode('utf-8', 'replace'),
        'stderr': err_raw[:MAX_GUEST_CMD_STDERR].decode('utf-8', 'replace'),
        'rollback_guaranteed': False,
    }


def _default_posix_command_runner(argv, *, cwd=None, timeout=30, cancel_event=None, elevated=False):
    """Real POSIX guest-side bounded command runner with clean env and process-group SIGKILL on cancel."""
    clean_env = {
        'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
        'LC_ALL': 'C.UTF-8',
        'LANG': 'C.UTF-8',
    }
    proc = subprocess.Popen(
        list(argv),
        cwd=cwd or None,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=clean_env,
        start_new_session=True,
    )
    t0 = time.monotonic()
    deadline = t0 + max(1, min(120, int(timeout)))
    cancelled = False
    timed_out = False
    try:
        while proc.poll() is None:
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                break
            if time.monotonic() >= deadline:
                timed_out = True
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                break
            time.sleep(0.02)
        out_raw, err_raw = proc.communicate(timeout=3)
    finally:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=2)
            except Exception:
                pass
    return {
        'exit_code': -15 if cancelled else (-9 if timed_out else int(proc.returncode)),
        'cancelled_best_effort': cancelled,
        'timed_out': timed_out,
        'stdout': out_raw[:MAX_GUEST_CMD_STDOUT].decode('utf-8', 'replace'),
        'stderr': err_raw[:MAX_GUEST_CMD_STDERR].decode('utf-8', 'replace'),
        'rollback_guaranteed': False,
    }


def validate_guest_privilege_config(
    profile,
    *,
    expected_os_family: str,
    worker_machine_id: str | None = None,
    trusted_verifier_public_key_pem: str | None = None,
    trusted_verifier_public_key_path: str | Path | None = None,
    expected_verifier_pubkey_sha256: str | None = None,
    expected_measurer_pubkey_sha256: str | None = None,
    expected_worker_manifest_sha256: str | None = None,
    target_vm_guard: dict | None = None,
    require_live_probe: bool = True,
    now=None,
) -> dict:
    """Validate explicit opt-in production `guest_privilege` Worker profile (DEFAULT OFF; fail closed).

    CRITICAL SECURITY INVARIANTS (Stage 6C-R2 / Stage 6E-R1):
    - Self-declared booleans (`verified: True`) or arbitrary hex strings (`attestation_sha256: 'b'*64`)
      are NEVER accepted as proof of guest-network isolation.
    - Independently configured pins (`expected_verifier_pubkey_sha256`, `expected_measurer_pubkey_sha256`,
      `expected_network_perimeter_id`, `proxmox_mgmt_cidr`) are validated and persisted immutably at
      config load even when starting without an initial receipt, and CANNOT be overwritten at runtime.
    """
    import ipaddress

    if not isinstance(profile, dict):
        raise PrivilegeDenied('invalid_guest_privilege_profile', 'guest_privilege yapılandırması sözlük olmalıdır')
    if profile.get('schema') != GUEST_PRIVILEGE_PROFILE_SCHEMA:
        raise PrivilegeDenied('invalid_guest_privilege_profile', 'Desteklenmeyen guest_privilege profil şeması')
    if profile.get('enabled') is not True:
        raise PrivilegeDenied('guest_privilege_disabled', 'guest_privilege varsayılan KAPALIDIR')
    host_role = str(profile.get('host_role') or '').strip().lower()
    if host_role in FORBIDDEN_HOST_ROLES or host_role != ALLOWED_TRUSTED_GUEST_HOST_ROLE:
        raise PrivilegeDenied(
            'untrusted_host_role',
            f'Konuk tam yetki kaydı yalnız host_role={ALLOWED_TRUSTED_GUEST_HOST_ROLE!r} üzerinde açılabilir '
            f'(reddedilen: {host_role!r}; yerel Kubuntu, Proxmox hipervizör ve QGA yasaktır)',
        )
    fam = str(profile.get('guest_os_family') or '').strip().lower()
    if fam != expected_os_family or fam not in ('linux', 'windows'):
        raise PrivilegeDenied(
            'guest_os_family_mismatch',
            f'Konuk OS ailesi uyuşmuyor: beklenen={expected_os_family!r}, alınan={fam!r}',
        )
    pinned_mid = profile.get('pinned_machine_id')
    if not isinstance(pinned_mid, str) or not _HEX32.fullmatch(pinned_mid) or pinned_mid == 'local':
        raise PrivilegeDenied('invalid_machine_pin', 'Geçerli 32-hex pinned_machine_id gerekli (local yasak)')
    if worker_machine_id is not None and worker_machine_id != pinned_mid:
        raise PrivilegeDenied('machine_id_mismatch', 'Worker machine_id pinned_machine_id ile uyuşmuyor')

    authority_mode = str(profile.get('authority_mode') or LAB_AUTHORITY_MODE_ADVANCED_ATTESTED).strip().lower()
    if authority_mode not in ALLOWED_LAB_AUTHORITY_MODES:
        raise PrivilegeDenied('invalid_lab_authority_mode', f'Desteklenmeyen authority_mode: {authority_mode!r}')
    from rea_privilege_grants import assert_not_protected_lab_vm, parse_canonical_vmid
    profile_labels = [
        profile.get(k) for k in ('label', 'vm_name', 'name', 'display_label', 'hostname', 'notes')
        if isinstance(profile.get(k), str) and profile.get(k).strip()
    ]
    prof_vmid = assert_not_protected_lab_vm(vmid=profile.get('vmid'), labels=profile_labels)
    guard_doc = target_vm_guard if target_vm_guard is not None else profile.get('target_vm_guard')
    if guard_doc is not None:
        if not isinstance(guard_doc, dict):
            raise PrivilegeDenied('invalid_target_vm_guard', 'target_vm_guard sözlük olmalıdır')
        guard_vmid = parse_canonical_vmid(guard_doc.get('vmid'), field_name='target_vm_guard.vmid')
        if guard_vmid is None:
            raise PrivilegeDenied('invalid_target_vm_guard', 'target_vm_guard geçerli pozitif tamsayı vmid içermelidir')
        assert_not_protected_lab_vm(
            vmid=guard_vmid,
            proxmox_vm_hint=guard_doc,
        )
        if prof_vmid is not None and prof_vmid != guard_vmid:
            raise PrivilegeDenied(
                'conflicting_vm_metadata',
                f'guest_privilege.vmid ({prof_vmid}) ile target_vm_guard.vmid ({guard_vmid}) uyuşmuyor',
            )
        if guard_doc.get('disposable') is not True:
            raise PrivilegeDenied(
                'non_disposable_vm_forbidden',
                'target_vm_guard.disposable=True olmadan tam konuk yetkisi kaydedilemez',
            )
        if guard_doc.get('rollback_guaranteed') is not False:
            raise PrivilegeDenied(
                'invalid_rollback_claim',
                'target_vm_guard.rollback_guaranteed kesinlikle False olmalıdır',
            )
    disposable_confirmed = bool(profile.get('disposable_guest_confirmed') is True)
    if authority_mode == LAB_AUTHORITY_MODE_DISPOSABLE_FULL and not disposable_confirmed:
        raise PrivilegeDenied(
            'disposable_guest_confirmation_required',
            'disposable_lab_full_guest modu için disposable_guest_confirmed=True açıkça beyan edilmelidir',
        )

    exec_root = profile.get('execution_root')
    resolved_exec_root = None
    if exec_root is not None:
        if not isinstance(exec_root, (str, Path)) or not str(exec_root).strip():
            raise PrivilegeDenied('invalid_execution_root', 'Geçersiz execution_root')
        er = Path(str(exec_root))
        if er.is_symlink():
            raise PrivilegeDenied('symlink_escape', 'Symlink execution_root reddedildi')
        er_res = er.resolve()
        er_low = str(er_res).lower()
        if any(bad in er_low for bad in ('/etc/pve', '/home/poyrazhkc/.local/share/rehkc', '/home/poyrazhkc/.codex')):
            raise PrivilegeDenied('host_escape_denied', 'Korunan host dizini execution_root olamaz')
        resolved_exec_root = str(er_res)

    # Extract & validate immutable configured trust pins BEFORE checking any optional initial receipt (S6E-F02)
    net_iso = profile.get('network_isolation') if isinstance(profile.get('network_isolation'), dict) else {}
    pinned_perimeter_id = None
    raw_perim = net_iso.get('expected_network_perimeter_id')
    if raw_perim is not None and str(raw_perim).strip():
        if not isinstance(raw_perim, str) or not 2 <= len(raw_perim.strip()) <= 128:
            raise PrivilegeDenied('network_isolation_perimeter_invalid', 'Geçersiz expected_network_perimeter_id')
        pinned_perimeter_id = raw_perim.strip()

    pinned_mgmt_cidr = None
    raw_cidr = net_iso.get('proxmox_mgmt_cidr')
    if raw_cidr is not None and str(raw_cidr).strip():
        if not isinstance(raw_cidr, str) or '/' not in raw_cidr:
            raise PrivilegeDenied('network_isolation_perimeter_invalid', f'Geçersiz proxmox_mgmt_cidr: {raw_cidr!r}')
        try:
            cnet = ipaddress.ip_network(raw_cidr.strip(), strict=False)
        except ValueError as exc:
            raise PrivilegeDenied('network_isolation_perimeter_invalid', f'Geçersiz proxmox_mgmt_cidr: {raw_cidr!r}') from exc
        if cnet.prefixlen <= 0:
            raise PrivilegeDenied('network_isolation_perimeter_invalid', 'Geniş /0 proxmox_mgmt_cidr reddedildi')
        pinned_mgmt_cidr = str(cnet)

    pinned_verifier_pubkey_sha256 = None
    if expected_verifier_pubkey_sha256 is not None and str(expected_verifier_pubkey_sha256).strip():
        pin_s = str(expected_verifier_pubkey_sha256).strip().lower()
        if not _HEX64.fullmatch(pin_s):
            raise PrivilegeDenied('network_isolation_pubkey_pin_invalid', 'Geçerli 64-hex trusted_verifier_public_key_sha256 gerekli')
        pinned_verifier_pubkey_sha256 = pin_s

    pinned_measurer_pubkey_sha256 = None
    if expected_measurer_pubkey_sha256 is not None and str(expected_measurer_pubkey_sha256).strip():
        mpin_s = str(expected_measurer_pubkey_sha256).strip().lower()
        if not _HEX64.fullmatch(mpin_s):
            raise PrivilegeDenied('measurer_pubkey_pin_mismatch', 'Geçerli 64-hex trusted_measurer_public_key_sha256 gerekli')
        pinned_measurer_pubkey_sha256 = mpin_s

    # Load and pin the out-of-band verifier public key when supplied (optional advanced_attested_lab mode).
    verified_pubkey_pem = None
    loaded_pubkey_sha = None
    loaded_pubkey_file_pin = None
    if trusted_verifier_public_key_pem is not None or (trusted_verifier_public_key_path is not None and str(trusted_verifier_public_key_path).strip()):
        _, loaded_pubkey_sha, verified_pubkey_pem, loaded_pubkey_file_pin = _load_trusted_verifier_pubkey(
            trusted_verifier_public_key_pem, trusted_verifier_public_key_path,
        )
        if pinned_verifier_pubkey_sha256 is not None and not hmac.compare_digest(loaded_pubkey_sha, pinned_verifier_pubkey_sha256):
            raise PrivilegeDenied(
                'network_isolation_pubkey_pin_mismatch',
                'Worker trusted_verifier_public_key_sha256 pini yüklenen genel anahtarla uyuşmuyor (fail-closed başlangıç reddi)',
            )
        if pinned_verifier_pubkey_sha256 is None:
            pinned_verifier_pubkey_sha256 = loaded_pubkey_sha

    net_verified = False
    boundary_kind = (
        'disposable_guest_no_software_attestation'
        if authority_mode == LAB_AUTHORITY_MODE_DISPOSABLE_FULL
        else 'unverified'
    )
    receipt_sha = None
    receipt_id = None
    receipt_sequence = 0
    verifier_pubkey_sha = None
    verified_expires_utc = 0
    verified_perimeter_id = pinned_perimeter_id
    verified_mgmt_cidr = pinned_mgmt_cidr
    verified_receipt = None
    fixture_attestation = False
    live_probe = False
    attestation_class = ATTESTATION_CLASS_UNVERIFIED
    net_failure_code = None if authority_mode == LAB_AUTHORITY_MODE_DISPOSABLE_FULL else 'network_isolation_receipt_missing'
    net_failure_reason = (
        None
        if authority_mode == LAB_AUTHORITY_MODE_DISPOSABLE_FULL
        else 'İmzalı ağ izolasyonu makbuzu veya güvenilen Ed25519 genel anahtarı yok (fail-closed)'
    )

    eff_max_ttl = MAX_LIVE_RECEIPT_TTL_SECONDS if require_live_probe else MAX_NETWORK_ISOLATION_TTL_SECONDS

    if authority_mode == LAB_AUTHORITY_MODE_ADVANCED_ATTESTED and isinstance(net_iso.get('receipt'), dict):
        # Optional high-assurance mode: enforce configured pins on live startup and verify Ed25519 receipt.
        try:
            ver = verify_network_isolation_receipt(
                net_iso['receipt'],
                trusted_public_key_pem=verified_pubkey_pem,
                expected_machine_id=pinned_mid,
                expected_os_family=fam,
                expected_ssh_host_key_sha256=profile.get('pinned_ssh_host_key_sha256'),
                expected_worker_manifest_sha256=expected_worker_manifest_sha256,
                expected_network_perimeter_id=pinned_perimeter_id,
                expected_public_key_sha256=pinned_verifier_pubkey_sha256,
                expected_measurer_public_key_sha256=pinned_measurer_pubkey_sha256,
                expected_proxmox_mgmt_cidr=pinned_mgmt_cidr,
                max_ttl_seconds=eff_max_ttl,
                require_live_probe=bool(require_live_probe),
                now=now,
            )
            net_verified = True
            boundary_kind = ver['boundary_kind']
            receipt_sha = ver['receipt_sha256']
            receipt_id = ver['receipt_id']
            receipt_sequence = ver['receipt_sequence']
            verifier_pubkey_sha = ver['public_key_sha256']
            verified_expires_utc = ver['expires_utc']
            verified_perimeter_id = pinned_perimeter_id if pinned_perimeter_id is not None else ver['network_perimeter_id']
            verified_mgmt_cidr = pinned_mgmt_cidr if pinned_mgmt_cidr is not None else ver['proxmox_mgmt_cidr']
            verified_receipt = copy.deepcopy(net_iso['receipt'])
            verified_pubkey_pem = ver['trusted_public_key_pem']
            fixture_attestation = ver['fixture_attestation']
            live_probe = ver['live_network_probe_performed']
            attestation_class = ver['attestation_classification']
            net_failure_code = None
            net_failure_reason = None
        except PrivilegeDenied as exc:
            net_verified = False
            net_failure_code = exc.code
            net_failure_reason = str(exc)

    elev = profile.get('elevation') if isinstance(profile.get('elevation'), dict) else {}
    elev_auth = bool(elev.get('authorized') is True)
    elev_source = str(elev.get('credential_source') or '').strip()
    elev_account = str(elev.get('account') or '').strip()
    if elev_auth and (not elev_source or not elev_account):
        raise PrivilegeDenied(
            'invalid_elevation_profile',
            'Konuk içi admin/root yetkilendirmesi için ayrı credential_source ve account belirtilmelidir',
        )

    return {
        'schema': GUEST_PRIVILEGE_PROFILE_SCHEMA,
        'enabled': True,
        'production_backend': True,
        'authority_mode': authority_mode,
        'disposable_guest_confirmed': disposable_confirmed,
        'host_isolation_model': (
            'proxmox_network_and_vm_boundary_only'
            if authority_mode == LAB_AUTHORITY_MODE_DISPOSABLE_FULL
            else 'signed_network_isolation_receipt'
        ),
        'rollback_guaranteed': False,
        'host_role': ALLOWED_TRUSTED_GUEST_HOST_ROLE,
        'guest_os_family': fam,
        'pinned_machine_id': pinned_mid,
        'pinned_ssh_host_key_sha256': profile.get('pinned_ssh_host_key_sha256'),
        'pinned_verifier_pubkey_sha256': pinned_verifier_pubkey_sha256,
        'pinned_measurer_pubkey_sha256': pinned_measurer_pubkey_sha256,
        'pinned_network_perimeter_id': pinned_perimeter_id,
        'pinned_proxmox_mgmt_cidr': pinned_mgmt_cidr,
        'verifier_pubkey_file_pin': loaded_pubkey_file_pin,
        'network_isolation_verified': net_verified,
        'network_isolation_boundary': boundary_kind,
        'network_isolation_receipt_sha256': receipt_sha,
        'network_isolation_receipt_id': receipt_id,
        'network_isolation_receipt_sequence': receipt_sequence,
        'network_isolation_verifier_pubkey_sha256': verifier_pubkey_sha,
        'network_isolation_expires_utc': verified_expires_utc,
        'network_isolation_perimeter_id': verified_perimeter_id,
        'network_isolation_proxmox_mgmt_cidr': verified_mgmt_cidr,
        'network_isolation_receipt': verified_receipt,
        'trusted_verifier_public_key_pem': verified_pubkey_pem,
        'network_isolation_fixture_attestation': fixture_attestation,
        'network_isolation_live_probe_performed': live_probe,
        'network_isolation_attestation_classification': attestation_class,
        'network_isolation_failure_code': net_failure_code,
        'network_isolation_failure_reason': net_failure_reason,
        'elevation_authorized': elev_auth,
        'elevation_credential_source': elev_source if elev_auth else None,
        'elevation_account': elev_account if elev_auth else None,
        'execution_root': resolved_exec_root,
    }


class _ProductionGuestBackendBase:
    """Shared fail-closed production enforcement base for Linux & Windows guest Worker backends."""

    production_backend = True
    require_network_isolation = True
    sandbox = None
    ida = None

    def __init__(self, validated_profile: dict, *, command_runner=None, require_live_probe: bool | None = None,
                 receipt_ledger=None):
        self.profile = copy.deepcopy(validated_profile)
        self.authority_mode = validated_profile.get('authority_mode', LAB_AUTHORITY_MODE_ADVANCED_ATTESTED)
        self.disposable_guest_confirmed = bool(validated_profile.get('disposable_guest_confirmed', False))
        self.guest_os_family = validated_profile['guest_os_family']
        self.pinned_machine_id = validated_profile['pinned_machine_id']
        self.pinned_ssh_host_key_sha256 = validated_profile.get('pinned_ssh_host_key_sha256')
        # Immutable configured trust pins (for optional advanced_attested_lab mode)
        self.pinned_verifier_pubkey_sha256 = validated_profile.get('pinned_verifier_pubkey_sha256')
        self.pinned_measurer_pubkey_sha256 = validated_profile.get('pinned_measurer_pubkey_sha256')
        self.pinned_network_perimeter_id = validated_profile.get('pinned_network_perimeter_id')
        self.pinned_proxmox_mgmt_cidr = validated_profile.get('pinned_proxmox_mgmt_cidr')
        self.trusted_verifier_public_key_pem = validated_profile.get('trusted_verifier_public_key_pem')

        self.network_isolation_verified = bool(validated_profile['network_isolation_verified'])
        self.network_isolation_boundary = validated_profile['network_isolation_boundary']
        self.network_isolation_receipt = copy.deepcopy(validated_profile.get('network_isolation_receipt'))
        self.network_isolation_receipt_sha256 = validated_profile.get('network_isolation_receipt_sha256')
        self.network_isolation_receipt_id = validated_profile.get('network_isolation_receipt_id')
        self.network_isolation_receipt_sequence = int(validated_profile.get('network_isolation_receipt_sequence') or 0)
        self.network_isolation_verifier_pubkey_sha256 = validated_profile.get('network_isolation_verifier_pubkey_sha256')
        self.network_isolation_expires_utc = int(validated_profile.get('network_isolation_expires_utc') or 0)
        self.network_isolation_perimeter_id = validated_profile.get('network_isolation_perimeter_id')
        self.network_isolation_proxmox_mgmt_cidr = validated_profile.get('network_isolation_proxmox_mgmt_cidr')
        self.network_isolation_fixture_attestation = bool(validated_profile.get('network_isolation_fixture_attestation'))
        self.network_isolation_live_probe_performed = bool(validated_profile.get('network_isolation_live_probe_performed'))
        self.network_isolation_attestation_classification = validated_profile.get(
            'network_isolation_attestation_classification', ATTESTATION_CLASS_UNVERIFIED,
        )
        self.network_isolation_failure_code = validated_profile.get('network_isolation_failure_code')
        self.elevation_authorized = bool(validated_profile['elevation_authorized'])
        self.elevation_account = validated_profile.get('elevation_account')
        self.execution_root = Path(validated_profile['execution_root']).resolve() if validated_profile.get('execution_root') else None
        if self.execution_root is not None:
            self.execution_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._command_runner = command_runner if callable(command_runner) else None
        self._fixture_runner_injected = self._command_runner is not None
        # Live-probe enforcement is NEVER disabled when real OS subprocess execution is possible
        # (`_command_runner is None`), regardless of whether `execution_root` is set!
        if not self._fixture_runner_injected:
            self.requires_live_probe = True
        elif require_live_probe is not None:
            self.requires_live_probe = bool(require_live_probe)
        else:
            self.requires_live_probe = (self.execution_root is None)
        self._max_receipt_ttl_seconds = (
            MAX_LIVE_RECEIPT_TTL_SECONDS if self.requires_live_probe else MAX_NETWORK_ISOLATION_TTL_SECONDS
        )
        self._bound_worker_manifest_sha256 = None
        self._receipt_ledger = receipt_ledger
        self._lock = threading.Lock()
        self._rebuild_identities()

    def bind_receipt_ledger(self, ledger):
        """Attach a durable SQLite anti-replay / anti-rollback / revocation ledger to this Worker backend."""
        with self._lock:
            self._receipt_ledger = ledger

    def _binding_key(self, manifest_sha: str | None = None) -> str:
        man = manifest_sha or self._bound_worker_manifest_sha256 or ''
        return f'{self.pinned_machine_id}:{man}'

    def _rebuild_identities(self):
        self.native_identity = {
            'provider': f'{self.guest_os_family}-guest-privilege-production',
            'schema': GUEST_PRIVILEGE_PROFILE_SCHEMA,
            'production_backend': True,
            'authority_mode': self.authority_mode,
            'disposable_guest_confirmed': self.disposable_guest_confirmed,
            'host_isolation_model': (
                'proxmox_network_and_vm_boundary_only'
                if self.authority_mode == LAB_AUTHORITY_MODE_DISPOSABLE_FULL
                else 'signed_network_isolation_receipt'
            ),
            'rollback_guaranteed': False,
            'host_role': self.profile['host_role'],
            'guest_os_family': self.guest_os_family,
            'pinned_machine_id': self.pinned_machine_id,
            'pinned_ssh_host_key_sha256': self.pinned_ssh_host_key_sha256,
            'pinned_verifier_pubkey_sha256': self.pinned_verifier_pubkey_sha256,
            'pinned_measurer_pubkey_sha256': self.pinned_measurer_pubkey_sha256,
            'pinned_network_perimeter_id': self.pinned_network_perimeter_id,
            'pinned_proxmox_mgmt_cidr': self.pinned_proxmox_mgmt_cidr,
            'execution_root_sandboxed': bool(self.execution_root is not None),
            'fixture_runner_injected': bool(self._fixture_runner_injected),
            'network_isolation_verified': self.network_isolation_verified,
            'network_isolation_boundary': self.network_isolation_boundary,
            'network_isolation_receipt_sha256': self.network_isolation_receipt_sha256,
            'network_isolation_receipt_id': self.network_isolation_receipt_id,
            'network_isolation_receipt_sequence': self.network_isolation_receipt_sequence,
            'network_isolation_verifier_pubkey_sha256': self.network_isolation_verifier_pubkey_sha256,
            'network_isolation_expires_utc': self.network_isolation_expires_utc,
            'network_isolation_perimeter_id': self.network_isolation_perimeter_id,
            'network_isolation_proxmox_mgmt_cidr': self.network_isolation_proxmox_mgmt_cidr,
            'network_isolation_fixture_attestation': self.network_isolation_fixture_attestation,
            'network_isolation_live_probe_performed': self.network_isolation_live_probe_performed,
            'network_isolation_attestation_classification': self.network_isolation_attestation_classification,
            'network_isolation_failure_code': self.network_isolation_failure_code,
            'elevation_authorized': self.elevation_authorized,
            'enabled': True,
            'operations': list(GUEST_OPERATIONS),
        }
        self.static_identity = static_guest_privilege_identity(self.native_identity)

    def bind_worker_manifest(self, worker_manifest_sha256: str, *, now=None):
        """Bind the static `LabService.manifest` hash and verify any loaded receipt against all immutable pins."""
        if not isinstance(worker_manifest_sha256, str) or not _HEX64.fullmatch(worker_manifest_sha256):
            raise PrivilegeDenied('network_isolation_manifest_mismatch', 'Geçersiz Worker manifest özeti')
        with self._lock:
            self._bound_worker_manifest_sha256 = worker_manifest_sha256
            if self.network_isolation_verified:
                try:
                    ver = verify_network_isolation_receipt(
                        self.network_isolation_receipt,
                        trusted_public_key_pem=self.trusted_verifier_public_key_pem,
                        expected_machine_id=self.pinned_machine_id,
                        expected_os_family=self.guest_os_family,
                        expected_ssh_host_key_sha256=self.pinned_ssh_host_key_sha256,
                        expected_worker_manifest_sha256=worker_manifest_sha256,
                        expected_network_perimeter_id=self.pinned_network_perimeter_id,
                        expected_public_key_sha256=self.pinned_verifier_pubkey_sha256,
                        expected_measurer_public_key_sha256=self.pinned_measurer_pubkey_sha256,
                        expected_proxmox_mgmt_cidr=self.pinned_proxmox_mgmt_cidr,
                        max_ttl_seconds=self._max_receipt_ttl_seconds,
                        require_live_probe=self.requires_live_probe,
                        now=now,
                    )
                    if self._receipt_ledger is not None:
                        self._receipt_ledger.record_install(
                            binding_key=self._binding_key(worker_manifest_sha256),
                            receipt_id=ver['receipt_id'],
                            receipt_sha256=ver['receipt_sha256'],
                            issued_utc=ver['issued_utc'],
                            receipt_sequence=ver['receipt_sequence'],
                            require_sequence=self.requires_live_probe,
                            allow_same_active=True,
                        )
                except PrivilegeDenied as exc:
                    self.network_isolation_verified = False
                    self.network_isolation_boundary = 'unverified'
                    self.network_isolation_receipt_sha256 = None
                    self.network_isolation_receipt_id = None
                    self.network_isolation_receipt_sequence = 0
                    self.network_isolation_expires_utc = 0
                    self.network_isolation_attestation_classification = ATTESTATION_CLASS_UNVERIFIED
                    self.network_isolation_failure_code = exc.code
            self._rebuild_identities()

    def revoke_network_isolation_receipt(self, receipt_id: str, *, reason: str = 'operator_revoked'):
        """Durably revoke a receipt_id and immediately deactivate isolation if it is currently active."""
        with self._lock:
            if self._receipt_ledger is not None:
                self._receipt_ledger.revoke_receipt(receipt_id, reason=reason)
            if self.network_isolation_receipt_id == receipt_id:
                self.network_isolation_verified = False
                self.network_isolation_boundary = 'unverified'
                self.network_isolation_receipt = None
                self.network_isolation_receipt_sha256 = None
                self.network_isolation_receipt_id = None
                self.network_isolation_receipt_sequence = 0
                self.network_isolation_expires_utc = 0
                self.network_isolation_attestation_classification = ATTESTATION_CLASS_UNVERIFIED
                self.network_isolation_failure_code = 'network_isolation_receipt_revoked'
                self._rebuild_identities()

    def update_network_isolation_receipt(
        self,
        receipt: dict,
        *,
        trusted_public_key_pem: str | None = None,
        trusted_verifier_public_key_pem: str | None = None,
        trusted_public_key_path: str | Path | None = None,
        expected_network_perimeter_id: str | None = None,
        expected_proxmox_mgmt_cidr: str | None = None,
        now=None,
    ) -> dict:
        """Verify and install a fresh signed Ed25519 receipt without churning static `LabService.manifest`.

        S6E-F02 / S6E-F04 invariants:
        - Configured verifier trust root, perimeter ID, and Proxmox management CIDR pins are IMMUTABLE
          and CANNOT be overwritten at runtime.
        - Enforces durable anti-replay / anti-rollback / revocation ledger progression before activating.
        """
        with self._lock:
            if not self.trusted_verifier_public_key_pem or not self.pinned_verifier_pubkey_sha256:
                raise PrivilegeDenied(
                    'network_isolation_verifier_key_missing',
                    'Worker başlangıcında bant dışı güvenilen doğrulayıcı genel anahtarı sabitlenmedi; çalışma zamanında anahtar enjekte edilemez',
                )
            cand_pem = trusted_public_key_pem if trusted_public_key_pem is not None else trusted_verifier_public_key_pem
            if cand_pem is not None or trusted_public_key_path is not None:
                _, cand_sha, _, _ = _load_trusted_verifier_pubkey(cand_pem, trusted_public_key_path)
                if not hmac.compare_digest(cand_sha, self.pinned_verifier_pubkey_sha256):
                    raise PrivilegeDenied(
                        'trust_root_overwrite_forbidden',
                        'Worker sabitli doğrulayıcı genel anahtarı çalışma zamanında değiştirilemez',
                    )
            if expected_network_perimeter_id is not None and self.pinned_network_perimeter_id is not None:
                if expected_network_perimeter_id.strip() != self.pinned_network_perimeter_id:
                    raise PrivilegeDenied(
                        'perimeter_pin_overwrite_forbidden',
                        'Worker sabitli network_perimeter_id çalışma zamanında değiştirilemez',
                    )
            if expected_proxmox_mgmt_cidr is not None and self.pinned_proxmox_mgmt_cidr is not None:
                import ipaddress
                if str(ipaddress.ip_network(expected_proxmox_mgmt_cidr.strip(), strict=False)) != self.pinned_proxmox_mgmt_cidr:
                    raise PrivilegeDenied(
                        'cidr_pin_overwrite_forbidden',
                        'Worker sabitli proxmox_mgmt_cidr çalışma zamanında değiştirilemez',
                    )
            if self.requires_live_probe:
                if not self.pinned_network_perimeter_id or not self.pinned_proxmox_mgmt_cidr:
                    raise PrivilegeDenied(
                        'worker_isolation_pins_incomplete',
                        'Canlı Worker profili expected_network_perimeter_id ve proxmox_mgmt_cidr pinlerini başlangıçta sabitlemelidir',
                    )
                if self._receipt_ledger is None:
                    raise PrivilegeDenied(
                        'receipt_ledger_unavailable',
                        'Canlı Worker makbuz yenileme için kalıcı anti-replay/rollback defteri bağlı olmalıdır',
                    )

            eff_perim = self.pinned_network_perimeter_id or expected_network_perimeter_id
            eff_cidr = self.pinned_proxmox_mgmt_cidr or expected_proxmox_mgmt_cidr
            ver = verify_network_isolation_receipt(
                receipt,
                trusted_public_key_pem=self.trusted_verifier_public_key_pem,
                expected_machine_id=self.pinned_machine_id,
                expected_os_family=self.guest_os_family,
                expected_ssh_host_key_sha256=self.pinned_ssh_host_key_sha256,
                expected_worker_manifest_sha256=self._bound_worker_manifest_sha256,
                expected_network_perimeter_id=eff_perim,
                expected_public_key_sha256=self.pinned_verifier_pubkey_sha256,
                expected_measurer_public_key_sha256=self.pinned_measurer_pubkey_sha256,
                expected_proxmox_mgmt_cidr=eff_cidr,
                max_ttl_seconds=self._max_receipt_ttl_seconds,
                require_live_probe=self.requires_live_probe,
                now=now,
            )
            if self._receipt_ledger is not None:
                self._receipt_ledger.record_install(
                    binding_key=self._binding_key(),
                    receipt_id=ver['receipt_id'],
                    receipt_sha256=ver['receipt_sha256'],
                    issued_utc=ver['issued_utc'],
                    receipt_sequence=ver['receipt_sequence'],
                    require_sequence=self.requires_live_probe,
                    allow_same_active=True,
                )
            self.network_isolation_verified = True
            self.network_isolation_boundary = ver['boundary_kind']
            self.network_isolation_receipt = copy.deepcopy(receipt)
            self.network_isolation_receipt_sha256 = ver['receipt_sha256']
            self.network_isolation_receipt_id = ver['receipt_id']
            self.network_isolation_receipt_sequence = ver['receipt_sequence']
            self.network_isolation_verifier_pubkey_sha256 = ver['public_key_sha256']
            self.network_isolation_expires_utc = ver['expires_utc']
            self.network_isolation_perimeter_id = ver['network_perimeter_id']
            self.network_isolation_proxmox_mgmt_cidr = ver['proxmox_mgmt_cidr']
            self.network_isolation_fixture_attestation = ver['fixture_attestation']
            self.network_isolation_live_probe_performed = ver['live_network_probe_performed']
            self.network_isolation_attestation_classification = ver['attestation_classification']
            self.network_isolation_failure_code = None
            self._rebuild_identities()
            return copy.deepcopy(ver)

    def close(self):
        with self._lock:
            if self._receipt_ledger is not None and hasattr(self._receipt_ledger, 'close'):
                try:
                    self._receipt_ledger.close()
                except Exception:
                    pass
        return None

    def _require_safe_execution_environment(self):
        """Refuse raw live host execution if accidentally invoked on Proxmox or operator Kubuntu host.

        ALWAYS enforced whenever `self._command_runner is None` (real OS execution possible),
        regardless of whether `self.execution_root` is set!
        """
        if self._command_runner is None and _looks_like_operator_or_hypervisor_host():
            raise PrivilegeDenied(
                'host_safety_guard',
                'Üretim konuk yürütücüsü yerel Kubuntu operatör veya Proxmox hipervizör ana makinesinde '
                'doğrudan ham komut/dosya çalıştıramaz; yalnız izole konuk VM içinde çalıştırılabilir',
            )

    def _check_elevation(self, requested: bool) -> dict:
        if requested and not self.elevation_authorized:
            raise PrivilegeDenied(
                'guest_elevation_not_authorized',
                'Konuk içi admin/root yetkisi bu konuk Worker profilinde ayrıca yetkilendirilmemiş',
            )
        return {
            'guest_elevation_requested': bool(requested),
            'guest_elevation_used': bool(requested and self.elevation_authorized),
            'guest_elevation_available': self.elevation_authorized,
            'guest_elevation_account': self.elevation_account if (requested and self.elevation_authorized) else None,
        }

    def _require_verified_network_isolation(self, operation: str, grant_claims: dict):
        """Enforce authority mode boundary: disposable_lab_full_guest (direct after run grant) vs advanced_attested_lab (signed receipt)."""
        with self._lock:
            auth_mode = self.authority_mode
            verified = self.network_isolation_verified
            receipt = copy.deepcopy(self.network_isolation_receipt)
            pubkey_pem = self.trusted_verifier_public_key_pem
            pubkey_sha = self.pinned_verifier_pubkey_sha256
            measurer_sha = self.pinned_measurer_pubkey_sha256
            perim_id = self.pinned_network_perimeter_id or self.network_isolation_perimeter_id
            mgmt_cidr = self.pinned_proxmox_mgmt_cidr or self.network_isolation_proxmox_mgmt_cidr
            bound_manifest = self._bound_worker_manifest_sha256
            req_live = self.requires_live_probe
            max_ttl = self._max_receipt_ttl_seconds
            ledger = self._receipt_ledger
        grant_mode = str(grant_claims.get('lab_authority_mode') or LAB_AUTHORITY_MODE_ADVANCED_ATTESTED).strip().lower()
        if grant_mode != auth_mode:
            raise PrivilegeDenied(
                'authority_mode_mismatch',
                f'Yetki modu ({grant_mode}) Worker yetki modu ({auth_mode}) ile uyuşmuyor',
            )
        if bound_manifest is not None and grant_claims.get('worker_manifest_sha256') != bound_manifest:
            raise PrivilegeDenied(
                'guest_identity_mismatch',
                'Yetki belirtecindeki Worker manifest özeti bağlı Worker manifesti ile uyuşmuyor',
            )
        if auth_mode == LAB_AUTHORITY_MODE_DISPOSABLE_FULL:
            self._require_safe_execution_environment()
            return
        if (not verified
                or not isinstance(receipt, dict)
                or not pubkey_pem
                or grant_claims.get('guest_network_isolation_verified') is not True):
            raise PrivilegeDenied(
                'guest_network_isolation_unverified',
                f'{operation} engellendi: konuk-Proxmox ağ/yönetim düzlemi izolasyonu güvenilen Ed25519 imzalı '
                'makbuzla doğrulanmadı (metin kara listesi veya salt bool gerçek güvenlik sınırı değildir)',
            )
        expected_manifest = bound_manifest or grant_claims.get('worker_manifest_sha256')
        ver = verify_network_isolation_receipt(
            receipt,
            trusted_public_key_pem=pubkey_pem,
            expected_machine_id=self.pinned_machine_id,
            expected_os_family=self.guest_os_family,
            expected_ssh_host_key_sha256=self.pinned_ssh_host_key_sha256,
            expected_worker_manifest_sha256=expected_manifest,
            expected_network_perimeter_id=perim_id,
            expected_public_key_sha256=pubkey_sha,
            expected_measurer_public_key_sha256=measurer_sha,
            expected_proxmox_mgmt_cidr=mgmt_cidr,
            max_ttl_seconds=max_ttl,
            require_live_probe=req_live,
        )
        if ledger is not None:
            ledger.verify_active(
                binding_key=self._binding_key(expected_manifest),
                receipt_id=ver['receipt_id'],
                receipt_sha256=ver['receipt_sha256'],
            )
        if grant_claims.get('network_isolation_receipt_sha256') != ver['receipt_sha256']:
            raise PrivilegeDenied(
                'guest_network_isolation_unverified',
                'Yetki belirtecindeki ağ izolasyonu makbuz özeti Worker makbuzu ile uyuşmuyor',
            )

    def _resolve_guest_path(self, raw_path: str) -> Path:
        self._require_safe_execution_environment()
        if not isinstance(raw_path, str) or not raw_path.strip() or '\x00' in raw_path:
            raise PrivilegeDenied('invalid_path', 'Geçersiz konuk dosya yolu')
        cleaned = raw_path.replace('\\', '/')
        if self.guest_os_family == 'windows':
            cleaned = re.sub(r'^[A-Za-z]:', '', cleaned)
        parts = [seg for seg in cleaned.split('/') if seg not in ('', '.')]
        if any(seg == '..' for seg in parts):
            raise PrivilegeDenied('path_traversal', 'Konuk içi yol geçişi (..) reddedildi')
        if self.execution_root is not None:
            target = (self.execution_root / Path(*parts)) if parts else self.execution_root
            resolved_parent = target.parent.resolve()
            if resolved_parent != self.execution_root and self.execution_root not in resolved_parent.parents:
                raise PrivilegeDenied('path_traversal', 'Hedef yol konuk kökünün dışına çıkıyor')
            if target.is_symlink():
                raise PrivilegeDenied('symlink_escape', 'Konuk içinde symlink reddedildi')
            return target
        target = Path(raw_path)
        if target.is_symlink():
            raise PrivilegeDenied('symlink_escape', 'Konuk içinde symlink reddedildi')
        return target

    def _file_crud(self, operation: str, params: dict, elev: dict) -> dict:
        if operation == GUEST_OP_FILE_WRITE:
            p = self._resolve_guest_path(params['path'])
            if p.exists() and not params.get('overwrite', False):
                raise FileExistsError(f'Guest file already exists: {params["path"]}')
            data = params['content'].encode('utf-8')
            if len(data) > MAX_GUEST_FILE_BYTES:
                raise PrivilegeDenied('file_too_large', 'Konuk dosya yazma boyut sınırı aşıldı')
            p.parent.mkdir(parents=True, exist_ok=True)
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
            if hasattr(os, 'O_NOFOLLOW'):
                flags |= os.O_NOFOLLOW
            if hasattr(os, 'O_BINARY'):
                flags |= os.O_BINARY
            fd = os.open(str(p), flags, 0o600)
            try:
                os.write(fd, data)
                os.fsync(fd)
            finally:
                os.close(fd)
            return {
                'path': params['path'],
                'written_bytes': len(data),
                'sha256': hashlib.sha256(data).hexdigest(),
                'production_backend': True,
                **elev,
            }
        if operation == GUEST_OP_FILE_READ:
            p = self._resolve_guest_path(params['path'])
            flags = os.O_RDONLY
            if hasattr(os, 'O_NOFOLLOW'):
                flags |= os.O_NOFOLLOW
            if hasattr(os, 'O_BINARY'):
                flags |= os.O_BINARY
            fd = os.open(str(p), flags)
            try:
                raw = os.read(fd, min(int(params['max_bytes']), MAX_GUEST_FILE_BYTES))
            finally:
                os.close(fd)
            return {
                'path': params['path'],
                'bytes': len(raw),
                'sha256': hashlib.sha256(raw).hexdigest(),
                'text': raw.decode('utf-8', 'replace'),
                'production_backend': True,
                **elev,
            }
        if operation == GUEST_OP_FILE_DELETE:
            p = self._resolve_guest_path(params['path'])
            if not p.exists():
                raise FileNotFoundError(f'Guest file not found: {params["path"]}')
            if p.is_dir():
                raise IsADirectoryError(f'Cannot delete directory via file_delete: {params["path"]}')
            p.unlink()
            return {'path': params['path'], 'deleted': True, 'production_backend': True, **elev}
        if operation == GUEST_OP_FILE_LIST:
            p = self._resolve_guest_path(params['path'])
            entries = sorted(x.name for x in p.iterdir()) if p.is_dir() else []
            return {'path': params['path'], 'entries': entries[:200], 'production_backend': True, **elev}
        raise PrivilegeDenied('unknown_guest_operation', f'Bilinmeyen dosya işlemi: {operation}')

    def _run_argv(self, argv, *, cwd=None, timeout=30, cancel_event=None, elevated=False) -> dict:
        if self._command_runner is not None:
            return self._command_runner(
                list(argv), cwd=cwd, timeout=timeout, cancel_event=cancel_event, elevated=elevated,
            )
        self._require_safe_execution_environment()
        if self.network_isolation_fixture_attestation:
            raise PrivilegeDenied(
                'network_isolation_fixture_rejected_in_live_mode',
                'Fixture ağ izolasyonu makbuzu ile canlı OS alt süreci çalıştırılamaz',
            )
        if self.guest_os_family == 'windows' and os.name != 'nt':
            raise PrivilegeDenied(
                'unsupported_host_platform',
                'Windows konuk yürütücüsü POSIX ana makinede doğrudan alt süreç çalıştıramaz',
            )
        if self.guest_os_family == 'windows' and os.name == 'nt':
            return _default_windows_command_runner(
                argv, cwd=cwd, timeout=timeout, cancel_event=cancel_event, elevated=elevated,
            )
        return _default_posix_command_runner(
            argv, cwd=cwd, timeout=timeout, cancel_event=cancel_event, elevated=elevated,
        )

    def _publish_observation(self, ctx, operation: str, grant_claims: dict, outcome: dict) -> dict:
        obs = {
            'schema': 'rea.lab-guest-privilege-observation/1',
            'operation': operation,
            'guest_os_family': self.guest_os_family,
            'production_backend': True,
            'grant_id': grant_claims['grant_id'],
            'approval_epoch': grant_claims['approval_epoch'],
            'network_isolation_verified': self.network_isolation_verified,
            'network_isolation_boundary': self.network_isolation_boundary,
            'outcome': redact_audit_payload(outcome),
            'provenance': {
                'target_sha256': ctx.master.digest,
                'run_id': ctx.operation_identity['run'],
                'task_id': ctx.operation_identity['task'],
                'operation_id': ctx.operation_identity['operation_id'],
                'machine_id': grant_claims['machine_id'],
                'worker_id': grant_claims['worker_id'],
                'guest_identity_sha256': grant_claims['guest_identity_sha256'],
                'hypervisor_accessed': False,
                'host_kubuntu_accessed': False,
            },
        }
        ref = ctx.publish(GUEST_OBSERVATION_KIND, obs)
        return dict(outcome, evidence_ref=ref, grant_id=grant_claims['grant_id'])


class LinuxGuestPrivilegeBackend(_ProductionGuestBackendBase):
    """Genuine production Linux guest-side backend registered in `linux_static_backend`/`native_backend`."""

    def execute(self, ctx, operation: str, params: dict, *, grant_claims: dict, cancel_event: threading.Event):
        if grant_claims.get('machine_id') != self.pinned_machine_id:
            raise PrivilegeDenied('guest_identity_mismatch', 'Linux konuk Worker machine_id pini uyuşmuyor')
        elev = self._check_elevation(bool(params.get('use_guest_elevation')))
        if cancel_event.is_set():
            raise PrivilegeDenied('grant_revoked_in_flight', 'İşlem yürütme başlamadan iptal edildi')
        if guest_op_requires_network_isolation(operation, params):
            self._require_verified_network_isolation(operation, grant_claims)

        if operation in (GUEST_OP_FILE_WRITE, GUEST_OP_FILE_READ, GUEST_OP_FILE_DELETE, GUEST_OP_FILE_LIST):
            outcome = self._file_crud(operation, params, elev)
            return self._publish_observation(ctx, operation, grant_claims, outcome)

        if operation == GUEST_OP_COMMAND_EXEC:
            shell = params['shell']
            if shell not in ('sh', 'bash'):
                raise PrivilegeDenied('unsupported_shell_on_linux', f'Linux konukta desteklenmeyen kabuk: {shell!r}')
            shell_bin = '/bin/bash' if shell == 'bash' else '/bin/sh'
            argv = [shell_bin, '-c', params['command']]
            if elev['guest_elevation_used']:
                argv = ['sudo', '-n', '--', *argv]
            cwd = str(self._resolve_guest_path(params['working_dir'])) if params.get('working_dir') else None
            res = self._run_argv(
                argv, cwd=cwd, timeout=params.get('timeout_seconds', 30),
                cancel_event=cancel_event, elevated=elev['guest_elevation_used'],
            )
            outcome = {'shell': shell, 'argv_head': argv[:2], 'production_backend': True, **res, **elev}
            return self._publish_observation(ctx, operation, grant_claims, outcome)

        if operation == GUEST_OP_PACKAGE_MANAGE:
            mgr = params['manager']
            act = params['action']
            pkg = params['package_name']
            if mgr not in ('apt', 'dnf', 'pacman'):
                raise PrivilegeDenied('unsupported_manager_on_linux', f'Linux paket yöneticisi desteklenmiyor: {mgr!r}')
            if mgr == 'apt':
                argv = (
                    ['apt-get', 'install', '-y', '--', pkg] if act == 'install' else
                    ['apt-get', 'remove', '-y', '--', pkg] if act == 'remove' else
                    ['dpkg-query', '-W', pkg]
                )
            elif mgr == 'dnf':
                argv = (
                    ['dnf', 'install', '-y', '--', pkg] if act == 'install' else
                    ['dnf', 'remove', '-y', '--', pkg] if act == 'remove' else
                    ['rpm', '-q', pkg]
                )
            else:
                argv = (
                    ['pacman', '-S', '--noconfirm', '--', pkg] if act == 'install' else
                    ['pacman', '-R', '--noconfirm', '--', pkg] if act == 'remove' else
                    ['pacman', '-Q', pkg]
                )
            if elev['guest_elevation_used']:
                argv = ['sudo', '-n', '--', *argv]
            res = self._run_argv(argv, timeout=60, cancel_event=cancel_event, elevated=elev['guest_elevation_used'])
            state = (
                'installed' if act == 'install' and res['exit_code'] == 0 else
                'removed' if act == 'remove' and res['exit_code'] == 0 else
                'installed' if act == 'query' and res['exit_code'] == 0 else
                'failed'
            )
            outcome = {
                'package_name': pkg, 'action': act, 'manager': mgr, 'state': state,
                'argv': argv, 'production_backend': True, **res, **elev,
            }
            return self._publish_observation(ctx, operation, grant_claims, outcome)

        if operation == GUEST_OP_OS_CONFIG:
            kind = params['target_kind']
            name = params['target_name']
            act = params['action']
            val = params.get('value', '')
            if kind == 'registry':
                raise PrivilegeDenied('unsupported_on_linux_guest', 'Windows kayıt defteri (registry) Linux konukta desteklenmez')
            if kind == 'service':
                if not _SAFE_SERVICE_NAME.fullmatch(name):
                    raise PrivilegeDenied('invalid_service_name', f'Geçersiz Linux servis adı: {name!r}')
                sub = 'status' if act == 'get' else act
                if sub not in ('status', 'start', 'stop', 'restart'):
                    raise PrivilegeDenied('unsupported_service_action', f'Desteklenmeyen servis eylemi: {act!r}')
                argv = ['systemctl', sub, '--no-pager', name]
            else:
                if not _SAFE_OS_SETTING_KEY.fullmatch(name):
                    raise PrivilegeDenied('invalid_os_setting', f'Geçersiz Linux OS ayar anahtarı: {name!r}')
                if act == 'get':
                    argv = ['sysctl', '-n', name]
                elif act == 'set':
                    if not isinstance(val, str) or not _SAFE_OS_SETTING_VALUE.fullmatch(val):
                        raise PrivilegeDenied('invalid_os_setting_value', 'Geçersiz Linux OS ayar değeri (yalnız güvenli skaler değerler kabul edilir)')
                    argv = ['sysctl', '-w', f'{name}={val}']
                else:
                    raise PrivilegeDenied('unsupported_os_setting_action', f'Desteklenmeyen OS ayar eylemi: {act!r}')
            if elev['guest_elevation_used']:
                argv = ['sudo', '-n', '--', *argv]
            res = self._run_argv(argv, timeout=30, cancel_event=cancel_event, elevated=elev['guest_elevation_used'])
            outcome = {
                'target_kind': kind, 'target_name': name, 'action': act,
                'argv': argv, 'production_backend': True, **res, **elev,
            }
            return self._publish_observation(ctx, operation, grant_claims, outcome)

        raise PrivilegeDenied('unknown_guest_operation', f'Bilinmeyen Linux konuk işlemi: {operation}')


class WindowsGuestPrivilegeBackend(_ProductionGuestBackendBase):
    """Genuine production Windows guest-side backend registered in `windows_backend`."""

    def execute(self, ctx, operation: str, params: dict, *, grant_claims: dict, cancel_event: threading.Event):
        if grant_claims.get('machine_id') != self.pinned_machine_id:
            raise PrivilegeDenied('guest_identity_mismatch', 'Windows konuk Worker machine_id pini uyuşmuyor')
        elev = self._check_elevation(bool(params.get('use_guest_elevation')))
        if cancel_event.is_set():
            raise PrivilegeDenied('grant_revoked_in_flight', 'İşlem yürütme başlamadan iptal edildi')
        if guest_op_requires_network_isolation(operation, params):
            self._require_verified_network_isolation(operation, grant_claims)

        if operation in (GUEST_OP_FILE_WRITE, GUEST_OP_FILE_READ, GUEST_OP_FILE_DELETE, GUEST_OP_FILE_LIST):
            outcome = self._file_crud(operation, params, elev)
            return self._publish_observation(ctx, operation, grant_claims, outcome)

        if operation == GUEST_OP_COMMAND_EXEC:
            shell = params['shell']
            if shell not in ('powershell', 'cmd'):
                raise PrivilegeDenied('unsupported_shell_on_windows', f'Windows konukta desteklenmeyen kabuk: {shell!r}')
            if shell == 'powershell':
                argv = ['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', params['command']]
            else:
                argv = ['cmd.exe', '/c', params['command']]
            cwd = str(self._resolve_guest_path(params['working_dir'])) if params.get('working_dir') else None
            res = self._run_argv(
                argv, cwd=cwd, timeout=params.get('timeout_seconds', 30),
                cancel_event=cancel_event, elevated=elev['guest_elevation_used'],
            )
            outcome = {'shell': shell, 'argv_head': argv[:3], 'production_backend': True, **res, **elev}
            return self._publish_observation(ctx, operation, grant_claims, outcome)

        if operation == GUEST_OP_PACKAGE_MANAGE:
            mgr = params['manager']
            act = params['action']
            pkg = params['package_name']
            if mgr not in ('winget', 'choco', 'msi'):
                raise PrivilegeDenied('unsupported_manager_on_windows', f'Windows paket yöneticisi desteklenmiyor: {mgr!r}')
            if mgr == 'winget':
                argv = (
                    ['winget.exe', 'install', '--exact', '--id', pkg, '--silent', '--accept-source-agreements', '--accept-package-agreements']
                    if act == 'install' else
                    ['winget.exe', 'uninstall', '--exact', '--id', pkg, '--silent']
                    if act == 'remove' else
                    ['winget.exe', 'list', '--exact', '--id', pkg]
                )
            elif mgr == 'choco':
                argv = (
                    ['choco.exe', 'install', pkg, '-y'] if act == 'install' else
                    ['choco.exe', 'uninstall', pkg, '-y'] if act == 'remove' else
                    ['choco.exe', 'list', '--local-only', '--exact', pkg]
                )
            else:
                argv = (
                    ['msiexec.exe', '/i', pkg, '/qn', '/norestart'] if act == 'install' else
                    ['msiexec.exe', '/x', pkg, '/qn', '/norestart'] if act == 'remove' else
                    _powershell_encoded_script(_ps_b64_var('pkg', pkg) + '; Get-Package -Name $pkg')
                )
            res = self._run_argv(argv, timeout=60, cancel_event=cancel_event, elevated=elev['guest_elevation_used'])
            state = (
                'installed' if act == 'install' and res['exit_code'] == 0 else
                'removed' if act == 'remove' and res['exit_code'] == 0 else
                'installed' if act == 'query' and res['exit_code'] == 0 else
                'failed'
            )
            outcome = {
                'package_name': pkg, 'action': act, 'manager': mgr, 'state': state,
                'argv': argv, 'production_backend': True, **res, **elev,
            }
            return self._publish_observation(ctx, operation, grant_claims, outcome)

        if operation == GUEST_OP_OS_CONFIG:
            kind = params['target_kind']
            name = params['target_name']
            act = params['action']
            val = params.get('value', '')
            if kind == 'service':
                if not _SAFE_SERVICE_NAME.fullmatch(name):
                    raise PrivilegeDenied('invalid_service_name', f'Geçersiz Windows servis adı: {name!r}')
                if act == 'get':
                    argv = ['sc.exe', 'query', name]
                elif act == 'start':
                    argv = ['sc.exe', 'start', name]
                elif act == 'stop':
                    argv = ['sc.exe', 'stop', name]
                elif act == 'restart':
                    argv = _powershell_encoded_script(_ps_b64_var('svc', name) + '; Restart-Service -Name $svc')
                else:
                    raise PrivilegeDenied('unsupported_service_action', f'Desteklenmeyen servis eylemi: {act!r}')
            elif kind == 'registry':
                if not _SAFE_REG_KEY.fullmatch(name):
                    raise PrivilegeDenied('invalid_registry_key', f'Geçersiz Windows kayıt defteri yolu: {name!r}')
                key_path, _, val_name = name.rpartition('\\')
                if not key_path or not val_name:
                    raise PrivilegeDenied('invalid_registry_key', f'Kayıt defteri yolu anahtar ve değer adı içermelidir: {name!r}')
                if act == 'get':
                    argv = ['reg.exe', 'query', key_path, '/v', val_name]
                elif act == 'set':
                    if not isinstance(val, str) or any(ch in val for ch in ('\x00', '\r', '\n')):
                        raise PrivilegeDenied('invalid_registry_value', 'Kayıt defteri değerinde kontrol karakterleri yasaktır')
                    argv = ['reg.exe', 'add', key_path, '/v', val_name, '/t', 'REG_SZ', '/d', val, '/f']
                elif act == 'delete':
                    argv = ['reg.exe', 'delete', key_path, '/v', val_name, '/f']
                else:
                    raise PrivilegeDenied('unsupported_registry_action', f'Desteklenmeyen kayıt defteri eylemi: {act!r}')
            else:
                if act not in ('get', 'set'):
                    raise PrivilegeDenied('unsupported_os_setting_action', f'Desteklenmeyen Windows OS ayar eylemi: {act!r}')
                if not _SAFE_WIN_OS_SETTING_PATH.fullmatch(name) or '..' in name:
                    raise PrivilegeDenied('invalid_os_setting', f'Geçersiz Windows OS ayar anahtarı: {name!r}')
                if act == 'get':
                    argv = _powershell_encoded_script(_ps_b64_var('p', name) + '; Get-ItemProperty -LiteralPath $p')
                else:
                    if not isinstance(val, str) or not _SAFE_OS_SETTING_VALUE.fullmatch(val):
                        raise PrivilegeDenied(
                            'invalid_os_setting_value',
                            'Geçersiz Windows OS ayar değeri (kabuk/PowerShell ifade karakterleri reddedildi)',
                        )
                    argv = _powershell_encoded_script(
                        _ps_b64_var('p', name) + '; ' + _ps_b64_var('v', val) + '; Set-ItemProperty -LiteralPath $p -Value $v'
                    )
            res = self._run_argv(argv, timeout=30, cancel_event=cancel_event, elevated=elev['guest_elevation_used'])
            outcome = {
                'target_kind': kind, 'target_name': name, 'action': act,
                'argv': argv, 'production_backend': True, **res, **elev,
            }
            return self._publish_observation(ctx, operation, grant_claims, outcome)

        raise PrivilegeDenied('unknown_guest_operation', f'Bilinmeyen Windows konuk işlemi: {operation}')


def maybe_register_production_guest_privilege(registry, config, *, guest_os_family: str,
                                              worker_machine_id: str | None = None,
                                              command_runner=None):
    """Production registration hook for `linux_static_backend`, `native_backend`, and `windows_backend`.

    Strictly DEFAULT OFF: if `config` omits `guest_privilege` or `enabled` is False, registers
    ZERO `lab.guest.*` operations and returns None.
    """
    if not isinstance(config, dict):
        return None
    raw_profile = config.get('guest_privilege')
    if not raw_profile:
        return None
    if isinstance(raw_profile, dict) and raw_profile.get('enabled') is False:
        return None
    raw_runner = command_runner if command_runner is not None else config.get('_guest_privilege_command_runner')
    runner = raw_runner if callable(raw_runner) else None
    # Live-probe enforcement is ALWAYS True unless an in-process Python test runner is injected AND
    # an isolated execution_root is configured (and caller did not force `_require_live_probe=True`).
    if runner is None:
        req_live = True
    elif config.get('_require_live_probe') is True:
        req_live = True
    else:
        req_live = (raw_profile.get('execution_root') is None) if isinstance(raw_profile, dict) else True
    top_guard = config.get('target_vm_guard')
    if top_guard is None and config.get('schema') in ('rea.disposable-lab-full-guest-server/1', 'rea.trusted-guest-worker-server/1'):
        raise PrivilegeDenied('missing_target_vm_guard', 'Sunucu yapılandırmasında target_vm_guard bloğu zorunludur')
    if top_guard is not None and isinstance(raw_profile, dict) and raw_profile.get('target_vm_guard') is not None:
        if top_guard != raw_profile.get('target_vm_guard'):
            raise PrivilegeDenied('conflicting_vm_metadata', 'Üst düzey target_vm_guard ile guest_privilege.target_vm_guard uyuşmuyor')
    validated = validate_guest_privilege_config(
        raw_profile,
        expected_os_family=guest_os_family,
        worker_machine_id=worker_machine_id,
        trusted_verifier_public_key_pem=config.get('trusted_verifier_public_key_pem'),
        trusted_verifier_public_key_path=config.get('trusted_verifier_public_key_path'),
        expected_verifier_pubkey_sha256=config.get('trusted_verifier_public_key_sha256'),
        expected_measurer_pubkey_sha256=config.get('trusted_measurer_public_key_sha256'),
        expected_worker_manifest_sha256=config.get('expected_worker_manifest_sha256'),
        target_vm_guard=top_guard,
        require_live_probe=req_live,
    )
    if guest_os_family == 'linux':
        backend = LinuxGuestPrivilegeBackend(validated, command_runner=runner, require_live_probe=req_live)
    elif guest_os_family == 'windows':
        backend = WindowsGuestPrivilegeBackend(validated, command_runner=runner, require_live_probe=req_live)
    else:
        raise PrivilegeDenied('unsupported_guest_os', f'Desteklenmeyen konuk OS: {guest_os_family!r}')
    register_guest_privilege_operations(registry, backend)
    return backend


def register_guest_privilege_operations(registry, backend):
    """Register `lab.guest.*` operations into a Worker OperationRegistry.

    Note: operations still FAIL CLOSED at Worker `submit` and `_dispatch` unless a valid
    run-bound HMAC-signed `lab_full_authority` grant token is supplied and unrevoked!
    """
    registry.guest_privilege_backend = backend
    if getattr(backend, 'production_backend', False) and isinstance(getattr(backend, 'native_identity', None), dict):
        registry.guest_privilege_identity = copy.deepcopy(backend.native_identity)

    def discover(master, invocation):
        master.check()
        return {
            'ready': True,
            'target_sha256': master.digest,
            'requires_lab_full_authority_grant': True,
            'guest_os_family': getattr(backend, 'guest_os_family', 'unknown'),
            'production_backend': bool(getattr(backend, 'production_backend', False)),
            'network_isolation_verified': bool(getattr(backend, 'network_isolation_verified', False)),
        }

    for op_name in GUEST_OPERATIONS:
        effect = 'read' if op_name in (GUEST_OP_FILE_READ, GUEST_OP_FILE_LIST) else 'persistent'

        def make_handler(name):
            def handler(ctx, params):
                grant_claims = getattr(ctx, 'verified_lab_full_grant', None)
                if not isinstance(grant_claims, dict):
                    raise PrivilegeDenied(
                        'worker_grant_missing',
                        f'Worker yürütme kapısı: {name} için doğrulanmış lab_full_authority yetkisi yok',
                    )
                check_no_hypervisor_or_host_escape(name, params)
                cancel_ev = getattr(ctx, 'cancel_event', None) or threading.Event()
                return backend.execute(ctx, name, params, grant_claims=grant_claims, cancel_event=cancel_ev)
            return handler

        registry.register(Operation(
            op_name,
            '1',
            GUEST_PARAM_SCHEMAS[op_name],
            make_handler(op_name),
            privilege='guest_full',
            effect=effect,
            resource='guest-intervention',
            max_attempts=1,
            discover=discover,
            verification='Worker-enforced run-bound lab_full_authority HMAC grant, immutable guest identity, network-isolation gate, epoch & revocation gate',
            rollback='In-guest mutation; revocation blocks queued/future work and signals best-effort cancel without guaranteeing rollback',
        ))
