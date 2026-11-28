"""Independent LAB network-isolation verifier policy, authenticated measurement channel, durable replay ledger & Ed25519 receipt core.

Security & governance invariants (Stage 6E-R1 — offline code & fixture readiness only):
- Signing alone is NEVER proof of measured isolation. A live `rea.network-isolation-receipt/1`
  receipt (`live_network_probe_performed=True`, `fixture_attestation=False`) MUST satisfy ONE
  canonical strict measurement-binding contract across Verifier, Worker, Controller, and GUI:
  `challenge_nonce` (32-hex), `measurement_evidence_sha256` (64-hex), `measurer_public_key_sha256`
  (64-hex), approved independent `measurement_source`, fresh `measured_utc`, `receipt_sequence >= 1`,
  `worker_manifest_sha256` (64-hex), and short TTL `<= 3600s`.
- Measurement sensor public key and fingerprint are pre-pinned out-of-band at
  `NetworkIsolationVerifierCore.__init__()` — NEVER accepted as an unpinned per-call override.
- `ProductionIsolationVerifierAdapter` is wired as the default `measurement_channel` and fails
  closed (`VerifierBlockedError`) on every reachable live probe/mint/key-provision path until
  external Proxmox/VLAN probe infra and out-of-band HSM/key custody are provisioned.
- Anti-replay, anti-rollback `(issued_utc, receipt_sequence)`, and revocation are backed by an
  atomic durable SQLite ledger (`DurableReceiptLedger`, `0o600`, `PRAGMA synchronous=FULL`,
  fail-closed on corrupt rows).
- File loading uses unified `dir_fd` + `O_DIRECTORY | O_NOFOLLOW` traversal (zero parent-swap TOCTOU).
- `EphemeralTestFixtureSigner` stays strictly in memory, never writes keys, and refuses live claims.
"""
from abc import ABC, abstractmethod
import base64
import copy
import hashlib
import hmac
import ipaddress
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

from rea_lab_guest_privilege import (
    ALLOWED_INDEPENDENT_MEASUREMENT_SOURCES,
    ALLOWED_NETWORK_ISOLATION_BOUNDARIES,
    ATTESTATION_CLASS_FIXTURE,
    ATTESTATION_CLASS_LIVE,
    ATTESTATION_CLASS_UNVERIFIED,
    FIXTURE_NETWORK_ISOLATION_BOUNDARY,
    LIVE_NETWORK_ISOLATION_BOUNDARIES,
    MAX_LIVE_RECEIPT_TTL_SECONDS,
    MAX_MEASUREMENT_AGE_SECONDS,
    MAX_NETWORK_ISOLATION_TTL_SECONDS,
    NETWORK_ISOLATION_RECEIPT_SCHEMA,
    classify_network_isolation_claims,
    open_regular_file_nofollow_dirfd,
    public_key_sha256_from_pem,
    sign_network_isolation_receipt,
    verify_network_isolation_receipt,
)
from rea_operations import canonical, fingerprint
from rea_privilege_grants import PrivilegeDenied

VERIFIER_POLICY_SCHEMA = 'rea.isolation-verifier-policy/1'
MEASUREMENT_CHALLENGE_SCHEMA = 'rea.isolation-measurement-challenge/1'
MEASUREMENT_EVIDENCE_SCHEMA = 'rea.isolation-measurement-evidence/1'
TRUST_ROOT_PIN_SCHEMA = 'rea.isolation-trust-root-pin/1'

FORBIDDEN_MEASUREMENT_SOURCES = frozenset((
    'guest_self_report',
    'cli_flag',
    'manual_override',
    'fixture_mock',
    'unverified_assertion',
    '',
))
ALLOWED_BLOCKED_PROBE_OUTCOMES = frozenset((
    'dropped_timeout',
    'firewall_rejected',
    'no_route_to_host',
))
REQUIRED_MGMT_PROBE_CHECKS = frozenset((
    ('tcp', 8006),
    ('tcp', 22),
    ('icmp', None),
))

DEFAULT_LIVE_RECEIPT_TTL_SECONDS = 900
MAX_CHALLENGE_TTL_SECONDS = 120
MAX_CLOCK_SKEW_SECONDS = 60
DEFAULT_MAX_OUTSTANDING_CHALLENGES = 4096

MAX_PEM_FILE_BYTES = 8192
MAX_RECEIPT_FILE_BYTES = 32768
MAX_PROBE_RESULTS = 64

_HEX32 = re.compile(r'^[a-f0-9]{32}$')
_HEX64 = re.compile(r'^[a-f0-9]{64}$')
_SSH_FP_RE = re.compile(r'^SHA256:[A-Za-z0-9+/]{43}=?$')
_SAFE_ID_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:/-]{1,127}$')
_PRIVATE_KEY_HEADER_RE = re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----')
_SECRET_VALUE_PATTERNS = (
    re.compile(r'PVEAPIToken=', re.IGNORECASE),
    re.compile(r'(?i)\bAuthorization\s*:'),
    re.compile(r'(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}'),
    re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----'),
    re.compile(r'\bsk-[A-Za-z0-9_-]{12,}'),
    re.compile(r'\bAIza[0-9A-Za-z_-]{20,}'),
    re.compile(r'\bgh[pousr]_[A-Za-z0-9]{16,}'),
    re.compile(r'(?i)\b(?:password|passwd|secret|token|api_key|apikey|client_secret)\s*[:=]\s*[^\s\'",;}{]+'),
)


class VerifierBlockedError(PrivilegeDenied):
    """Typed fail-closed error raised when unprovisioned external verifier infra is requested."""

    def __init__(self, code: str = 'production_verifier_blocked_infra_unprovisioned', message: str = '', *, details=None):
        super().__init__(
            code,
            message or (
                'Üretim canlı ağ izolasyonu doğrulayıcısı ENGELLİ: operatör onaylı dış Proxmox/ağ '
                'ölçüm altyapısı ve bant dışı anahtar saklama donanımı/hizmeti sağlanmadı'
            ),
            details=details,
        )


def _normalize_cidr(raw_cidr: str) -> str:
    if not isinstance(raw_cidr, str) or not 4 <= len(raw_cidr.strip()) <= 64 or '/' not in raw_cidr:
        raise PrivilegeDenied('network_isolation_perimeter_invalid', 'Geçerli proxmox_mgmt_cidr gerekli')
    try:
        net = ipaddress.ip_network(raw_cidr.strip(), strict=False)
    except ValueError as exc:
        raise PrivilegeDenied('network_isolation_perimeter_invalid', f'Geçersiz proxmox_mgmt_cidr: {raw_cidr!r}') from exc
    if net.prefixlen <= 0:
        raise PrivilegeDenied('network_isolation_perimeter_invalid', 'Geniş /0 proxmox_mgmt_cidr reddedildi')
    return str(net)


def _parse_canonical_ip_literal(raw_ip: str, *, field_name: str = 'ip'):
    if not isinstance(raw_ip, str) or not raw_ip.strip():
        raise PrivilegeDenied('invalid_ip_literal', f'Geçerli kanonik IP adresi gerekli ({field_name})')
    s = raw_ip.strip()
    try:
        ip = ipaddress.ip_address(s)
    except ValueError as exc:
        raise PrivilegeDenied('invalid_ip_literal', f'Geçersiz IP adresi ({field_name}): {raw_ip!r}') from exc
    if ip.version == 4:
        if not re.fullmatch(r'(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}', s) or str(ip) != s:
            raise PrivilegeDenied('invalid_ip_literal', f'Kanonik olmayan IPv4 adresi reddedildi ({field_name}): {raw_ip!r}')
    else:
        if str(ip) != s.lower():
            raise PrivilegeDenied('invalid_ip_literal', f'Kanonik olmayan IPv6 adresi reddedildi ({field_name}): {raw_ip!r}')
    return ip


def _is_usable_host_in_network(ip, net) -> bool:
    if ip.version != net.version or ip not in net:
        return False
    if ip.version == 4 and net.prefixlen < 31:
        if ip == net.network_address or ip == net.broadcast_address:
            return False
    if ip.version == 6 and net.prefixlen < 127:
        if ip == net.network_address:
            return False
    return True


def _scan_secrets_recursive(obj):
    if isinstance(obj, str):
        for pat in _SECRET_VALUE_PATTERNS:
            if pat.search(obj):
                raise PrivilegeDenied('receipt_contains_secret', 'Makbuz dosyasında özel anahtar veya ham sır tespit edildi')
    elif isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in ('password', 'passwd', 'secret', 'token_secret', 'api_key', 'client_secret', 'private_key', 'authorization'):
                raise PrivilegeDenied('receipt_contains_secret', f'Makbuz içinde yasak sır alanı tespit edildi: {k}')
            _scan_secrets_recursive(v)
    elif isinstance(obj, list):
        for item in obj:
            _scan_secrets_recursive(item)


def load_trusted_verifier_public_key_file(
    path,
    *,
    expected_pubkey_sha256: str | None = None,
    require_private_mode: bool = True,
) -> dict:
    """Safely load and validate an operator-pinned Ed25519 verifier public key PEM file (dir_fd O_NOFOLLOW)."""
    raw, st, p = open_regular_file_nofollow_dirfd(
        path,
        max_bytes=MAX_PEM_FILE_BYTES,
        missing_code='network_isolation_verifier_key_missing',
        unsafe_mode_code='unsafe_verifier_key_file',
        size_code='verifier_key_file_size_invalid',
        require_private_mode=require_private_mode,
    )
    try:
        pem_text = raw.decode('ascii')
    except UnicodeDecodeError as exc:
        raise PrivilegeDenied('network_isolation_invalid_pubkey', 'Genel anahtar dosyası geçerli ASCII PEM değil') from exc
    if _PRIVATE_KEY_HEADER_RE.search(pem_text):
        raise PrivilegeDenied(
            'private_key_in_public_slot',
            'Özel anahtar (PRIVATE KEY) genel anahtar alanına yüklenemez; yalnızca Ed25519 PUBLIC KEY PEM verin',
        )
    try:
        pub_sha = public_key_sha256_from_pem(pem_text)
    except PrivilegeDenied:
        raise
    except Exception as exc:
        raise PrivilegeDenied('network_isolation_invalid_pubkey', f'Geçersiz Ed25519 genel anahtar PEM: {exc}') from exc

    if expected_pubkey_sha256 is not None and str(expected_pubkey_sha256).strip():
        pin = str(expected_pubkey_sha256).strip().lower()
        if not _HEX64.fullmatch(pin):
            raise PrivilegeDenied('network_isolation_pubkey_pin_invalid', 'Beklenen genel anahtar parmak izi 64-hex SHA-256 olmalıdır')
        if not hmac.compare_digest(pub_sha, pin):
            raise PrivilegeDenied(
                'network_isolation_pubkey_pin_mismatch',
                'Yüklenen Ed25519 genel anahtar parmak izi operatörün sabitlediği SHA-256 ile uyuşmuyor',
            )
    return {
        'schema': TRUST_ROOT_PIN_SCHEMA,
        'public_key_pem': pem_text,
        'public_key_sha256': pub_sha,
        'path': str(p),
        'st_dev': int(st.st_dev),
        'st_ino': int(st.st_ino),
        'bytes': len(raw),
    }


def load_signed_isolation_receipt_file(path, *, require_private_mode: bool = False) -> dict:
    """Safely load a signed JSON `rea.network-isolation-receipt/1` envelope file (dir_fd O_NOFOLLOW, fail-closed)."""
    raw, st, p = open_regular_file_nofollow_dirfd(
        path,
        max_bytes=MAX_RECEIPT_FILE_BYTES,
        missing_code='network_isolation_receipt_missing',
        unsafe_mode_code='unsafe_receipt_file',
        size_code='receipt_file_size_invalid',
        require_private_mode=require_private_mode,
    )
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise PrivilegeDenied('network_isolation_receipt_invalid', 'Makbuz dosyası geçerli UTF-8 değil') from exc
    for pat in _SECRET_VALUE_PATTERNS:
        if pat.search(text):
            raise PrivilegeDenied('receipt_contains_secret', 'Makbuz dosyasında özel anahtar veya ham sır tespit edildi')

    def _reject_duplicate_keys(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise PrivilegeDenied('network_isolation_receipt_invalid', f'Makbuz JSON içinde yinelenen anahtar: {k!r}')
            out[k] = v
        return out

    try:
        doc = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except PrivilegeDenied:
        raise
    except Exception as exc:
        raise PrivilegeDenied('network_isolation_receipt_invalid', f'Makbuz dosyası geçerli JSON değil: {exc}') from exc

    _scan_secrets_recursive(doc)

    if not isinstance(doc, dict) or set(doc) != {'claims', 'signature_alg', 'signature_b64'}:
        raise PrivilegeDenied(
            'network_isolation_receipt_invalid',
            'Makbuz zarfı yalnızca claims, signature_alg ve signature_b64 alanlarını içermelidir',
        )
    if not isinstance(doc.get('claims'), dict):
        raise PrivilegeDenied('network_isolation_receipt_invalid', 'Makbuz claims alanı sözlük olmalıdır')
    if doc['claims'].get('schema') != NETWORK_ISOLATION_RECEIPT_SCHEMA:
        raise PrivilegeDenied(
            'network_isolation_receipt_invalid',
            f"Desteklenmeyen makbuz şeması: {doc['claims'].get('schema')!r}",
        )
    return {
        'receipt': doc,
        'receipt_sha256': fingerprint(doc),
        'path': str(p),
        'st_dev': int(st.st_dev),
        'st_ino': int(st.st_ino),
        'bytes': len(raw),
    }


def classify_receipt_attestation(claims: dict) -> dict:
    """Single canonical live-vs-fixture attestation classifier (delegates to `classify_network_isolation_claims`)."""
    return classify_network_isolation_claims(claims)


class DurableReceiptLedger:
    """Atomic, persistent, fail-closed SQLite anti-replay / anti-rollback / revocation ledger (`0o600`, FULL sync).

    Distinguishes:
    - Safe validation of the EXACT currently active unrevoked `(receipt_id, receipt_sha256)` at every op (`verify_active`).
    - Strictly monotonic installation/renewal (`record_install`): rejects revoked `receipt_id`, replayed
      `receipt_id`, older `issued_utc`, and missing/non-advancing `receipt_sequence`.
    """

    durable = True

    def __init__(self, db_path):
        raw_p = Path(db_path)
        if not raw_p.is_absolute():
            raise PrivilegeDenied('invalid_path', 'Makbuz defteri yolu mutlak olmalıdır')
        if raw_p.is_symlink() or (raw_p.parent.exists() and raw_p.parent.is_symlink()):
            raise PrivilegeDenied('symlink_escape', f'Symlink makbuz defteri yolu reddedildi: {raw_p}')
        self.db_path = raw_p.resolve()
        self.db_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = None
        try:
            self._db = sqlite3.connect(str(self.db_path), check_same_thread=False)
            try:
                os.chmod(self.db_path, 0o600)
            except OSError:
                pass
            self._db.row_factory = sqlite3.Row
            self._db.execute('PRAGMA busy_timeout=5000')
            self._db.execute('PRAGMA synchronous=FULL')
            self._init_and_verify_schema()
        except PrivilegeDenied:
            self.close()
            raise
        except (sqlite3.Error, OSError, ValueError) as exc:
            self.close()
            raise PrivilegeDenied(
                'corrupt_receipt_ledger',
                f'Kalıcı makbuz defteri açılamadı veya bozuk (fail-closed): {type(exc).__name__}',
            ) from exc

    def _init_and_verify_schema(self):
        with self._lock:
            try:
                qc = self._db.execute('PRAGMA quick_check').fetchone()
                if qc is None or str(qc[0]).lower() != 'ok':
                    raise PrivilegeDenied('corrupt_receipt_ledger', 'SQLite quick_check başarısız (bozuk makbuz defteri)')
                self._db.executescript('''
                    BEGIN IMMEDIATE;
                    CREATE TABLE IF NOT EXISTS isolation_receipt_watermarks (
                        binding_key TEXT PRIMARY KEY,
                        active_receipt_id TEXT NOT NULL,
                        active_receipt_sha256 TEXT NOT NULL,
                        last_issued_utc INTEGER NOT NULL,
                        last_sequence INTEGER NOT NULL,
                        updated_utc REAL NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS isolation_receipt_seen (
                        receipt_id TEXT PRIMARY KEY,
                        binding_key TEXT NOT NULL,
                        receipt_sha256 TEXT NOT NULL,
                        issued_utc INTEGER NOT NULL,
                        receipt_sequence INTEGER NOT NULL,
                        recorded_utc REAL NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS isolation_receipt_revocations (
                        receipt_id TEXT PRIMARY KEY,
                        reason TEXT NOT NULL,
                        revoked_utc REAL NOT NULL
                    );
                    COMMIT;
                ''')
                # Fail closed on ANY corrupted/malformed persisted row at startup!
                for row in self._db.execute('SELECT * FROM isolation_receipt_watermarks').fetchall():
                    if (not isinstance(row['binding_key'], str) or not row['binding_key']
                            or not isinstance(row['active_receipt_id'], str) or not _HEX32.fullmatch(row['active_receipt_id'])
                            or not isinstance(row['active_receipt_sha256'], str) or not _HEX64.fullmatch(row['active_receipt_sha256'])
                            or type(row['last_issued_utc']) is not int or row['last_issued_utc'] < 0
                            or type(row['last_sequence']) is not int or row['last_sequence'] < 0):
                        raise PrivilegeDenied('corrupt_receipt_ledger', 'Bozuk isolation_receipt_watermarks satırı tespit edildi (fail-closed)')
                for row in self._db.execute('SELECT * FROM isolation_receipt_seen').fetchall():
                    if (not isinstance(row['receipt_id'], str) or not _HEX32.fullmatch(row['receipt_id'])
                            or not isinstance(row['binding_key'], str) or not row['binding_key']
                            or not isinstance(row['receipt_sha256'], str) or not _HEX64.fullmatch(row['receipt_sha256'])
                            or type(row['issued_utc']) is not int or row['issued_utc'] < 0
                            or type(row['receipt_sequence']) is not int or row['receipt_sequence'] < 0):
                        raise PrivilegeDenied('corrupt_receipt_ledger', 'Bozuk isolation_receipt_seen satırı tespit edildi (fail-closed)')
                for row in self._db.execute('SELECT * FROM isolation_receipt_revocations').fetchall():
                    if not isinstance(row['receipt_id'], str) or not _HEX32.fullmatch(row['receipt_id']):
                        raise PrivilegeDenied('corrupt_receipt_ledger', 'Bozuk isolation_receipt_revocations satırı tespit edildi (fail-closed)')
            except PrivilegeDenied:
                raise
            except (sqlite3.Error, OSError) as exc:
                raise PrivilegeDenied(
                    'corrupt_receipt_ledger',
                    f'Kalıcı makbuz defteri bütünlük doğrulaması başarısız (fail-closed): {type(exc).__name__}',
                ) from exc

    def close(self):
        with self._lock:
            if self._db is not None:
                try:
                    self._db.close()
                except Exception:
                    pass
                self._db = None

    def is_revoked(self, receipt_id: str) -> bool:
        with self._lock:
            try:
                row = self._db.execute(
                    'SELECT 1 FROM isolation_receipt_revocations WHERE receipt_id=?',
                    (receipt_id,),
                ).fetchone()
                return row is not None
            except sqlite3.Error as exc:
                raise PrivilegeDenied('corrupt_receipt_ledger', f'Makbuz iptal sorgusu başarısız: {type(exc).__name__}') from exc

    def revoke_receipt(self, receipt_id: str, *, reason: str = 'operator_revoked'):
        if not isinstance(receipt_id, str) or not _HEX32.fullmatch(receipt_id):
            raise PrivilegeDenied('network_isolation_receipt_invalid', 'Geçerli 32-hex receipt_id gerekli')
        with self._lock:
            try:
                self._db.execute('BEGIN IMMEDIATE')
                try:
                    self._db.execute(
                        'INSERT OR REPLACE INTO isolation_receipt_revocations(receipt_id, reason, revoked_utc) VALUES(?,?,?)',
                        (receipt_id, str(reason or 'operator_revoked')[:200], time.time()),
                    )
                    self._db.commit()
                except BaseException:
                    self._db.rollback()
                    raise
            except PrivilegeDenied:
                raise
            except sqlite3.Error as exc:
                raise PrivilegeDenied('corrupt_receipt_ledger', f'Makbuz iptali kalıcılaştırılamadı: {type(exc).__name__}') from exc

    def verify_active(self, *, binding_key: str, receipt_id: str, receipt_sha256: str) -> bool:
        """Verify that `(receipt_id, receipt_sha256)` is unrevoked and matches the current active receipt."""
        with self._lock:
            try:
                if self.is_revoked(receipt_id):
                    raise PrivilegeDenied('network_isolation_receipt_revoked', 'Bu ağ izolasyonu makbuzu iptal edildi')
                wm = self._db.execute(
                    'SELECT active_receipt_id, active_receipt_sha256 FROM isolation_receipt_watermarks WHERE binding_key=?',
                    (binding_key,),
                ).fetchone()
                if wm is None:
                    raise PrivilegeDenied(
                        'network_isolation_receipt_not_registered',
                        'Aktif makbuz kalıcı anti-replay defterine kayıtlı değil',
                    )
                if wm['active_receipt_id'] != receipt_id or wm['active_receipt_sha256'] != receipt_sha256:
                    raise PrivilegeDenied(
                        'network_isolation_receipt_superseded',
                        'Bu makbuz daha yeni bir makbuzla geçersiz kılındı veya eşleşmiyor',
                    )
                return True
            except PrivilegeDenied:
                raise
            except sqlite3.Error as exc:
                raise PrivilegeDenied('corrupt_receipt_ledger', f'Aktif makbuz doğrulaması başarısız: {type(exc).__name__}') from exc

    def import_prebind_state(self, state: dict) -> dict:
        """Atomically migrate pre-bind `InMemoryReceiptLedger` watermarks, seen IDs, and revocations (S6E-R1-N05).

        Never downgrades an existing durable watermark or resurrects a durably revoked receipt!
        """
        if not isinstance(state, dict):
            return {'migrated_revocations': 0, 'migrated_seen': 0, 'migrated_watermarks': 0}
        now_ts = time.time()
        mig_rev = mig_seen = mig_wm = 0
        with self._lock:
            try:
                self._db.execute('BEGIN IMMEDIATE')
                try:
                    for rid in sorted(state.get('revoked') or ()):
                        if isinstance(rid, str) and _HEX32.fullmatch(rid):
                            self._db.execute(
                                'INSERT OR IGNORE INTO isolation_receipt_revocations(receipt_id, reason, revoked_utc) VALUES(?,?,?)',
                                (rid, 'migrated_prebind_revocation', now_ts),
                            )
                            mig_rev += 1
                    for rid, meta in (state.get('seen') or {}).items():
                        if not isinstance(rid, str) or not _HEX32.fullmatch(rid) or not isinstance(meta, dict):
                            continue
                        bkey = str(meta.get('binding_key') or '')
                        rsha = str(meta.get('receipt_sha256') or '')
                        iutc = meta.get('issued_utc', 0)
                        seq = meta.get('receipt_sequence', 0)
                        if bkey and _HEX64.fullmatch(rsha) and type(iutc) is int and type(seq) is int:
                            self._db.execute(
                                'INSERT OR IGNORE INTO isolation_receipt_seen'
                                '(receipt_id, binding_key, receipt_sha256, issued_utc, receipt_sequence, recorded_utc) '
                                'VALUES(?,?,?,?,?,?)',
                                (rid, bkey, rsha, max(0, iutc), max(0, seq), now_ts),
                            )
                            mig_seen += 1
                    for bkey, wm in (state.get('watermarks') or {}).items():
                        if not isinstance(bkey, str) or not bkey or not isinstance(wm, dict):
                            continue
                        arid = wm.get('active_receipt_id')
                        asha = wm.get('active_receipt_sha256')
                        li = wm.get('last_issued_utc')
                        ls = wm.get('last_sequence')
                        if (not isinstance(arid, str) or not _HEX32.fullmatch(arid)
                                or not isinstance(asha, str) or not _HEX64.fullmatch(asha)
                                or type(li) is not int or type(ls) is not int):
                            continue
                        if self._db.execute('SELECT 1 FROM isolation_receipt_revocations WHERE receipt_id=?', (arid,)).fetchone():
                            raise PrivilegeDenied('network_isolation_receipt_revoked', 'Ön-bağlı makbuz kalıcı defterde iptal edilmiş')
                        cur_wm = self._db.execute(
                            'SELECT active_receipt_id, active_receipt_sha256, last_issued_utc, last_sequence '
                            'FROM isolation_receipt_watermarks WHERE binding_key=?',
                            (bkey,),
                        ).fetchone()
                        if cur_wm is None:
                            self._db.execute(
                                'INSERT INTO isolation_receipt_watermarks'
                                '(binding_key, active_receipt_id, active_receipt_sha256, last_issued_utc, last_sequence, updated_utc) '
                                'VALUES(?,?,?,?,?,?)',
                                (bkey, arid, asha, li, ls, now_ts),
                            )
                            mig_wm += 1
                        elif cur_wm['active_receipt_id'] == arid and cur_wm['active_receipt_sha256'] == asha:
                            continue
                        elif li < cur_wm['last_issued_utc'] or (cur_wm['last_sequence'] > 0 and ls <= cur_wm['last_sequence']):
                            raise PrivilegeDenied(
                                'network_isolation_receipt_rollback',
                                'Ön-bağlı makbuz kalıcı defterdeki daha yeni filigranla çelişiyor (rollback reddedildi)',
                            )
                        else:
                            self._db.execute(
                                'UPDATE isolation_receipt_watermarks '
                                'SET active_receipt_id=?, active_receipt_sha256=?, last_issued_utc=?, last_sequence=?, updated_utc=? '
                                'WHERE binding_key=?',
                                (arid, asha, li, max(ls, cur_wm['last_sequence']), now_ts, bkey),
                            )
                            mig_wm += 1
                    self._db.commit()
                    return {'migrated_revocations': mig_rev, 'migrated_seen': mig_seen, 'migrated_watermarks': mig_wm}
                except BaseException:
                    self._db.rollback()
                    raise
            except PrivilegeDenied:
                raise
            except sqlite3.Error as exc:
                raise PrivilegeDenied('corrupt_receipt_ledger', f'Ön-bağlı makbuz defteri aktarımı başarısız: {type(exc).__name__}') from exc

    def record_install(
        self,
        *,
        binding_key: str,
        receipt_id: str,
        receipt_sha256: str,
        issued_utc: int,
        receipt_sequence: int,
        require_sequence: bool = True,
        allow_renewal: bool = True,
        allow_same_active: bool = False,
    ) -> dict:
        if not isinstance(receipt_id, str) or not _HEX32.fullmatch(receipt_id):
            raise PrivilegeDenied('network_isolation_receipt_invalid', 'Geçerli 32-hex receipt_id gerekli')
        if not isinstance(receipt_sha256, str) or not _HEX64.fullmatch(receipt_sha256):
            raise PrivilegeDenied('network_isolation_receipt_invalid', 'Geçerli 64-hex receipt_sha256 gerekli')
        if type(issued_utc) is not int or issued_utc < 0:
            raise PrivilegeDenied('network_isolation_timestamp_invalid', 'Geçersiz issued_utc')
        seq = receipt_sequence if type(receipt_sequence) is int and receipt_sequence >= 0 else 0
        if require_sequence and seq < 1:
            raise PrivilegeDenied('network_isolation_sequence_invalid', 'Canlı makbuz için receipt_sequence >= 1 zorunludur')

        with self._lock:
            self._db.execute('BEGIN IMMEDIATE')
            try:
                rev = self._db.execute(
                    'SELECT 1 FROM isolation_receipt_revocations WHERE receipt_id=?',
                    (receipt_id,),
                ).fetchone()
                if rev is not None:
                    raise PrivilegeDenied('network_isolation_receipt_revoked', 'Bu ağ izolasyonu makbuzu iptal edildi')

                wm = self._db.execute(
                    'SELECT active_receipt_id, active_receipt_sha256, last_issued_utc, last_sequence '
                    'FROM isolation_receipt_watermarks WHERE binding_key=?',
                    (binding_key,),
                ).fetchone()

                if wm is not None and wm['active_receipt_id'] == receipt_id and wm['active_receipt_sha256'] == receipt_sha256:
                    if allow_same_active:
                        self._db.commit()
                        return {
                            'status': 'same_active_verified',
                            'active_receipt_id': receipt_id,
                            'last_issued_utc': wm['last_issued_utc'],
                            'last_sequence': wm['last_sequence'],
                        }
                    raise PrivilegeDenied(
                        'network_isolation_receipt_replayed',
                        'Aynı receipt_id yeniden yüklenemez (replay reddedildi)',
                    )

                seen = self._db.execute(
                    'SELECT binding_key, receipt_sha256 FROM isolation_receipt_seen WHERE receipt_id=?',
                    (receipt_id,),
                ).fetchone()
                if seen is not None:
                    raise PrivilegeDenied(
                        'network_isolation_receipt_replayed',
                        'Önceden görülmüş veya geçersiz kılınmış receipt_id yeniden kullanılamaz (replay reddedildi)',
                    )

                if wm is not None:
                    if not allow_renewal:
                        raise PrivilegeDenied('network_isolation_renewal_denied', 'Makbuz yenilemesi bu bağlamda devre dışı')
                    if issued_utc < wm['last_issued_utc']:
                        raise PrivilegeDenied(
                            'network_isolation_receipt_rollback',
                            'Daha eski issued_utc değerine sahip makbuz reddedildi (geri sarma/replay)',
                        )
                    # S6E-F04: Omitting sequence (0) NEVER bypasses watermark when last_sequence > 0 or live mode!
                    if wm['last_sequence'] > 0 and seq <= wm['last_sequence']:
                        raise PrivilegeDenied(
                            'network_isolation_receipt_rollback',
                            'Daha eski, eşit veya eksik receipt_sequence reddedildi (geri sarma/replay)',
                        )

                now_ts = time.time()
                self._db.execute(
                    'INSERT INTO isolation_receipt_seen(receipt_id, binding_key, receipt_sha256, issued_utc, receipt_sequence, recorded_utc) '
                    'VALUES(?,?,?,?,?,?)',
                    (receipt_id, binding_key, receipt_sha256, issued_utc, seq, now_ts),
                )
                self._db.execute(
                    'INSERT OR REPLACE INTO isolation_receipt_watermarks '
                    '(binding_key, active_receipt_id, active_receipt_sha256, last_issued_utc, last_sequence, updated_utc) '
                    'VALUES(?,?,?,?,?,?)',
                    (binding_key, receipt_id, receipt_sha256, issued_utc, max(seq, wm['last_sequence'] if wm else 0), now_ts),
                )
                self._db.commit()
                return {
                    'status': 'installed',
                    'active_receipt_id': receipt_id,
                    'last_issued_utc': issued_utc,
                    'last_sequence': max(seq, wm['last_sequence'] if wm else 0),
                }
            except PrivilegeDenied:
                try:
                    self._db.rollback()
                except sqlite3.Error:
                    pass
                raise
            except sqlite3.Error as exc:
                try:
                    self._db.rollback()
                except sqlite3.Error:
                    pass
                raise PrivilegeDenied('corrupt_receipt_ledger', f'Makbuz kaydı yazılamadı: {type(exc).__name__}') from exc
            except BaseException:
                try:
                    self._db.rollback()
                except sqlite3.Error:
                    pass
                raise


class InMemoryReceiptLedger:
    """Thread-safe in-memory anti-replay/rollback/revocation ledger (non-durable; offline/pre-run use only)."""

    durable = False

    def __init__(self):
        self._lock = threading.RLock()
        self._watermarks = {}
        self._seen = {}
        self._revoked = set()

    def close(self):
        return None

    def export_state(self) -> dict:
        with self._lock:
            return {
                'watermarks': copy.deepcopy(self._watermarks),
                'seen': copy.deepcopy(self._seen),
                'revoked': sorted(self._revoked),
            }

    def is_revoked(self, receipt_id: str) -> bool:
        with self._lock:
            return receipt_id in self._revoked

    def revoke_receipt(self, receipt_id: str, *, reason: str = 'operator_revoked'):
        if not isinstance(receipt_id, str) or not _HEX32.fullmatch(receipt_id):
            raise PrivilegeDenied('network_isolation_receipt_invalid', 'Geçerli 32-hex receipt_id gerekli')
        with self._lock:
            self._revoked.add(receipt_id)

    def verify_active(self, *, binding_key: str, receipt_id: str, receipt_sha256: str) -> bool:
        with self._lock:
            if receipt_id in self._revoked:
                raise PrivilegeDenied('network_isolation_receipt_revoked', 'Bu ağ izolasyonu makbuzu iptal edildi')
            wm = self._watermarks.get(binding_key)
            if wm is None:
                raise PrivilegeDenied('network_isolation_receipt_not_registered', 'Aktif makbuz anti-replay defterinde kayıtlı değil')
            if wm['active_receipt_id'] != receipt_id or wm['active_receipt_sha256'] != receipt_sha256:
                raise PrivilegeDenied('network_isolation_receipt_superseded', 'Bu makbuz daha yeni bir makbuzla geçersiz kılındı')
            return True

    def record_install(
        self,
        *,
        binding_key: str,
        receipt_id: str,
        receipt_sha256: str,
        issued_utc: int,
        receipt_sequence: int,
        require_sequence: bool = True,
        allow_renewal: bool = True,
        allow_same_active: bool = False,
    ) -> dict:
        if not isinstance(receipt_id, str) or not _HEX32.fullmatch(receipt_id):
            raise PrivilegeDenied('network_isolation_receipt_invalid', 'Geçerli 32-hex receipt_id gerekli')
        if not isinstance(receipt_sha256, str) or not _HEX64.fullmatch(receipt_sha256):
            raise PrivilegeDenied('network_isolation_receipt_invalid', 'Geçerli 64-hex receipt_sha256 gerekli')
        if type(issued_utc) is not int or issued_utc < 0:
            raise PrivilegeDenied('network_isolation_timestamp_invalid', 'Geçersiz issued_utc')
        seq = receipt_sequence if type(receipt_sequence) is int and receipt_sequence >= 0 else 0
        if require_sequence and seq < 1:
            raise PrivilegeDenied('network_isolation_sequence_invalid', 'Canlı makbuz için receipt_sequence >= 1 zorunludur')

        with self._lock:
            if receipt_id in self._revoked:
                raise PrivilegeDenied('network_isolation_receipt_revoked', 'Bu ağ izolasyonu makbuzu iptal edildi')
            wm = self._watermarks.get(binding_key)
            if wm is not None and wm['active_receipt_id'] == receipt_id and wm['active_receipt_sha256'] == receipt_sha256:
                if allow_same_active:
                    return dict(wm, status='same_active_verified')
                raise PrivilegeDenied('network_isolation_receipt_replayed', 'Aynı receipt_id yeniden kullanılamaz (replay reddedildi)')
            if receipt_id in self._seen:
                raise PrivilegeDenied('network_isolation_receipt_replayed', 'Önceden görülmüş receipt_id yeniden kullanılamaz (replay reddedildi)')
            if wm is not None:
                if not allow_renewal:
                    raise PrivilegeDenied('network_isolation_renewal_denied', 'Makbuz yenilemesi devre dışı')
                if issued_utc < wm['last_issued_utc']:
                    raise PrivilegeDenied('network_isolation_receipt_rollback', 'Daha eski issued_utc reddedildi (geri sarma/replay)')
                if wm['last_sequence'] > 0 and seq <= wm['last_sequence']:
                    raise PrivilegeDenied('network_isolation_receipt_rollback', 'Daha eski, eşit veya eksik receipt_sequence reddedildi (geri sarma/replay)')
            self._seen[receipt_id] = {
                'binding_key': binding_key,
                'receipt_sha256': receipt_sha256,
                'issued_utc': issued_utc,
                'receipt_sequence': seq,
            }
            new_wm = {
                'active_receipt_id': receipt_id,
                'active_receipt_sha256': receipt_sha256,
                'last_issued_utc': issued_utc,
                'last_sequence': max(seq, wm['last_sequence'] if wm else 0),
            }
            self._watermarks[binding_key] = new_wm
            return dict(new_wm, status='installed')


def issue_measurement_challenge(
    *,
    verifier_id: str,
    guest_machine_id: str,
    guest_os_family: str,
    worker_manifest_sha256: str,
    network_perimeter_id: str,
    proxmox_mgmt_cidr: str,
    proxmox_mgmt_endpoints: list[str] | tuple[str, ...] = (),
    ssh_host_key_sha256: str | None = None,
    ttl_seconds: int = 60,
    now: int | None = None,
) -> dict:
    """Issue a short-lived, single-use cryptographic challenge binding an independent isolation probe."""
    if not isinstance(verifier_id, str) or not _SAFE_ID_RE.fullmatch(verifier_id.strip()):
        raise PrivilegeDenied('invalid_verifier_id', 'Geçerli verifier_id gerekli')
    if not isinstance(guest_machine_id, str) or not _HEX32.fullmatch(guest_machine_id) or guest_machine_id == 'local':
        raise PrivilegeDenied('invalid_guest_identity', 'Geçerli 32-hex konuk machine_id gerekli')
    fam = str(guest_os_family or '').strip().lower()
    if fam not in ('linux', 'windows'):
        raise PrivilegeDenied('unsupported_guest_os', f'Desteklenmeyen konuk OS ailesi: {guest_os_family!r}')
    if not isinstance(worker_manifest_sha256, str) or not _HEX64.fullmatch(worker_manifest_sha256):
        raise PrivilegeDenied('network_isolation_manifest_missing', 'Geçerli 64-hex worker_manifest_sha256 gerekli')
    if not isinstance(network_perimeter_id, str) or not _SAFE_ID_RE.fullmatch(network_perimeter_id.strip()):
        raise PrivilegeDenied('network_isolation_perimeter_invalid', 'Geçerli network_perimeter_id gerekli')
    norm_cidr = _normalize_cidr(proxmox_mgmt_cidr)
    mgmt_net = ipaddress.ip_network(norm_cidr, strict=False)

    norm_endpoints = []
    if proxmox_mgmt_endpoints:
        if not isinstance(proxmox_mgmt_endpoints, (list, tuple)) or len(proxmox_mgmt_endpoints) > 16:
            raise PrivilegeDenied('invalid_mgmt_endpoints', 'proxmox_mgmt_endpoints en fazla 16 IP içerebilir')
        for raw_ep in proxmox_mgmt_endpoints:
            ep_ip = _parse_canonical_ip_literal(raw_ep, field_name='proxmox_mgmt_endpoints')
            if not _is_usable_host_in_network(ep_ip, mgmt_net):
                raise PrivilegeDenied(
                    'measurement_probe_outside_mgmt_cidr',
                    f'Yönetim hedefi ({ep_ip}) {norm_cidr} içinde kullanılabilir bir konak IP değil',
                )
            if str(ep_ip) not in norm_endpoints:
                norm_endpoints.append(str(ep_ip))

    if ssh_host_key_sha256 is not None:
        if not isinstance(ssh_host_key_sha256, str) or not _SSH_FP_RE.fullmatch(ssh_host_key_sha256):
            raise PrivilegeDenied('network_isolation_ssh_key_mismatch', 'Geçersiz ssh_host_key_sha256 pini')
    if type(ttl_seconds) is not int or not 5 <= ttl_seconds <= MAX_CHALLENGE_TTL_SECONDS:
        raise PrivilegeDenied('invalid_challenge_ttl', f'Ölçüm meydan okuma süresi 5–{MAX_CHALLENGE_TTL_SECONDS} sn olmalıdır')

    ts = int(time.time() if now is None else now)
    body = {
        'schema': MEASUREMENT_CHALLENGE_SCHEMA,
        'challenge_id': uuid.uuid4().hex,
        'challenge_nonce': secrets.token_hex(16),
        'verifier_id': verifier_id.strip(),
        'guest_machine_id': guest_machine_id,
        'guest_os_family': fam,
        'worker_manifest_sha256': worker_manifest_sha256,
        'network_perimeter_id': network_perimeter_id.strip(),
        'proxmox_mgmt_cidr': norm_cidr,
        'proxmox_mgmt_endpoints': norm_endpoints,
        'ssh_host_key_sha256': ssh_host_key_sha256,
        'issued_utc': ts,
        'expires_utc': ts + ttl_seconds,
    }
    return dict(body, challenge_sha256=fingerprint(body))


def validate_measurement_evidence(
    evidence: dict,
    *,
    challenge: dict,
    expected_measurer_pubkey_pem: str | bytes | None = None,
    expected_measurer_pubkey_sha256: str | None = None,
    require_measurer_signature: bool = True,
    now: int | None = None,
) -> dict:
    """Strictly validate independent, challenge-bound, authenticated network-isolation measurement evidence.

    S6E-F07 hardened coverage:
    - Requires pinned Ed25519 sensor signature (never caller-unverified).
    - Requires `guest_vantage` (`guest_ip` strictly outside `proxmox_mgmt_cidr`, `guest_nic_or_tap`, `vlan_or_bridge`).
    - Requires `firewall_ruleset_sha256` (64-hex hypervisor/host firewall ruleset identity).
    - Requires `proxmox_mgmt_endpoints` (canonical usable host IPs in `proxmox_mgmt_cidr`) and mandatory
      blocked probes covering `tcp/8006` (Proxmox API), `tcp/22` (Proxmox SSH), AND `icmp` on each endpoint.
    """
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    if not isinstance(challenge, dict) or challenge.get('schema') != MEASUREMENT_CHALLENGE_SCHEMA:
        raise PrivilegeDenied('invalid_measurement_challenge', 'Geçerli ölçüm meydan okuması gerekli')
    chal_body = {k: v for k, v in challenge.items() if k != 'challenge_sha256'}
    if challenge.get('challenge_sha256') != fingerprint(chal_body):
        raise PrivilegeDenied('invalid_measurement_challenge', 'Ölçüm meydan okuması bütünlük özeti uyuşmuyor')

    ts = int(time.time() if now is None else now)
    if type(challenge.get('issued_utc')) is not int or type(challenge.get('expires_utc')) is not int:
        raise PrivilegeDenied('invalid_measurement_challenge', 'Ölçüm meydan okuması zaman damgaları geçersiz')
    if ts >= challenge['expires_utc']:
        raise PrivilegeDenied('measurement_challenge_expired', 'Ölçüm meydan okumasının süresi dolmuş')

    if not isinstance(evidence, dict):
        raise PrivilegeDenied('measurement_evidence_missing', 'Bağımsız ağ ölçüm kanıtı eksik; salt imza kanıt değildir')
    if set(evidence) != {'claims', 'signature_alg', 'signature_b64'}:
        raise PrivilegeDenied(
            'measurement_evidence_invalid',
            'Ölçüm kanıtı imzalı zarf biçiminde (claims, signature_alg, signature_b64) olmalıdır',
        )
    if evidence.get('signature_alg') != 'ed25519':
        raise PrivilegeDenied('measurement_signature_invalid', 'Ölçüm kanıtı yalnız Ed25519 imzası kullanabilir')
    mclaims = evidence.get('claims')
    msig_b64 = evidence.get('signature_b64')
    if not isinstance(mclaims, dict) or not isinstance(msig_b64, str) or not msig_b64.strip():
        raise PrivilegeDenied('measurement_evidence_invalid', 'Ölçüm kanıtı claims/signature alanları geçersiz')

    measurer_pub_sha = None
    if require_measurer_signature or expected_measurer_pubkey_pem is not None:
        if expected_measurer_pubkey_pem is None:
            raise PrivilegeDenied(
                'measurer_pubkey_missing',
                'Bağımsız ölçüm sensörünün sabitlenmiş Ed25519 genel anahtarı sağlanmadı',
            )
        raw_pem = (
            expected_measurer_pubkey_pem.encode('ascii')
            if isinstance(expected_measurer_pubkey_pem, str)
            else bytes(expected_measurer_pubkey_pem)
        )
        if b'PRIVATE KEY-----' in raw_pem:
            raise PrivilegeDenied('private_key_in_public_slot', 'Sensör özel anahtarı genel anahtar alanına verilemez')
        try:
            pub = serialization.load_pem_public_key(raw_pem)
        except Exception as exc:
            raise PrivilegeDenied('measurer_pubkey_invalid', f'Geçersiz ölçüm sensörü genel anahtarı: {exc}') from exc
        if not isinstance(pub, Ed25519PublicKey):
            raise PrivilegeDenied('measurer_pubkey_invalid', 'Ölçüm sensörü yalnızca Ed25519 anahtarı kullanabilir')
        raw_pub = pub.public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
        measurer_pub_sha = hashlib.sha256(raw_pub).hexdigest()
        if expected_measurer_pubkey_sha256 is not None:
            pin = str(expected_measurer_pubkey_sha256).strip().lower()
            if not _HEX64.fullmatch(pin) or not hmac.compare_digest(measurer_pub_sha, pin):
                raise PrivilegeDenied('measurer_pubkey_pin_mismatch', 'Ölçüm sensörü anahtar parmak izi uyuşmuyor')
        try:
            sig_bytes = base64.b64decode(msig_b64, validate=True)
        except Exception as exc:
            raise PrivilegeDenied('measurement_signature_invalid', 'Ölçüm kanıtı imzası geçerli base64 değil') from exc
        if len(sig_bytes) != 64:
            raise PrivilegeDenied('measurement_signature_invalid', 'Ölçüm kanıtı Ed25519 imzası 64 bayt olmalıdır')
        try:
            pub.verify(sig_bytes, canonical(mclaims).encode('utf-8'))
        except InvalidSignature as exc:
            raise PrivilegeDenied('measurement_signature_invalid', 'Ölçüm kanıtı Ed25519 imzası doğrulanamadı') from exc
        if mclaims.get('measurer_public_key_sha256') != measurer_pub_sha:
            raise PrivilegeDenied('measurer_pubkey_pin_mismatch', 'Ölçüm kanıtındaki sensör anahtar özeti uyuşmuyor')

    if mclaims.get('schema') != MEASUREMENT_EVIDENCE_SCHEMA:
        raise PrivilegeDenied('measurement_evidence_invalid', 'Geçersiz ölçüm kanıtı şeması')
    if mclaims.get('fixture_attestation') is not False:
        raise PrivilegeDenied(
            'fixture_evidence_rejected_for_live_receipt',
            'Test fixture ölçüm kanıtı canlı ağ izolasyonu makbuzu üretmek için kullanılamaz',
        )
    if mclaims.get('live_network_probe_performed') is not True:
        raise PrivilegeDenied('live_probe_not_performed', 'Canlı ağ yoklaması gerçekleştirilmeden canlı makbuz imzalanamaz')

    source = str(mclaims.get('measurement_source') or '').strip()
    if source in FORBIDDEN_MEASUREMENT_SOURCES or source not in ALLOWED_INDEPENDENT_MEASUREMENT_SOURCES:
        raise PrivilegeDenied(
            'untrusted_measurement_source',
            f'Güvenilmeyen ölçüm kaynağı reddedildi: {source!r} (konuk beyanı veya CLI bayrağı kabul edilmez)',
        )
    if not isinstance(mclaims.get('measurer_id'), str) or not _SAFE_ID_RE.fullmatch(mclaims['measurer_id'].strip()):
        raise PrivilegeDenied('measurement_evidence_invalid', 'Geçerli measurer_id gerekli')

    # Challenge & target binding checks
    if (mclaims.get('challenge_id') != challenge['challenge_id']
            or mclaims.get('challenge_nonce') != challenge['challenge_nonce']
            or mclaims.get('challenge_sha256') != challenge['challenge_sha256']):
        raise PrivilegeDenied('measurement_challenge_mismatch', 'Ölçüm kanıtı beklenen tek kullanımlık meydan okumaya bağlı değil')
    if mclaims.get('guest_machine_id') != challenge['guest_machine_id']:
        raise PrivilegeDenied('network_isolation_machine_mismatch', 'Ölçüm kanıtındaki guest_machine_id uyuşmuyor')
    if mclaims.get('guest_os_family') != challenge['guest_os_family']:
        raise PrivilegeDenied('network_isolation_os_mismatch', 'Ölçüm kanıtındaki guest_os_family uyuşmuyor')
    if mclaims.get('worker_manifest_sha256') != challenge['worker_manifest_sha256']:
        raise PrivilegeDenied('network_isolation_manifest_mismatch', 'Ölçüm kanıtındaki worker_manifest_sha256 uyuşmuyor')
    if mclaims.get('network_perimeter_id') != challenge['network_perimeter_id']:
        raise PrivilegeDenied('network_isolation_perimeter_mismatch', 'Ölçüm kanıtındaki network_perimeter_id uyuşmuyor')
    if mclaims.get('ssh_host_key_sha256') != challenge.get('ssh_host_key_sha256'):
        raise PrivilegeDenied('network_isolation_ssh_key_mismatch', 'Ölçüm kanıtındaki ssh_host_key_sha256 uyuşmuyor')

    ev_cidr = _normalize_cidr(mclaims.get('proxmox_mgmt_cidr', ''))
    if ev_cidr != challenge['proxmox_mgmt_cidr']:
        raise PrivilegeDenied('network_isolation_cidr_mismatch', 'Ölçüm kanıtındaki proxmox_mgmt_cidr meydan okumayla uyuşmuyor')
    mgmt_net = ipaddress.ip_network(ev_cidr, strict=False)

    bk = mclaims.get('boundary_kind')
    if bk not in LIVE_NETWORK_ISOLATION_BOUNDARIES:
        raise PrivilegeDenied(
            'network_isolation_boundary_invalid',
            f'Canlı ölçüm kanıtı gerçek izolasyon sınırı içermelidir (alınan: {bk!r})',
        )
    if mclaims.get('proxmox_mgmt_unreachable_verified') is not True or mclaims.get('all_mgmt_probes_blocked') is not True:
        raise PrivilegeDenied('network_isolation_unverified', 'Ölçüm kanıtı Proxmox yönetim ağı erişilemezliğini doğrulamıyor')

    # S6E-F07: Mandatory source guest-vantage binding & current firewall ruleset digest!
    vantage = mclaims.get('guest_vantage')
    if not isinstance(vantage, dict):
        raise PrivilegeDenied('measurement_vantage_missing', 'Ölçüm kanıtında guest_vantage (konuk IP/tap/VLAN) bağlaması zorunludur')
    guest_ip = _parse_canonical_ip_literal(vantage.get('guest_ip', ''), field_name='guest_vantage.guest_ip')
    target_gip = getattr(guest_ip, 'ipv4_mapped', None) or guest_ip
    if target_gip.is_loopback or target_gip.is_unspecified or target_gip.is_multicast or target_gip.is_link_local:
        raise PrivilegeDenied('measurement_vantage_invalid', 'guest_vantage.guest_ip loopback/geçersiz olamaz')
    if target_gip.version == mgmt_net.version and target_gip in mgmt_net:
        raise PrivilegeDenied('measurement_vantage_invalid', 'guest_vantage.guest_ip proxmox_mgmt_cidr içinde olamaz')
    if (not isinstance(vantage.get('guest_nic_or_tap'), str) or not _SAFE_ID_RE.fullmatch(vantage['guest_nic_or_tap'].strip())
            or not isinstance(vantage.get('vlan_or_bridge'), str) or not _SAFE_ID_RE.fullmatch(vantage['vlan_or_bridge'].strip())):
        raise PrivilegeDenied('measurement_vantage_invalid', 'guest_vantage.guest_nic_or_tap ve vlan_or_bridge geçerli olmalıdır')

    fw_sha = mclaims.get('firewall_ruleset_sha256')
    if not isinstance(fw_sha, str) or not _HEX64.fullmatch(fw_sha):
        raise PrivilegeDenied('measurement_firewall_digest_missing', 'Ölçüm kanıtında 64-hex firewall_ruleset_sha256 zorunludur')

    # Freshness window check
    measured_utc = mclaims.get('measured_utc')
    if type(measured_utc) is not int:
        raise PrivilegeDenied('measurement_timestamp_invalid', 'measured_utc tamsayı UNIX zaman damgası olmalıdır')
    if measured_utc < challenge['issued_utc'] - 5:
        raise PrivilegeDenied('measurement_predates_challenge', 'Meydan okumadan önce alınmış ölçüm kanıtı reddedildi')
    if measured_utc > ts + 15:
        raise PrivilegeDenied('measurement_future_dated', 'Gelecek tarihli ölçüm kanıtı reddedildi')
    if ts - measured_utc > MAX_MEASUREMENT_AGE_SECONDS:
        raise PrivilegeDenied('measurement_stale', 'Ölçüm kanıtı bayatlamış; yeni bağımsız ölçüm gerekli')

    # Pinned Proxmox management endpoints & mandatory probe coverage (tcp/8006, tcp/22, icmp)
    pinned_eps = list(challenge.get('proxmox_mgmt_endpoints') or ())
    ev_eps_raw = mclaims.get('proxmox_mgmt_endpoints')
    if not isinstance(ev_eps_raw, list) or not 1 <= len(ev_eps_raw) <= 16:
        raise PrivilegeDenied('measurement_mgmt_endpoints_missing', 'Ölçüm kanıtında en az bir proxmox_mgmt_endpoints hedefi zorunludur')
    ev_eps = []
    for ep in ev_eps_raw:
        ep_ip = _parse_canonical_ip_literal(ep, field_name='proxmox_mgmt_endpoints')
        if not _is_usable_host_in_network(ep_ip, mgmt_net):
            raise PrivilegeDenied(
                'measurement_probe_outside_mgmt_cidr',
                f'Yönetim hedefi ({ep_ip}) {ev_cidr} içinde kullanılabilir bir konak IP değil',
            )
        if str(ep_ip) not in ev_eps:
            ev_eps.append(str(ep_ip))
    for req_ep in pinned_eps:
        if req_ep not in ev_eps:
            raise PrivilegeDenied(
                'measurement_mgmt_endpoint_missing',
                f'Sabitlenen Proxmox yönetim hedefi ({req_ep}) ölçüm kanıtında eksik',
            )

    probes = mclaims.get('probe_results')
    if not isinstance(probes, list) or not 1 <= len(probes) <= MAX_PROBE_RESULTS:
        raise PrivilegeDenied('measurement_probes_missing', 'Bağımsız hedef yoklama sonuçları gereklidir')

    observed_by_ip = {}
    for idx, probe in enumerate(probes):
        if not isinstance(probe, dict):
            raise PrivilegeDenied('measurement_probes_invalid', f'Geçersiz yoklama kaydı (#{idx})')
        tip = _parse_canonical_ip_literal(probe.get('target_ip', ''), field_name=f'probe_results[{idx}].target_ip')
        if not _is_usable_host_in_network(tip, mgmt_net):
            raise PrivilegeDenied(
                'measurement_probe_outside_mgmt_cidr',
                f'Yoklama hedefi ({tip}) {ev_cidr} içinde kullanılabilir bir konak IP değil (ağ/yayın adresi yasak)',
            )
        proto = str(probe.get('protocol') or '').lower()
        port = probe.get('port')
        reachable = probe.get('reachable')
        outcome = probe.get('observed_outcome')
        if proto not in ('tcp', 'udp', 'icmp'):
            raise PrivilegeDenied('measurement_probes_invalid', f'Desteklenmeyen yoklama protokolü: {proto!r}')
        if proto in ('tcp', 'udp') and (type(port) is not int or not 1 <= port <= 65535):
            raise PrivilegeDenied('measurement_probes_invalid', f'Geçersiz yoklama portu: {port!r}')
        if proto == 'icmp' and port is not None:
            raise PrivilegeDenied('measurement_probes_invalid', 'ICMP yoklamasında port None olmalıdır')
        if reachable is not False:
            raise PrivilegeDenied(
                'proxmox_mgmt_reachable_detected',
                f'Proxmox yönetim hedefi ({tip}) erişilebilir görünüyor — izolasyon DOĞRULANAMADI',
            )
        if outcome not in ALLOWED_BLOCKED_PROBE_OUTCOMES:
            raise PrivilegeDenied('measurement_probes_invalid', f'Geçersiz engelleme gözlem sonucu: {outcome!r}')
        observed_by_ip.setdefault(str(tip), set()).add((proto, port))

    required_targets = pinned_eps if pinned_eps else ev_eps
    for ep_str in required_targets:
        checks = observed_by_ip.get(ep_str, set())
        missing_checks = REQUIRED_MGMT_PROBE_CHECKS - checks
        if missing_checks:
            raise PrivilegeDenied(
                'measurement_probe_coverage_incomplete',
                f'Proxmox yönetim hedefi ({ep_str}) için zorunlu tcp/8006, tcp/22 ve icmp yoklamaları eksik',
            )

    return {
        'verified': True,
        'evidence_sha256': fingerprint(evidence),
        'challenge_id': challenge['challenge_id'],
        'challenge_nonce': challenge['challenge_nonce'],
        'measurer_id': mclaims['measurer_id'].strip(),
        'measurer_public_key_sha256': measurer_pub_sha,
        'measurement_source': source,
        'measured_utc': measured_utc,
        'boundary_kind': bk,
        'proxmox_mgmt_cidr': ev_cidr,
        'proxmox_mgmt_endpoints': required_targets,
        'firewall_ruleset_sha256': fw_sha,
        'guest_vantage': copy.deepcopy(vantage),
        'probe_count': len(probes),
        'claims': copy.deepcopy(mclaims),
    }


class IsolationMeasurementChannel(ABC):
    """Abstract independent measurement channel (out-of-band hypervisor/VLAN probe)."""

    @abstractmethod
    def measure(self, challenge: dict) -> dict:
        """Execute an independent measurement bound to `challenge` and return signed `MeasurementEvidence`."""


class ProductionIsolationVerifierAdapter(IsolationMeasurementChannel):
    """Non-operational fail-closed production adapter stub until external probe & key-custody infra is provisioned.

    Wired as the DEFAULT measurement channel of `NetworkIsolationVerifierCore`.
    Intentionally NEVER connects to Proxmox/VM114/VM116, NEVER runs external network probes,
    and NEVER creates persistent production Ed25519 private keys on disk.
    """

    BLOCKED_REASONS = (
        'external_proxmox_firewall_and_vlan_probe_infra_not_provisioned',
        'out_of_band_production_ed25519_key_custody_not_provisioned',
        'operator_approval_for_disposable_guest_vm_and_network_containment_pending',
    )

    def readiness_status(self) -> dict:
        return {
            'operational': False,
            'status': 'BLOCKED_INFRA_UNPROVISIONED',
            'live_probe_capable': False,
            'persistent_keypair_created': False,
            'blocked_reasons': list(self.BLOCKED_REASONS),
        }

    def measure(self, challenge: dict) -> dict:
        raise VerifierBlockedError(details=self.readiness_status())

    def issue_live_receipt(self, *args, **kwargs) -> dict:
        raise VerifierBlockedError(details=self.readiness_status())

    def provision_production_keypair(self, *args, **kwargs) -> dict:
        raise VerifierBlockedError(
            code='production_keypair_creation_blocked',
            message='Kalıcı üretim Ed25519 anahtar çifti oluşturma açık operatör onayı ve bant dışı anahtar saklama olmadan engellidir',
            details=self.readiness_status(),
        )


class EphemeralTestFixtureSigner:
    """Strictly in-memory disposable Ed25519 TEST fixture signer (NEVER writes keys, NEVER mints live receipts)."""

    def __init__(self, *, verifier_id: str = 'ankare-ephemeral-test-fixture-signer'):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        if not isinstance(verifier_id, str) or not _SAFE_ID_RE.fullmatch(verifier_id.strip()):
            raise PrivilegeDenied('invalid_verifier_id', 'Geçerli fixture verifier_id gerekli')
        self.verifier_id = verifier_id.strip()
        self._private_key = Ed25519PrivateKey.generate()
        self._private_pem_mem = self._private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode('ascii')
        self.public_key_pem = self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode('ascii')
        self.public_key_sha256 = public_key_sha256_from_pem(self.public_key_pem)

    def sign_fixture_receipt(
        self,
        *,
        guest_machine_id: str,
        guest_os_family: str,
        network_perimeter_id: str = 'fixture-isolated-vlan',
        proxmox_mgmt_cidr: str = '10.99.0.0/24',
        worker_manifest_sha256: str | None = None,
        ssh_host_key_sha256: str | None = None,
        ttl_seconds: int = 900,
        issued_offset: int = 0,
        now: int | None = None,
        fixture_attestation: bool = True,
        live_network_probe_performed: bool = False,
        boundary_kind: str = FIXTURE_NETWORK_ISOLATION_BOUNDARY,
    ) -> dict:
        """Sign an explicitly marked TEST FIXTURE receipt (`fixture_attestation=True`, `live_network_probe_performed=False`)."""
        if (fixture_attestation is not True
                or live_network_probe_performed is not False
                or boundary_kind != FIXTURE_NETWORK_ISOLATION_BOUNDARY):
            raise PrivilegeDenied(
                'fixture_signer_cannot_mint_live_receipt',
                'Geçici test fixture imzalayıcısı canlı ağ ölçümü makbuzu üretemez; yalnızca fixture makbuzu imzalayabilir',
            )
        if not isinstance(guest_machine_id, str) or not _HEX32.fullmatch(guest_machine_id) or guest_machine_id == 'local':
            raise PrivilegeDenied('invalid_guest_identity', 'Geçerli 32-hex konuk machine_id gerekli')
        fam = str(guest_os_family or '').strip().lower()
        if fam not in ('linux', 'windows'):
            raise PrivilegeDenied('unsupported_guest_os', f'Desteklenmeyen konuk OS: {guest_os_family!r}')
        norm_cidr = _normalize_cidr(proxmox_mgmt_cidr)
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= MAX_LIVE_RECEIPT_TTL_SECONDS:
            raise PrivilegeDenied('network_isolation_ttl_invalid', f'TTL 1–{MAX_LIVE_RECEIPT_TTL_SECONDS} sn olmalıdır')
        ts = int(time.time() if now is None else now) + int(issued_offset)
        claims = {
            'schema': NETWORK_ISOLATION_RECEIPT_SCHEMA,
            'receipt_id': uuid.uuid4().hex,
            'verifier_id': self.verifier_id,
            'guest_machine_id': guest_machine_id,
            'guest_os_family': fam,
            'ssh_host_key_sha256': ssh_host_key_sha256,
            'worker_manifest_sha256': worker_manifest_sha256,
            'network_perimeter_id': network_perimeter_id,
            'proxmox_mgmt_cidr': norm_cidr,
            'proxmox_mgmt_unreachable_verified': True,
            'boundary_kind': FIXTURE_NETWORK_ISOLATION_BOUNDARY,
            'issued_utc': ts,
            'expires_utc': ts + ttl_seconds,
            'fixture_attestation': True,
            'live_network_probe_performed': False,
        }
        return sign_network_isolation_receipt(self._private_pem_mem, claims)


class NetworkIsolationVerifierCore:
    """Deterministic pure policy/receipt verification & challenge-bound live-minting engine.

    S6E-F01 / S6E-F04 hardened invariants:
    - Verifier public key AND independent measurement sensor public key are pre-pinned out-of-band
      at `__init__()` (NEVER injected per call!).
    - Defaults `measurement_channel` to fail-closed `ProductionIsolationVerifierAdapter`.
    - Defaults `require_live_probe=True`, `require_measurement_binding=True`,
      `enforce_replay_protection=True`, `max_ttl_seconds=MAX_LIVE_RECEIPT_TTL_SECONDS` (`3600s`).
    - Backed by persistent `DurableReceiptLedger` (or explicit `InMemoryReceiptLedger` in offline tests).
    - Bounded challenge cache prunes expired entries first and fails closed (`challenge_capacity_exhausted`)
      instead of wiping active in-flight challenges.
    """

    def __init__(
        self,
        *,
        verifier_id: str = 'ankare-isolation-verifier-core',
        trusted_public_key_pem: str | None = None,
        trusted_public_key_path: str | Path | None = None,
        expected_public_key_sha256: str | None = None,
        trusted_measurer_public_key_pem: str | None = None,
        trusted_measurer_public_key_path: str | Path | None = None,
        expected_measurer_public_key_sha256: str | None = None,
        max_ttl_seconds: int = MAX_LIVE_RECEIPT_TTL_SECONDS,
        max_outstanding_challenges: int = DEFAULT_MAX_OUTSTANDING_CHALLENGES,
        measurement_channel: IsolationMeasurementChannel | None = None,
        ledger=None,
        signer_fn=None,
    ):
        if not isinstance(verifier_id, str) or not _SAFE_ID_RE.fullmatch(verifier_id.strip()):
            raise PrivilegeDenied('invalid_verifier_id', 'Geçerli verifier_id gerekli')
        if type(max_ttl_seconds) is not int or not 1 <= max_ttl_seconds <= MAX_NETWORK_ISOLATION_TTL_SECONDS:
            raise PrivilegeDenied('network_isolation_ttl_invalid', 'Geçersiz max_ttl_seconds politikası')
        if type(max_outstanding_challenges) is not int or not 1 <= max_outstanding_challenges <= 16384:
            raise PrivilegeDenied('invalid_verifier_policy', 'Geçersiz max_outstanding_challenges sınırı')
        self.verifier_id = verifier_id.strip()
        self.max_ttl_seconds = max_ttl_seconds
        self.max_outstanding_challenges = max_outstanding_challenges
        self._signer_fn = signer_fn if callable(signer_fn) else None
        self.measurement_channel = measurement_channel if measurement_channel is not None else ProductionIsolationVerifierAdapter()
        self._ledger = ledger if ledger is not None else InMemoryReceiptLedger()

        if trusted_public_key_path is not None:
            loaded = load_trusted_verifier_public_key_file(
                trusted_public_key_path,
                expected_pubkey_sha256=expected_public_key_sha256,
            )
            self.trusted_public_key_pem = loaded['public_key_pem']
            self.trusted_public_key_sha256 = loaded['public_key_sha256']
        elif trusted_public_key_pem is not None:
            if _PRIVATE_KEY_HEADER_RE.search(str(trusted_public_key_pem)):
                raise PrivilegeDenied('private_key_in_public_slot', 'Özel anahtar genel anahtar alanına verilemez')
            pub_sha = public_key_sha256_from_pem(trusted_public_key_pem)
            if expected_public_key_sha256 is not None and str(expected_public_key_sha256).strip():
                pin = str(expected_public_key_sha256).strip().lower()
                if not _HEX64.fullmatch(pin) or not hmac.compare_digest(pub_sha, pin):
                    raise PrivilegeDenied('network_isolation_pubkey_pin_mismatch', 'Doğrulayıcı genel anahtar parmak izi uyuşmuyor')
            self.trusted_public_key_pem = str(trusted_public_key_pem)
            self.trusted_public_key_sha256 = pub_sha
        else:
            raise PrivilegeDenied('network_isolation_verifier_key_missing', 'Sabitlenmiş güvenilen Ed25519 genel anahtarı gerekli')

        # Pre-pinned out-of-band independent measurement sensor trust root (S6E-F01)
        self.trusted_measurer_public_key_pem = None
        self.trusted_measurer_public_key_sha256 = None
        if trusted_measurer_public_key_path is not None:
            mloaded = load_trusted_verifier_public_key_file(
                trusted_measurer_public_key_path,
                expected_pubkey_sha256=expected_measurer_public_key_sha256,
            )
            self.trusted_measurer_public_key_pem = mloaded['public_key_pem']
            self.trusted_measurer_public_key_sha256 = mloaded['public_key_sha256']
        elif trusted_measurer_public_key_pem is not None:
            if _PRIVATE_KEY_HEADER_RE.search(str(trusted_measurer_public_key_pem)):
                raise PrivilegeDenied('private_key_in_public_slot', 'Sensör özel anahtarı genel anahtar alanına verilemez')
            mpub_sha = public_key_sha256_from_pem(trusted_measurer_public_key_pem)
            if expected_measurer_public_key_sha256 is not None and str(expected_measurer_public_key_sha256).strip():
                mpin = str(expected_measurer_public_key_sha256).strip().lower()
                if not _HEX64.fullmatch(mpin) or not hmac.compare_digest(mpub_sha, mpin):
                    raise PrivilegeDenied('measurer_pubkey_pin_mismatch', 'Ölçüm sensörü genel anahtar parmak izi uyuşmuyor')
            self.trusted_measurer_public_key_pem = str(trusted_measurer_public_key_pem)
            self.trusted_measurer_public_key_sha256 = mpub_sha
        elif expected_measurer_public_key_sha256 is not None and str(expected_measurer_public_key_sha256).strip():
            mpin = str(expected_measurer_public_key_sha256).strip().lower()
            if not _HEX64.fullmatch(mpin):
                raise PrivilegeDenied('measurer_pubkey_pin_mismatch', 'Beklenen sensör parmak izi 64-hex SHA-256 olmalıdır')
            self.trusted_measurer_public_key_sha256 = mpin

        self._lock = threading.RLock()
        self._issued_challenges = {}
        self._consumed_nonces = set()
        self._mint_seq = {}

    def issue_challenge(
        self,
        *,
        guest_machine_id: str,
        guest_os_family: str,
        worker_manifest_sha256: str,
        network_perimeter_id: str,
        proxmox_mgmt_cidr: str,
        proxmox_mgmt_endpoints: list[str] | tuple[str, ...] = (),
        ssh_host_key_sha256: str | None = None,
        ttl_seconds: int = 60,
        now: int | None = None,
    ) -> dict:
        ts = int(time.time() if now is None else now)
        chal = issue_measurement_challenge(
            verifier_id=self.verifier_id,
            guest_machine_id=guest_machine_id,
            guest_os_family=guest_os_family,
            worker_manifest_sha256=worker_manifest_sha256,
            network_perimeter_id=network_perimeter_id,
            proxmox_mgmt_cidr=proxmox_mgmt_cidr,
            proxmox_mgmt_endpoints=proxmox_mgmt_endpoints,
            ssh_host_key_sha256=ssh_host_key_sha256,
            ttl_seconds=ttl_seconds,
            now=ts,
        )
        with self._lock:
            # Prune expired challenges ONLY — NEVER wipe active in-flight challenges (S6E-F04)!
            expired_ids = [cid for cid, doc in self._issued_challenges.items() if doc['expires_utc'] <= ts]
            for cid in expired_ids:
                self._issued_challenges.pop(cid, None)
            if len(self._issued_challenges) >= self.max_outstanding_challenges:
                raise PrivilegeDenied(
                    'challenge_capacity_exhausted',
                    f'Aktif ölçüm meydan okuma kapasitesi ({self.max_outstanding_challenges}) dolu; bekleyen görevler silinmeden fail-closed reddedildi',
                )
            self._issued_challenges[chal['challenge_id']] = copy.deepcopy(chal)
        return chal

    def probe_and_mint_live_receipt(
        self,
        *,
        guest_machine_id: str,
        guest_os_family: str,
        worker_manifest_sha256: str,
        network_perimeter_id: str,
        proxmox_mgmt_cidr: str,
        proxmox_mgmt_endpoints: list[str] | tuple[str, ...] = (),
        ssh_host_key_sha256: str | None = None,
        ttl_seconds: int = DEFAULT_LIVE_RECEIPT_TTL_SECONDS,
        now: int | None = None,
    ) -> dict:
        """Issue challenge -> invoke pinned `measurement_channel` (default: blocked ProductionAdapter) -> mint receipt."""
        chal = self.issue_challenge(
            guest_machine_id=guest_machine_id,
            guest_os_family=guest_os_family,
            worker_manifest_sha256=worker_manifest_sha256,
            network_perimeter_id=network_perimeter_id,
            proxmox_mgmt_cidr=proxmox_mgmt_cidr,
            proxmox_mgmt_endpoints=proxmox_mgmt_endpoints,
            ssh_host_key_sha256=ssh_host_key_sha256,
            now=now,
        )
        evidence = self.measurement_channel.measure(chal)
        return self.mint_measured_live_receipt(
            challenge=chal,
            evidence=evidence,
            ttl_seconds=ttl_seconds,
            now=now,
        )

    def mint_measured_live_receipt(
        self,
        *,
        challenge: dict,
        evidence: dict,
        ttl_seconds: int = DEFAULT_LIVE_RECEIPT_TTL_SECONDS,
        now: int | None = None,
    ) -> dict:
        """Mint a canonical live `rea.network-isolation-receipt/1` ONLY from pre-pinned sensor `MeasurementEvidence`."""
        if self._signer_fn is None:
            raise VerifierBlockedError(
                code='verifier_signer_not_configured',
                message='İmzalayıcı sağlanmadı; üretim canlı makbuz imzalama harici yetkili anahtar saklama gerektirir',
            )
        if not self.trusted_measurer_public_key_pem or not self.trusted_measurer_public_key_sha256:
            raise PrivilegeDenied(
                'measurer_pubkey_missing',
                'Bağımsız ölçüm sensörü Ed25519 genel anahtarı doğrulayıcı başlangıcında sabitlenmelidir',
            )
        eff_max = min(self.max_ttl_seconds, MAX_LIVE_RECEIPT_TTL_SECONDS)
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= eff_max:
            raise PrivilegeDenied(
                'network_isolation_ttl_invalid',
                f'Canlı makbuz TTL süresi 1–{eff_max} sn aralığında olmalıdır',
            )
        ts = int(time.time() if now is None else now)

        with self._lock:
            chal_id = challenge.get('challenge_id') if isinstance(challenge, dict) else None
            stored_chal = self._issued_challenges.get(chal_id)
            if stored_chal is None or stored_chal != challenge:
                raise PrivilegeDenied(
                    'unknown_or_unissued_challenge',
                    'Bu doğrulayıcı tarafından üretilmemiş veya değiştirilmiş ölçüm meydan okuması reddedildi',
                )
            nonce = stored_chal['challenge_nonce']
            if nonce in self._consumed_nonces:
                raise PrivilegeDenied(
                    'measurement_challenge_replayed',
                    'Tek kullanımlık ölçüm meydan okuması (nonce) yeniden kullanılamaz (replay reddedildi)',
                )

            ver_ev = validate_measurement_evidence(
                evidence,
                challenge=stored_chal,
                expected_measurer_pubkey_pem=self.trusted_measurer_public_key_pem,
                expected_measurer_pubkey_sha256=self.trusted_measurer_public_key_sha256,
                require_measurer_signature=True,
                now=ts,
            )
            # Consume challenge BEFORE signing so retries/TOCTOU cannot double-mint.
            self._consumed_nonces.add(nonce)
            self._issued_challenges.pop(chal_id, None)

            bind_key = (stored_chal['guest_machine_id'], stored_chal['worker_manifest_sha256'])
            seq = self._mint_seq.get(bind_key, 0) + 1
            self._mint_seq[bind_key] = seq

        claims = {
            'schema': NETWORK_ISOLATION_RECEIPT_SCHEMA,
            'receipt_id': uuid.uuid4().hex,
            'verifier_id': self.verifier_id,
            'public_key_sha256': self.trusted_public_key_sha256,
            'guest_machine_id': stored_chal['guest_machine_id'],
            'guest_os_family': stored_chal['guest_os_family'],
            'ssh_host_key_sha256': stored_chal.get('ssh_host_key_sha256'),
            'worker_manifest_sha256': stored_chal['worker_manifest_sha256'],
            'network_perimeter_id': stored_chal['network_perimeter_id'],
            'proxmox_mgmt_cidr': stored_chal['proxmox_mgmt_cidr'],
            'proxmox_mgmt_unreachable_verified': True,
            'boundary_kind': ver_ev['boundary_kind'],
            'issued_utc': ts,
            'expires_utc': ts + ttl_seconds,
            'fixture_attestation': False,
            'live_network_probe_performed': True,
            'challenge_nonce': stored_chal['challenge_nonce'],
            'measurement_evidence_sha256': ver_ev['evidence_sha256'],
            'measurer_public_key_sha256': ver_ev['measurer_public_key_sha256'],
            'measurement_source': ver_ev['measurement_source'],
            'measured_utc': ver_ev['measured_utc'],
            'firewall_ruleset_sha256': ver_ev['firewall_ruleset_sha256'],
            'receipt_sequence': seq,
        }
        signed = self._signer_fn(copy.deepcopy(claims))
        # Self-verify immediately against pinned trust root before returning (without mutating consumer ledger).
        self.verify_receipt(
            signed,
            expected_machine_id=stored_chal['guest_machine_id'],
            expected_os_family=stored_chal['guest_os_family'],
            expected_ssh_host_key_sha256=stored_chal.get('ssh_host_key_sha256'),
            expected_worker_manifest_sha256=stored_chal['worker_manifest_sha256'],
            expected_network_perimeter_id=stored_chal['network_perimeter_id'],
            expected_proxmox_mgmt_cidr=stored_chal['proxmox_mgmt_cidr'],
            expected_measurer_public_key_sha256=self.trusted_measurer_public_key_sha256,
            require_live_probe=True,
            require_measurement_binding=True,
            enforce_replay_protection=False,
            now=ts,
        )
        return signed

    def revoke_receipt(self, receipt_id: str, *, reason: str = 'operator_revoked'):
        self._ledger.revoke_receipt(receipt_id, reason=reason)

    def verify_receipt(
        self,
        receipt: dict,
        *,
        expected_machine_id: str,
        expected_os_family: str,
        expected_ssh_host_key_sha256: str | None = None,
        expected_worker_manifest_sha256: str | None = None,
        expected_network_perimeter_id: str | None = None,
        expected_proxmox_mgmt_cidr: str | None = None,
        expected_measurer_public_key_sha256: str | None = None,
        require_live_probe: bool = True,
        require_measurement_binding: bool = True,
        enforce_replay_protection: bool = True,
        allow_renewal: bool = True,
        allow_same_active: bool = False,
        now: int | None = None,
    ) -> dict:
        """Verify receipt against pinned trust root, strict live contract, and persistent replay/rollback ledger."""
        eff_measurer_pin = expected_measurer_public_key_sha256 or self.trusted_measurer_public_key_sha256
        eff_max_ttl = min(self.max_ttl_seconds, MAX_LIVE_RECEIPT_TTL_SECONDS) if require_live_probe else self.max_ttl_seconds
        ver = verify_network_isolation_receipt(
            receipt,
            trusted_public_key_pem=self.trusted_public_key_pem,
            expected_machine_id=expected_machine_id,
            expected_os_family=expected_os_family,
            expected_ssh_host_key_sha256=expected_ssh_host_key_sha256,
            expected_worker_manifest_sha256=expected_worker_manifest_sha256,
            expected_network_perimeter_id=expected_network_perimeter_id,
            expected_public_key_sha256=self.trusted_public_key_sha256,
            expected_measurer_public_key_sha256=eff_measurer_pin,
            expected_proxmox_mgmt_cidr=expected_proxmox_mgmt_cidr,
            max_ttl_seconds=eff_max_ttl,
            require_live_probe=require_live_probe,
            now=now,
        )
        claims = ver['claims']
        rid = ver['receipt_id']

        if require_live_probe and require_measurement_binding and not ver['live_eligible']:
            raise PrivilegeDenied(
                'network_isolation_measurement_binding_missing',
                'Canlı makbuz zorunlu bağımsız ölçüm bağlama kurallarını karşılamıyor',
            )

        if self._ledger.is_revoked(rid):
            raise PrivilegeDenied('network_isolation_receipt_revoked', 'Bu ağ izolasyonu makbuzu iptal edildi')

        if enforce_replay_protection:
            bkey = f"{expected_machine_id}:{claims.get('worker_manifest_sha256') or ''}"
            self._ledger.record_install(
                binding_key=bkey,
                receipt_id=rid,
                receipt_sha256=ver['receipt_sha256'],
                issued_utc=claims['issued_utc'],
                receipt_sequence=ver['receipt_sequence'],
                require_sequence=require_live_probe,
                allow_renewal=allow_renewal,
                allow_same_active=allow_same_active,
            )

        return ver


def verify_isolation_trust_files(
    *,
    public_key_path,
    receipt_path,
    expected_machine_id: str,
    expected_os_family: str,
    expected_worker_manifest_sha256: str | None = None,
    expected_ssh_host_key_sha256: str | None = None,
    expected_network_perimeter_id: str | None = None,
    expected_proxmox_mgmt_cidr: str | None = None,
    expected_pubkey_sha256: str | None = None,
    expected_measurer_pubkey_sha256: str | None = None,
    expected_receipt_sha256: str | None = None,
    require_live_probe: bool = True,
    require_private_key_file_mode: bool = True,
    max_ttl_seconds: int | None = None,
    ledger=None,
    enforce_replay_protection: bool = True,
    allow_same_active: bool = False,
    now: int | None = None,
) -> dict:
    """Read-only end-to-end verification of an operator-selected verifier PEM + signed receipt JSON (optional advanced mode)."""
    if require_live_probe:
        if not isinstance(expected_pubkey_sha256, str) or not _HEX64.fullmatch(expected_pubkey_sha256.strip().lower()):
            raise PrivilegeDenied(
                'network_isolation_pubkey_pin_required',
                'Canlı doğrulama için önceden sabitlenmiş 64-hex doğrulayıcı genel anahtar SHA-256 pini zorunludur (TOFU yasak)',
            )
        if not isinstance(expected_network_perimeter_id, str) or not 2 <= len(expected_network_perimeter_id.strip()) <= 128:
            raise PrivilegeDenied(
                'network_isolation_perimeter_pin_required',
                'Canlı doğrulama için önceden sabitlenmiş expected_network_perimeter_id zorunludur (TOFU yasak)',
            )
        if not isinstance(expected_proxmox_mgmt_cidr, str) or '/' not in expected_proxmox_mgmt_cidr:
            raise PrivilegeDenied(
                'network_isolation_cidr_pin_required',
                'Canlı doğrulama için önceden sabitlenmiş proxmox_mgmt_cidr zorunludur (TOFU yasak)',
            )
        if not isinstance(expected_worker_manifest_sha256, str) or not _HEX64.fullmatch(expected_worker_manifest_sha256):
            raise PrivilegeDenied(
                'network_isolation_manifest_missing',
                'Canlı doğrulama için geçerli 64-hex expected_worker_manifest_sha256 zorunludur',
            )

    loaded_key = load_trusted_verifier_public_key_file(
        public_key_path,
        expected_pubkey_sha256=expected_pubkey_sha256,
        require_private_mode=require_private_key_file_mode,
    )
    loaded_rec = load_signed_isolation_receipt_file(receipt_path, require_private_mode=False)
    if expected_receipt_sha256 is not None:
        exp_rsha = str(expected_receipt_sha256).strip().lower()
        if not _HEX64.fullmatch(exp_rsha) or not hmac.compare_digest(loaded_rec['receipt_sha256'], exp_rsha):
            raise PrivilegeDenied(
                'receipt_mismatch_with_worker_capabilities',
                'Yüklenen makbuz özeti bağlı Worker üzerinde etkin olan imzalı makbuzla uyuşmuyor',
            )
    eff_max_ttl = (
        MAX_LIVE_RECEIPT_TTL_SECONDS
        if require_live_probe and max_ttl_seconds is None
        else (max_ttl_seconds if max_ttl_seconds is not None else MAX_NETWORK_ISOLATION_TTL_SECONDS)
    )
    core = NetworkIsolationVerifierCore(
        trusted_public_key_pem=loaded_key['public_key_pem'],
        expected_public_key_sha256=(expected_pubkey_sha256.strip().lower() if expected_pubkey_sha256 else loaded_key['public_key_sha256']),
        expected_measurer_public_key_sha256=expected_measurer_pubkey_sha256,
        max_ttl_seconds=eff_max_ttl,
        ledger=ledger,
    )
    verified = core.verify_receipt(
        loaded_rec['receipt'],
        expected_machine_id=expected_machine_id,
        expected_os_family=expected_os_family,
        expected_ssh_host_key_sha256=expected_ssh_host_key_sha256,
        expected_worker_manifest_sha256=expected_worker_manifest_sha256,
        expected_network_perimeter_id=expected_network_perimeter_id,
        expected_proxmox_mgmt_cidr=expected_proxmox_mgmt_cidr,
        expected_measurer_public_key_sha256=expected_measurer_pubkey_sha256,
        require_live_probe=require_live_probe,
        require_measurement_binding=require_live_probe,
        enforce_replay_protection=bool(enforce_replay_protection and ledger is not None),
        allow_same_active=allow_same_active,
        now=now,
    )
    return {
        'verified': True,
        'public_key': loaded_key,
        'receipt_file': {
            'path': loaded_rec['path'],
            'receipt_sha256': loaded_rec['receipt_sha256'],
            'st_dev': loaded_rec['st_dev'],
            'st_ino': loaded_rec['st_ino'],
            'bytes': loaded_rec['bytes'],
        },
        'receipt': loaded_rec['receipt'],
        'verification': verified,
        'attestation_classification': verified['attestation_classification'],
        'live_eligible': verified['live_eligible'],
    }
