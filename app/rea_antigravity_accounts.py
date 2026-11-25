"""Secret-free user-defined Antigravity account registry, masking & official CLI switch helper.

Governance & privacy invariants:
- NEVER reads, copies, moves, or modifies ~/.gemini, ~/.config/antigravity, OS keyring,
  browser cookies, ~/.codex, or T3 Code private credential stores.
- NEVER stores OAuth tokens, refresh tokens, API keys, passwords, or raw email PII on disk
  or in durable SQLite evidence/logs: raw email input is immediately canonicalized into a
  deterministic SHA-256 fingerprint (`account_sha256`) and a masked label (`masked_email`).
- Official `agy` CLI (`v1.5.16`) maintains ONE global active keyring session per machine
  and provides NO programmatic multi-account profile switcher API. Account switching
  requires explicit interactive user action (`/logout` + Google OAuth sign-in in `agy`),
  followed by a fresh read-only CLI probe.
- Legacy configs without `expected_account` are NEVER silently assigned an account.
"""
import contextlib
import copy
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid

from rehkc_paths import config_dir
from rea_task_store import RecoveryRequired


STORE_SCHEMA = "ankare.antigravity-accounts/1"
BINDING_SCHEMA = "ankare.antigravity-account-binding/1"
ACCOUNT_STORE_DIR = config_dir() / "antigravity"
ACCOUNT_STORE_FILE = "antigravity_accounts.json"
ACCOUNT_KINDS = ("normal", "gog", "custom")

_EMAIL_RE = re.compile(
    r"^[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
_ID_RE = re.compile(r"^[a-f0-9]{16}$")


def normalize_account_email(raw_email: str) -> str:
    """Validate and canonicalize an email identifier (lowercase, stripped)."""
    if not isinstance(raw_email, str):
        raise ValueError("Antigravity hesap e-postası metin olmalıdır")
    cleaned = raw_email.strip().lower()
    if not cleaned or len(cleaned) > 254 or any(c.isspace() or ord(c) < 32 for c in cleaned):
        raise ValueError("Geçersiz Antigravity hesap e-posta biçimi")
    if not _EMAIL_RE.fullmatch(cleaned):
        raise ValueError("Geçerli bir e-posta adresi girin (ör. kullanici@alan.com)")
    return cleaned


def account_sha256(raw_email: str) -> str:
    """Deterministic SHA-256 fingerprint of a canonicalized email identifier."""
    norm = normalize_account_email(raw_email)
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def mask_email(raw_email: str) -> str:
    """Mask email local-part for safe logs, receipts, UI readouts, and archives."""
    norm = normalize_account_email(raw_email)
    local, domain = norm.split("@", 1)
    if len(local) <= 1:
        masked_local = "*"
    elif len(local) == 2:
        masked_local = local[0] + "*"
    else:
        masked_local = local[:2] + "***"
    return f"{masked_local}@{domain}"


def _clean_label(label, *, fallback="Antigravity Hesabı"):
    if label is None:
        return fallback
    if not isinstance(label, str):
        raise ValueError("Hesap etiketi metin olmalıdır")
    text = label.strip()
    if not text:
        return fallback
    if len(text) > 80 or not text.isprintable():
        raise ValueError("Hesap etiketi 1–80 yazdırılabilir karakter olmalıdır")
    if "@" in text:
        raise ValueError("Hesap etiketinde ham e-posta adresi saklanmaz; kısa bir ad girin (ör. Normal, GOG)")
    return text


def expected_account_binding(value, *, label=None, kind=None) -> dict:
    """Convert raw email OR existing binding dict into a validated secret/PII-free binding."""
    if isinstance(value, str):
        norm = normalize_account_email(value)
        sha = hashlib.sha256(norm.encode("utf-8")).hexdigest()
        masked = mask_email(norm)
        out = {
            "schema": BINDING_SCHEMA,
            "account_sha256": sha,
            "masked_email": masked,
        }
        if label is not None:
            out["label"] = _clean_label(label)
        if kind is not None:
            if kind not in ACCOUNT_KINDS:
                raise ValueError(f"Geçersiz hesap türü: {kind!r}")
            out["kind"] = kind
        return validate_expected_account_binding(out)
    if isinstance(value, dict):
        # Accept either a store entry dict or a binding dict.
        out = {
            "schema": BINDING_SCHEMA,
            "account_sha256": value.get("account_sha256"),
            "masked_email": value.get("masked_email"),
        }
        eff_label = label if label is not None else value.get("label")
        if eff_label is not None:
            out["label"] = eff_label
        eff_kind = kind if kind is not None else value.get("kind")
        if eff_kind is not None:
            out["kind"] = eff_kind
        return validate_expected_account_binding(out)
    raise ValueError("Beklenen Antigravity hesabı geçerli bir e-posta veya hesap bağlaması olmalıdır")


def validate_expected_account_binding(binding) -> dict:
    """Strictly validate a secret-free, raw-email-free expected_account binding dict."""
    if not isinstance(binding, dict):
        raise ValueError("Antigravity expected_account bağlaması geçersiz")
    allowed = {"schema", "account_sha256", "masked_email", "label", "kind"}
    required = {"schema", "account_sha256", "masked_email"}
    if not required <= set(binding) or set(binding) - allowed:
        raise ValueError("Antigravity expected_account bağlaması beklenmeyen veya eksik alan içeriyor")
    if binding["schema"] != BINDING_SCHEMA:
        raise ValueError("Desteklenmeyen Antigravity expected_account şeması")
    sha = binding["account_sha256"]
    if not isinstance(sha, str) or not _SHA256_RE.fullmatch(sha):
        raise ValueError("Antigravity expected_account account_sha256 geçersiz")
    masked = binding["masked_email"]
    if (not isinstance(masked, str) or "@" not in masked or "*" not in masked.split("@", 1)[0]
            or len(masked) > 254 or any(c.isspace() or ord(c) < 32 for c in masked)):
        raise ValueError("Antigravity expected_account masked_email maskelenmiş biçimde olmalıdır")
    out = {
        "schema": BINDING_SCHEMA,
        "account_sha256": sha,
        "masked_email": masked,
    }
    if "label" in binding and binding["label"] is not None:
        out["label"] = _clean_label(binding["label"])
    if "kind" in binding and binding["kind"] is not None:
        if binding["kind"] not in ACCOUNT_KINDS:
            raise ValueError(f"Geçersiz Antigravity hesap türü: {binding['kind']!r}")
        out["kind"] = binding["kind"]
    return out


def format_account_display(binding_or_entry) -> str:
    """Safe human-readable display string for UI/diagnostics (never raw email)."""
    if not isinstance(binding_or_entry, dict):
        return "— Seçilmedi —"
    lbl = binding_or_entry.get("label")
    masked = binding_or_entry.get("masked_email") or "—"
    sha = str(binding_or_entry.get("account_sha256") or "")[:10]
    kind = binding_or_entry.get("kind")
    kind_bit = f" [{kind.upper()}]" if kind in ("normal", "gog") else ""
    if lbl:
        return f"{lbl}{kind_bit} ({masked} · #{sha})"
    return f"{masked} (#{sha})"


class AntigravityAccountStore:
    """Owner-only, atomic, secret-free store of user-defined Antigravity accounts.

    Never stores tokens, passwords, or raw unmasked email addresses.
    Default selection is always `None` until the user explicitly selects an account.
    """

    def __init__(self, directory=None):
        self.directory = Path(directory) if directory is not None else ACCOUNT_STORE_DIR
        self.path = self.directory / ACCOUNT_STORE_FILE

    @contextlib.contextmanager
    def locked(self):
        if self.directory.is_symlink():
            raise ValueError("Antigravity hesap dizini symlink olamaz")
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        st = self.directory.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
            raise ValueError("Antigravity hesap dizini güvenli değil")
        self.directory.chmod(0o700)
        lock_path = self.directory / "antigravity_accounts.lock"
        fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            deadline = time.monotonic() + 10.0
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() > deadline:
                        raise TimeoutError("Antigravity hesap deposu başka bir işlemde kilitli")
                    time.sleep(0.05)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(fd)

    @staticmethod
    def _empty_doc():
        return {
            "schema": STORE_SCHEMA,
            "version": 1,
            "selected_account_id": None,
            "accounts": [],
        }

    def _validate_doc(self, raw):
        if not isinstance(raw, dict):
            raise ValueError("Antigravity hesap deposu JSON nesnesi olmalıdır")
        if raw.get("schema") != STORE_SCHEMA or raw.get("version") != 1:
            raise ValueError("Desteklenmeyen Antigravity hesap deposu şeması")
        if set(raw) != {"schema", "version", "selected_account_id", "accounts"}:
            raise ValueError("Antigravity hesap deposunda beklenmeyen alanlar var")
        accounts_in = raw.get("accounts")
        if not isinstance(accounts_in, list) or len(accounts_in) > 32:
            raise ValueError("Antigravity hesap listesi geçersiz")
        seen_ids = set()
        seen_shas = set()
        cleaned = []
        for entry in accounts_in:
            if not isinstance(entry, dict):
                raise ValueError("Antigravity hesap kaydı geçersiz")
            allowed = {"id", "label", "kind", "account_sha256", "masked_email", "created_utc", "updated_utc"}
            if set(entry) != allowed:
                raise ValueError("Antigravity hesap kaydı beklenmeyen/eksik alan içeriyor")
            aid = entry["id"]
            if not isinstance(aid, str) or not _ID_RE.fullmatch(aid):
                raise ValueError("Antigravity hesap kimliği geçersiz")
            binding = validate_expected_account_binding({
                "schema": BINDING_SCHEMA,
                "account_sha256": entry["account_sha256"],
                "masked_email": entry["masked_email"],
                "label": entry["label"],
                "kind": entry["kind"],
            })
            if aid != binding["account_sha256"][:16]:
                raise ValueError("Antigravity hesap kimliği özet ile uyuşmuyor")
            if aid in seen_ids or binding["account_sha256"] in seen_shas:
                raise ValueError("Yinelenen Antigravity hesap kaydı")
            seen_ids.add(aid)
            seen_shas.add(binding["account_sha256"])
            for ts_k in ("created_utc", "updated_utc"):
                if not isinstance(entry[ts_k], str) or not entry[ts_k] or len(entry[ts_k]) > 64:
                    raise ValueError("Antigravity hesap zaman damgası geçersiz")
            cleaned.append({
                "id": aid,
                "label": binding["label"],
                "kind": binding["kind"],
                "account_sha256": binding["account_sha256"],
                "masked_email": binding["masked_email"],
                "created_utc": entry["created_utc"],
                "updated_utc": entry["updated_utc"],
            })
        sel = raw.get("selected_account_id")
        if sel is not None and (not isinstance(sel, str) or sel not in seen_ids):
            # Fail-closed: never silently fall back to another account!
            raise ValueError("Seçili Antigravity hesap kimliği kayıtlı listede bulunamadı")
        return {
            "schema": STORE_SCHEMA,
            "version": 1,
            "selected_account_id": sel,
            "accounts": cleaned,
        }

    def _read_unlocked(self):
        if self.directory.is_symlink() or self.path.is_symlink():
            raise ValueError("Antigravity hesap dosyası symlink olamaz")
        if not self.path.exists():
            return self._empty_doc()
        fd = os.open(str(self.path), os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            st = os.fstat(fh.fileno())
            if st.st_uid != os.getuid() or (stat.S_IMODE(st.st_mode) & 0o077) or st.st_size > 256 * 1024:
                raise ValueError("Antigravity hesap dosyası yalnız kullanıcıya açık (0600) ve en fazla 256 KiB olmalıdır")
            raw = json.load(fh)
        return self._validate_doc(raw)

    def _write_unlocked(self, doc):
        validated = self._validate_doc(doc)
        tmp = self.directory / f"antigravity_accounts-{uuid.uuid4().hex}.tmp"
        try:
            fd = os.open(str(tmp), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(validated, fh, ensure_ascii=False, indent=2)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
        finally:
            if tmp.exists():
                tmp.unlink(missing_ok=True)
        return validated

    def load(self) -> dict:
        """Read-only validated load of user-defined accounts & explicit selection."""
        return copy.deepcopy(self._read_unlocked())

    def list_accounts(self) -> list:
        return copy.deepcopy(self._read_unlocked()["accounts"])

    def selected_account(self):
        doc = self._read_unlocked()
        sel = doc["selected_account_id"]
        if not sel:
            return None
        for item in doc["accounts"]:
            if item["id"] == sel:
                return copy.deepcopy(item)
        return None

    def selected_binding(self):
        acct = self.selected_account()
        if acct is None:
            return None
        return expected_account_binding(acct)

    def find_by_sha256(self, sha: str):
        if not isinstance(sha, str) or not _SHA256_RE.fullmatch(sha):
            return None
        for item in self._read_unlocked()["accounts"]:
            if item["account_sha256"] == sha:
                return copy.deepcopy(item)
        return None

    def get_account(self, account_id: str):
        if not isinstance(account_id, str):
            return None
        for item in self._read_unlocked()["accounts"]:
            if item["id"] == account_id:
                return copy.deepcopy(item)
        return None

    def add_account(self, label: str, email: str, *, kind: str = "custom", select: bool = False) -> dict:
        """Add a user-defined Antigravity account (stores ONLY hash + masked email, zero raw PII/secrets)."""
        clean_label = _clean_label(label)
        if kind not in ACCOUNT_KINDS:
            raise ValueError(f"Geçersiz hesap türü: {kind!r}")
        binding = expected_account_binding(email, label=clean_label, kind=kind)
        aid = binding["account_sha256"][:16]
        now = datetime.now(timezone.utc).isoformat()
        with self.locked():
            doc = self._read_unlocked()
            if any(a["account_sha256"] == binding["account_sha256"] for a in doc["accounts"]):
                raise ValueError("Bu e-posta adresine sahip bir Antigravity hesabı zaten kayıtlı")
            if any(a["label"].lower() == clean_label.lower() for a in doc["accounts"]):
                raise ValueError(f"'{clean_label}' etiketli başka bir hesap zaten mevcut")
            entry = {
                "id": aid,
                "label": clean_label,
                "kind": kind,
                "account_sha256": binding["account_sha256"],
                "masked_email": binding["masked_email"],
                "created_utc": now,
                "updated_utc": now,
            }
            doc["accounts"].append(entry)
            if select:
                doc["selected_account_id"] = aid
            self._write_unlocked(doc)
        return copy.deepcopy(entry)

    def remove_account(self, account_id: str) -> bool:
        """Remove a user-defined account. Clears selection if removed (never auto-selects another)."""
        with self.locked():
            doc = self._read_unlocked()
            before = len(doc["accounts"])
            doc["accounts"] = [a for a in doc["accounts"] if a["id"] != account_id]
            if len(doc["accounts"]) == before:
                return False
            if doc["selected_account_id"] == account_id:
                doc["selected_account_id"] = None
            self._write_unlocked(doc)
        return True

    def select_account(self, account_id):
        """Explicitly select a registered account ID (or None to clear selection)."""
        with self.locked():
            doc = self._read_unlocked()
            if account_id is None:
                doc["selected_account_id"] = None
                self._write_unlocked(doc)
                return None
            match = next((a for a in doc["accounts"] if a["id"] == account_id), None)
            if match is None:
                raise ValueError("Seçilmek istenen Antigravity hesabı kayıtlı listede bulunamadı")
            doc["selected_account_id"] = match["id"]
            self._write_unlocked(doc)
            return copy.deepcopy(match)


_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_WAYLAND_DISPLAY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_LOCAL_X11_DISPLAY_RE = re.compile(r"^:[0-9]{1,4}(?:\.[0-9]{1,3})?$")
_TERM_RE = re.compile(r"^[A-Za-z0-9._+-]{1,64}$")
_LOCALE_VAL_RE = re.compile(r"^[A-Za-z0-9_.@:-]{1,64}$")
_DBUS_ADDR_RE = re.compile(
    r"^unix:(?:path=/[A-Za-z0-9_./@:+-]{1,200}|abstract=[A-Za-z0-9_./@:+-]{1,200})(?:,guid=[A-Fa-f0-9]{8,64})?$"
)
_SAFE_LC_KEYS = frozenset((
    "LC_ALL", "LC_CTYPE", "LC_NUMERIC", "LC_TIME", "LC_COLLATE",
    "LC_MONETARY", "LC_MESSAGES", "LC_PAPER", "LC_NAME", "LC_ADDRESS",
    "LC_TELEPHONE", "LC_MEASUREMENT", "LC_IDENTIFICATION",
))
_GUI_TERMINAL_ALLOWLIST = frozenset((
    "WAYLAND_DISPLAY",
    "DISPLAY",
    "XAUTHORITY",
    "XDG_SESSION_TYPE",
))
_FORBIDDEN_ENV_PREFIXES = (
    "T3_", "T3CODE_", "AGY_", "ANTIGRAVITY_", "SSH_", "GEMINI_",
    "OPENAI_", "ANTHROPIC_", "CODEX_", "AWS_", "GCP_", "GOOGLE_",
    "AZURE_", "GH_", "GITHUB_", "GITLAB_", "GNOME_KEYRING_",
    "KWALLET", "LD_", "PYTHON", "BASH_", "QT_", "GTK", "KONSOLE_",
)
_FORBIDDEN_ENV_SUBSTRINGS = (
    "API_KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD",
    "CREDENTIAL", "PRIVATE_KEY", "COOKIE", "AUTH",
)
_FORBIDDEN_ENV_EXACT = frozenset((
    "ENV", "PROMPT_COMMAND", "ZDOTDIR", "IFS", "CDPATH", "GLOBIGNORE",
    "APPDIR", "APPIMAGE", "PERL5OPT", "NODE_OPTIONS", "RUBYOPT",
))
_STDERR_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_STDERR_SECRET_PATTERNS = (
    # Private key blocks / headers
    re.compile(r"-----BEGIN [^-]{0,40}PRIVATE KEY-----[\s\S]*?(?:-----END [^-]{0,40}PRIVATE KEY-----|$)"),
    # Authorization headers (Bearer/Basic/Token)
    re.compile(r"(?i:\b(?:Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{6,})"),
    # Key/value, JSON, quoted, underscore/hyphen-prefixed, and multiline variants
    # (e.g. access_token=..., "refresh_token": "...", 'id_token' : '...', client_secret=..., x-api-key: ...)
    re.compile(
        r"""(?i)(?:"|')?[A-Za-z0-9_.-]*(?:token|secret|password|passwd|api[_-]?key|credential|auth(?:orization)?|cookie|session[_-]?id|private[_-]?key)(?:"|')?\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s,;}\]\"']+)"""
    ),
    # Explicit provider/OAuth token prefixes (standalone Google OAuth access/refresh/client-secret, API keys, GitHub, OpenAI/Anthropic, JWT)
    re.compile(
        r"(?:ya29\.[A-Za-z0-9._~+/-]{8,}|"
        r"1//[A-Za-z0-9._~+/-]{8,}|"
        r"GOCSPX-[A-Za-z0-9._~+/-]{8,}|"
        r"AIza[A-Za-z0-9_-]{12,}|"
        r"sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9._-]{8,}|"
        r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{10,}|"
        r"github_pat_[A-Za-z0-9_]{10,}|"
        r"eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]*)?)"
    ),
)
_STDERR_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:code|state|token|access_token|refresh_token|id_token|key|api_key|client_secret)=)[^&\s\"'<>]+"
)
_ANSI_ESC_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_DEFAULT_STARTUP_PROBE_SECONDS = 0.75
_MAX_STARTUP_PROBE_SECONDS = 5.0
_DEFAULT_TRUSTED_SYSTEM_PATH = "/usr/local/bin:/usr/bin:/bin"


def _has_unsafe_control_chars(value: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in value)


def _is_forbidden_env_key(key: str, *, allow_xauthority: bool = False) -> bool:
    if not isinstance(key, str) or not _ENV_KEY_RE.fullmatch(key):
        return True
    upper = key.upper()
    if allow_xauthority and upper == "XAUTHORITY":
        return False
    if upper in _FORBIDDEN_ENV_EXACT:
        return True
    if upper.startswith(_FORBIDDEN_ENV_PREFIXES):
        return True
    return any(tok in upper for tok in _FORBIDDEN_ENV_SUBSTRINGS)


def _sanitize_diagnostic_text(raw: str, *, max_len: int = 240) -> str:
    if not isinstance(raw, str) or not raw:
        return ""
    cleaned = _ANSI_ESC_RE.sub("", raw)
    # Redact on the full raw buffer BEFORE collapsing newlines or truncating.
    cleaned = _STDERR_QUERY_SECRET_RE.sub(r"\1[redacted-secret]", cleaned)
    for pat in _STDERR_SECRET_PATTERNS:
        cleaned = pat.sub("[redacted-secret]", cleaned)
    cleaned = _STDERR_EMAIL_RE.sub("[redacted-email]", cleaned)
    cleaned = "".join(ch if (ch == "\n" or ch == " " or (32 <= ord(ch) < 127) or ord(ch) >= 160) else " " for ch in cleaned)
    lines = [ln.strip() for ln in cleaned.splitlines() if ln.strip()]
    joined = " | ".join(lines)
    if len(joined) > max_len:
        return joined[: max_len - 1] + "…"
    return joined


def _validate_executable_path(raw_path, *, label: str, forbid_equals: bool = False):
    """Validate an executable binary path (absolute, regular, executable, owned by root/user, non-world-writable)."""
    if not isinstance(raw_path, (str, Path)):
        return None, f"{label} yolu geçersiz"
    s = str(raw_path)
    if not s or _has_unsafe_control_chars(s) or s.startswith("-"):
        return None, f"{label} yolu güvenli değil"
    if forbid_equals and "=" in s:
        return None, f"{label} yolu '=' karakteri içeremez"
    p = Path(s)
    if not p.is_absolute():
        return None, f"{label} yolu mutlak olmalıdır"
    try:
        resolved = p.resolve(strict=True)
    except OSError:
        return None, f"{label} bulunamadı: {s}"
    res_str = str(resolved)
    if not res_str or _has_unsafe_control_chars(res_str) or res_str.startswith("-"):
        return None, f"{label} çözümlenmiş yolu güvenli değil"
    if forbid_equals and "=" in res_str:
        return None, f"{label} çözümlenmiş yolu '=' içeremez"
    try:
        st = resolved.stat()
    except OSError:
        return None, f"{label} okunamadı: {res_str}"
    uid = os.getuid()
    if not stat.S_ISREG(st.st_mode) or not os.access(resolved, os.X_OK):
        return None, f"{label} çalıştırılabilir düzenli dosya değil: {res_str}"
    if st.st_uid not in (0, uid) or (stat.S_IMODE(st.st_mode) & 0o002):
        return None, f"{label} dosya sahipliği/izinleri güvenli değil: {res_str}"
    for parent in {p.parent, resolved.parent}:
        try:
            pst = parent.stat()
        except OSError:
            return None, f"{label} üst dizini okunamadı"
        if not stat.S_ISDIR(pst.st_mode) or pst.st_uid not in (0, uid) or (stat.S_IMODE(pst.st_mode) & 0o002):
            return None, f"{label} üst dizini güvenli değil (herkese yazılabilir veya yetkisiz sahip)"
    return res_str, None


def _validate_xdg_runtime_dir(raw_val):
    if not isinstance(raw_val, str) or not raw_val or _has_unsafe_control_chars(raw_val):
        return None
    p = Path(raw_val)
    if not p.is_absolute() or ".." in p.parts:
        return None
    try:
        if p.is_symlink():
            return None
        st = p.lstat()
    except OSError:
        return None
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or (stat.S_IMODE(st.st_mode) & 0o077):
        return None
    return str(p)


def _build_login_environments(environ=None, *, _x11_socket_dir=None):
    """Build strictly separated environments for outer GUI terminal vs inner isolated `agy` CLI.

    - `child_cli_env`: strict `sanitized_cli_env()` allowlist with extra value/key hygiene;
      NEVER contains WAYLAND_DISPLAY, DISPLAY, XAUTHORITY, XDG_SESSION_TYPE, or untrusted/secret vars.
    - `terminal_env`: `child_cli_env` PLUS only validated local graphical session variables
      required by the outer desktop terminal emulator (WAYLAND_DISPLAY, DISPLAY, XAUTHORITY,
      XDG_SESSION_TYPE).
    """
    from ankare_antigravity_mcp_bridge_v5 import sanitized_cli_env

    src = os.environ if environ is None else environ
    base_clean, iso_meta = sanitized_cli_env(src)

    child_cli_env = {}
    stripped_untrusted = []
    for k, v in base_clean.items():
        if not isinstance(v, str) or _has_unsafe_control_chars(v) or _is_forbidden_env_key(k):
            stripped_untrusted.append(k)
            continue
        if k.startswith("LC_"):
            if k not in _SAFE_LC_KEYS or not _LOCALE_VAL_RE.fullmatch(v):
                stripped_untrusted.append(k)
                continue
        elif k == "TERM":
            if not _TERM_RE.fullmatch(v):
                stripped_untrusted.append(k)
                continue
        elif k == "XDG_RUNTIME_DIR":
            valid_xrt = _validate_xdg_runtime_dir(v)
            if valid_xrt is None:
                stripped_untrusted.append(k)
                continue
            v = valid_xrt
        elif k == "DBUS_SESSION_BUS_ADDRESS":
            if not _DBUS_ADDR_RE.fullmatch(v) or ".." in v:
                stripped_untrusted.append(k)
                continue
        elif k == "PATH":
            trusted_p = _trusted_search_path({"PATH": v})
            if not trusted_p:
                trusted_p = _DEFAULT_TRUSTED_SYSTEM_PATH
            v = trusted_p
        child_cli_env[k] = v

    # Ensure child_cli_env never carries graphical vars even if upstream ever changed.
    for gk in _GUI_TERMINAL_ALLOWLIST:
        child_cli_env.pop(gk, None)

    if "HOME" not in child_cli_env:
        child_cli_env["HOME"] = str(Path.home())
    if "TERM" not in child_cli_env:
        child_cli_env["TERM"] = "xterm-256color"

    # Detect any untrusted/secret/injection keys in source environ for transparent reporting.
    for k in src:
        if k not in child_cli_env and k not in _GUI_TERMINAL_ALLOWLIST:
            if _is_forbidden_env_key(k):
                stripped_untrusted.append(k)

    # Validate narrow local graphical allowlist for OUTER terminal launch phase ONLY.
    gui_vars = {}
    gui_rejections = []
    wayland_ready = False
    x11_ready = False

    validated_xrt = child_cli_env.get("XDG_RUNTIME_DIR")
    raw_wd = src.get("WAYLAND_DISPLAY")
    if raw_wd is not None:
        if not isinstance(raw_wd, str) or not _WAYLAND_DISPLAY_RE.fullmatch(raw_wd):
            gui_rejections.append("WAYLAND_DISPLAY biçimi geçersiz")
        elif not validated_xrt:
            gui_rejections.append("WAYLAND_DISPLAY için geçerli yerel XDG_RUNTIME_DIR yok")
        else:
            wsock = Path(validated_xrt) / raw_wd
            try:
                if wsock.is_symlink():
                    gui_rejections.append("WAYLAND_DISPLAY soketi symlink olamaz")
                else:
                    wst = wsock.lstat()
                    if stat.S_ISSOCK(wst.st_mode) and wst.st_uid == os.getuid():
                        gui_vars["WAYLAND_DISPLAY"] = raw_wd
                        wayland_ready = True
                    else:
                        gui_rejections.append("WAYLAND_DISPLAY yerel UNIX soketi doğrulanamadı")
            except OSError:
                gui_rejections.append("WAYLAND_DISPLAY yerel soketi bulunamadı")

    x11_dir = Path(_x11_socket_dir) if _x11_socket_dir is not None else Path("/tmp/.X11-unix")
    raw_disp = src.get("DISPLAY")
    if raw_disp is not None:
        if not isinstance(raw_disp, str) or not _LOCAL_X11_DISPLAY_RE.fullmatch(raw_disp):
            gui_rejections.append("DISPLAY yerel X11 biçiminde değil (uzak/TCP ekran reddedildi)")
        elif not x11_dir.is_absolute() or ".." in x11_dir.parts or x11_dir.is_symlink():
            gui_rejections.append("Yerel X11 soket dizini güvenli değil (symlink veya göreli yol reddedildi)")
        else:
            x11_dir_ok = False
            try:
                uid_cur = os.getuid()
                if x11_dir.parent.is_symlink():
                    gui_rejections.append("Yerel X11 soket üst dizini symlink olamaz")
                else:
                    pst = x11_dir.parent.lstat()
                    dst = x11_dir.lstat()
                    dmode = stat.S_IMODE(dst.st_mode)
                    dir_perms_ok = (not (dmode & 0o002)) or bool(dmode & stat.S_ISVTX)
                    if (stat.S_ISDIR(pst.st_mode) and pst.st_uid in (0, uid_cur)
                            and stat.S_ISDIR(dst.st_mode) and dst.st_uid in (0, uid_cur)
                            and dir_perms_ok):
                        x11_dir_ok = True
                    else:
                        gui_rejections.append("Yerel X11 soket dizini sahiplik/izinleri doğrulanamadı")
            except OSError:
                gui_rejections.append("Yerel X11 soket dizini okunamadı")
            if x11_dir_ok:
                disp_num = raw_disp[1:].split(".", 1)[0]
                xsock = x11_dir / f"X{disp_num}"
                try:
                    if xsock.is_symlink():
                        gui_rejections.append("Yerel X11 soketi symlink olamaz")
                    else:
                        xst = xsock.lstat()
                        if stat.S_ISSOCK(xst.st_mode) and xst.st_uid in (0, os.getuid()):
                            gui_vars["DISPLAY"] = raw_disp
                            x11_ready = True
                        else:
                            gui_rejections.append("Yerel X11 soketi veya sahipliği doğrulanamadı")
                except OSError:
                    gui_rejections.append(f"Yerel X11 soketi bulunamadı ({xsock.name})")

    raw_xauth = src.get("XAUTHORITY")
    if raw_xauth is not None:
        if not x11_ready:
            if raw_disp is not None:
                gui_rejections.append("Geçerli yerel DISPLAY olmadan XAUTHORITY kullanılmaz")
        elif not isinstance(raw_xauth, str) or not raw_xauth or _has_unsafe_control_chars(raw_xauth):
            gui_rejections.append("XAUTHORITY yolu geçersiz")
            gui_vars.pop("DISPLAY", None)
            x11_ready = False
        else:
            xp = Path(raw_xauth)
            if not xp.is_absolute() or ".." in xp.parts:
                gui_rejections.append("XAUTHORITY mutlak ve güvenli bir yol olmalıdır")
                gui_vars.pop("DISPLAY", None)
                x11_ready = False
            else:
                try:
                    if xp.is_symlink():
                        raise ValueError("symlink")
                    xast = xp.lstat()
                    if (not stat.S_ISREG(xast.st_mode)
                            or xast.st_uid != os.getuid()
                            or (stat.S_IMODE(xast.st_mode) & 0o077)
                            or not os.access(xp, os.R_OK)):
                        raise ValueError("perms")
                    gui_vars["XAUTHORITY"] = str(xp)
                except (OSError, ValueError):
                    gui_rejections.append("XAUTHORITY dosyası doğrulanamadı (0600, düzenli, kullanıcıya ait olmalı)")
                    gui_vars.pop("DISPLAY", None)
                    x11_ready = False

    raw_stype = src.get("XDG_SESSION_TYPE")
    if raw_stype is not None:
        if raw_stype == "wayland" and wayland_ready:
            gui_vars["XDG_SESSION_TYPE"] = "wayland"
        elif raw_stype == "x11" and x11_ready:
            gui_vars["XDG_SESSION_TYPE"] = "x11"
        elif raw_stype not in ("wayland", "x11"):
            gui_rejections.append(f"XDG_SESSION_TYPE grafik oturum değil ({_sanitize_diagnostic_text(str(raw_stype), max_len=32)})")

    terminal_env = dict(child_cli_env)
    terminal_env.update(gui_vars)

    # Record only key names (NEVER values) in isolation metadata.
    gui_meta = {
        **iso_meta,
        "terminal_env_mode": "sanitized_allowlist_plus_validated_local_gui",
        "child_cli_env_mode": "sanitized_allowlist_only_env_i",
        "terminal_gui_vars_preserved": sorted(gui_vars.keys()),
        "child_cli_gui_vars_stripped": True,
        "production_inference_env_relaxed": False,
        "wayland_ready": wayland_ready,
        "x11_ready": x11_ready,
        "gui_rejections": gui_rejections,
        "stripped_untrusted_count": len(set(stripped_untrusted)),
    }
    return terminal_env, child_cli_env, gui_meta


def _trusted_search_path(environ=None) -> str:
    src = os.environ if environ is None else environ
    raw_path = src.get("PATH") or _DEFAULT_TRUSTED_SYSTEM_PATH
    uid = os.getuid()
    safe_dirs = []
    for part in raw_path.split(os.pathsep):
        if not part or _has_unsafe_control_chars(part) or part.startswith("/tmp/.mount_"):
            continue
        p = Path(part)
        if not p.is_absolute() or ".." in p.parts:
            continue
        try:
            st = p.stat()
        except OSError:
            continue
        if stat.S_ISDIR(st.st_mode) and st.st_uid in (0, uid) and not (stat.S_IMODE(st.st_mode) & 0o002):
            if str(p) not in safe_dirs:
                safe_dirs.append(str(p))
    return os.pathsep.join(safe_dirs)


def _find_env_binary(environ=None):
    for candidate in ("/usr/bin/env", "/bin/env"):
        valid, _ = _validate_executable_path(candidate, label="env")
        if valid is not None:
            return valid
    found = shutil.which("env", path=_trusted_search_path(environ))
    if found:
        valid, _ = _validate_executable_path(found, label="env")
        if valid is not None:
            return valid
    return None


def _create_isolated_login_workdir(*, base_dir=None) -> Path:
    """Create a fresh, empty, owner-only (0700) temporary working directory outside $HOME."""
    home_resolved = Path.home().resolve()
    candidates = []
    if base_dir is not None:
        candidates.append(Path(base_dir))
    else:
        tmp_sys = Path("/tmp")
        if tmp_sys.is_dir():
            candidates.append(tmp_sys)
        candidates.append(Path(tempfile.gettempdir()))

    chosen_base = None
    for cand in candidates:
        try:
            rc = cand.resolve(strict=True)
        except OSError:
            continue
        if not rc.is_dir():
            continue
        if base_dir is None:
            try:
                rc.relative_to(home_resolved)
                continue  # Avoid creating inside $HOME when /tmp is available
            except ValueError:
                pass
        chosen_base = rc
        break
    if chosen_base is None:
        chosen_base = Path(tempfile.gettempdir()).resolve()

    raw_dir = tempfile.mkdtemp(prefix="ankare-agy-login-", dir=str(chosen_base))
    wd = Path(raw_dir)
    os.chmod(wd, 0o700)
    st = wd.lstat()
    if wd.is_symlink() or not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
        raise ValueError("Geçici oturum çalışma dizini doğrulanamadı")
    if wd.resolve() == home_resolved:
        raise ValueError("Geçici oturum çalışma dizini HOME dizini olamaz")
    return wd


_ACTIVE_LOGIN_SESSIONS_LOCK = threading.Lock()
_ACTIVE_LOGIN_SESSIONS = {}

_LOGIN_SESSION_HOLDER_SRC = """#!/usr/bin/env python3
import os, signal, socket, subprocess, sys, threading

sock_path = sys.argv[1]
cli_argv = sys.argv[2:]
lock_fd = None
ctl = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    ctl.settimeout(5.0)
    ctl.connect(sock_path)
    msg, fds, _, _ = socket.recv_fds(ctl, 16, 1)
    if msg != b"LOCK" or not fds:
        try:
            ctl.close()
        except OSError:
            pass
        sys.exit(125)
    lock_fd = fds[0]
    os.set_inheritable(lock_fd, False)
    ctl.sendall(b"OK")
except Exception:
    try:
        ctl.close()
    except OSError:
        pass
    if lock_fd is not None:
        try:
            os.close(lock_fd)
        except OSError:
            pass
    sys.exit(125)

proc = subprocess.Popen(cli_argv, close_fds=True)

def _stop_child():
    try:
        if proc.poll() is None:
            proc.terminate()
    except OSError:
        pass
    try:
        proc.wait(timeout=1.2)
    except subprocess.TimeoutExpired:
        try:
            if proc.poll() is None:
                proc.kill()
        except OSError:
            pass

def _on_signal(_signum, _frame):
    _stop_child()

for _sig in (signal.SIGTERM, signal.SIGHUP):
    try:
        signal.signal(_sig, _on_signal)
    except (OSError, ValueError):
        pass

def _watch_parent_cmd():
    try:
        ctl.settimeout(None)
        while True:
            data = ctl.recv(16)
            if not data:
                # Parent closed/crashed: keep holding lock_fd until interactive CLI exits!
                break
            if b"STOP" in data:
                _stop_child()
                break
    except OSError:
        pass

threading.Thread(target=_watch_parent_cmd, daemon=True).start()
rc = proc.wait()
try:
    ctl.close()
except OSError:
    pass
if lock_fd is not None:
    try:
        os.close(lock_fd)
    except OSError:
        pass
sys.exit(rc)
"""


def _peer_uid_matches(conn: socket.socket) -> bool:
    try:
        cred = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, peer_uid, _gid = struct.unpack("3i", cred)
        return peer_uid == os.getuid()
    except OSError:
        return False


def _safe_terminate_proc(proc: subprocess.Popen, *, grace: float = 0.6):
    """Terminate an unreaped direct child process group safely (zero PID reuse risk)."""
    if proc is None:
        return
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except OSError:
        try:
            if proc.poll() is None:
                proc.terminate()
        except OSError:
            pass
    deadline = time.monotonic() + grace
    while proc.poll() is None and time.monotonic() < deadline:
        time.sleep(0.02)
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            try:
                if proc.poll() is None:
                    proc.kill()
            except OSError:
                pass
    try:
        proc.wait(timeout=1.5)
    except (OSError, subprocess.SubprocessError):
        pass


class _LoginTerminalSession:
    """Owns the full lifetime of an AnkaRe-launched official login terminal and its shared CLI lock."""

    def __init__(
        self,
        *,
        lease_id: str,
        proc: subprocess.Popen,
        lock_fd: int,
        srv_sock,
        peer_sock,
        workdir: Path,
        ctl_dir: Path,
        terminal_name: str,
        lock_transferred: bool,
    ):
        self.lease_id = lease_id
        self.proc = proc
        self.lock_fd = lock_fd
        self.srv_sock = srv_sock
        self.peer_sock = peer_sock
        self.workdir = workdir
        self.ctl_dir = ctl_dir
        self.terminal_name = terminal_name
        self.lock_transferred = lock_transferred
        self.stop_event = threading.Event()
        self.done_event = threading.Event()
        self._state_lock = threading.Lock()
        self._thread = threading.Thread(
            target=self._monitor_and_release,
            name=f"ankare-agy-login-{lease_id[:8]}",
            daemon=True,
        )

    def start_monitor(self):
        with _ACTIVE_LOGIN_SESSIONS_LOCK:
            _ACTIVE_LOGIN_SESSIONS[self.lease_id] = self
        self._thread.start()

    def _close_sock(self, s):
        if s is not None:
            try:
                s.close()
            except OSError:
                pass

    def _try_accept_late_child(self):
        with self._state_lock:
            srv = self.srv_sock
            peer = self.peer_sock
            lfd = self.lock_fd
        if srv is None or peer is not None:
            return
        try:
            rlist, _, _ = select.select([srv], [], [], 0.0)
        except (OSError, ValueError):
            return
        if not rlist:
            return
        try:
            conn, _ = srv.accept()
        except OSError:
            return
        if not _peer_uid_matches(conn):
            self._close_sock(conn)
            return
        if self.stop_event.is_set() or lfd is None:
            try:
                conn.sendall(b"ABORT")
            except OSError:
                pass
            self._close_sock(conn)
            return
        try:
            conn.settimeout(1.5)
            socket.send_fds(conn, [b"LOCK"], [lfd])
            ack = conn.recv(8)
            if ack == b"OK":
                conn.settimeout(None)
                with self._state_lock:
                    self.peer_sock = conn
                    self.lock_transferred = True
                    old_srv = self.srv_sock
                    self.srv_sock = None
                self._close_sock(old_srv)
            else:
                self._close_sock(conn)
        except OSError:
            self._close_sock(conn)

    def _poll_peer_alive(self) -> bool:
        with self._state_lock:
            peer = self.peer_sock
        if peer is None:
            return False
        try:
            rlist, _, _ = select.select([peer], [], [], 0.03)
        except (OSError, ValueError):
            with self._state_lock:
                self._close_sock(self.peer_sock)
                self.peer_sock = None
            return False
        if rlist:
            try:
                data = peer.recv(16)
            except OSError:
                data = b""
            if not data:
                with self._state_lock:
                    self._close_sock(self.peer_sock)
                    self.peer_sock = None
                return False
        return True

    def _monitor_and_release(self):
        stop_sent = False
        try:
            while True:
                self._try_accept_late_child()
                peer_alive = self._poll_peer_alive()
                proc_alive = self.proc.poll() is None

                if self.stop_event.is_set():
                    if not stop_sent:
                        stop_sent = True
                        with self._state_lock:
                            peer = self.peer_sock
                        if peer is not None:
                            try:
                                peer.sendall(b"STOP")
                            except OSError:
                                pass
                    if proc_alive:
                        _safe_terminate_proc(self.proc, grace=0.5)
                        proc_alive = self.proc.poll() is None
                    if not peer_alive and not proc_alive:
                        break
                    # Wait briefly for authenticated child wrapper to exit after STOP
                    stop_wait_deadline = time.monotonic() + 2.0
                    while time.monotonic() < stop_wait_deadline:
                        if not self._poll_peer_alive() and self.proc.poll() is not None:
                            break
                        time.sleep(0.02)
                    break

                if not peer_alive and not proc_alive:
                    break
                if not peer_alive:
                    time.sleep(0.015)
        finally:
            if self.proc.poll() is not None:
                try:
                    self.proc.wait(timeout=0.5)
                except (OSError, subprocess.SubprocessError):
                    pass
            with self._state_lock:
                srv = self.srv_sock
                peer = self.peer_sock
                lfd = self.lock_fd
                self.srv_sock = None
                self.peer_sock = None
                self.lock_fd = None
            self._close_sock(srv)
            self._close_sock(peer)
            if lfd is not None:
                try:
                    os.close(lfd)
                except OSError:
                    pass
            try:
                from rea_antigravity_adapter import release_cli_session_login_lease
                release_cli_session_login_lease(self.lease_id)
            except Exception:
                pass
            shutil.rmtree(self.ctl_dir, ignore_errors=True)
            try:
                self.workdir.rmdir()
            except OSError:
                pass
            with _ACTIVE_LOGIN_SESSIONS_LOCK:
                _ACTIVE_LOGIN_SESSIONS.pop(self.lease_id, None)
            self.done_event.set()

    def terminate_and_wait(self, *, timeout: float = 3.0) -> bool:
        self.stop_event.set()
        with self._state_lock:
            peer = self.peer_sock
        if peer is not None:
            try:
                peer.sendall(b"STOP")
            except OSError:
                pass
        return self.done_event.wait(timeout=max(0.1, float(timeout)))


def terminate_login_session(lease_id=None, *, timeout: float = 3.0) -> bool:
    """Safely terminate and wait for cleanup of an active AnkaRe login terminal session."""
    with _ACTIVE_LOGIN_SESSIONS_LOCK:
        if lease_id is not None:
            targets = [_ACTIVE_LOGIN_SESSIONS[lease_id]] if lease_id in _ACTIVE_LOGIN_SESSIONS else []
        else:
            targets = list(_ACTIVE_LOGIN_SESSIONS.values())
    if not targets:
        return True
    ok = True
    for sess in targets:
        if not sess.terminate_and_wait(timeout=timeout):
            ok = False
    return ok


def wait_for_login_session_cleanup(lease_id=None, *, timeout: float = 3.0) -> bool:
    """Wait until the active login terminal session finishes and releases its locks/lease."""
    with _ACTIVE_LOGIN_SESSIONS_LOCK:
        if lease_id is not None:
            targets = [_ACTIVE_LOGIN_SESSIONS[lease_id]] if lease_id in _ACTIVE_LOGIN_SESSIONS else []
        else:
            targets = list(_ACTIVE_LOGIN_SESSIONS.values())
    for sess in targets:
        if not sess.done_event.wait(timeout=max(0.05, float(timeout))):
            return False
    return True


def active_login_session_info():
    """Return read-only status of the currently active AnkaRe login terminal session, or None."""
    with _ACTIVE_LOGIN_SESSIONS_LOCK:
        if not _ACTIVE_LOGIN_SESSIONS:
            return None
        sess = next(iter(_ACTIVE_LOGIN_SESSIONS.values()))
        return {
            "lease_id": sess.lease_id,
            "terminal": sess.terminal_name,
            "lock_transferred": sess.lock_transferred,
            "alive": not sess.done_event.is_set(),
        }


def _acquire_shared_cli_session_lock(*, active_job: bool = False, sandbox_dir=None):
    """Atomically check and acquire both in-process login lease and cross-process cli_session.lock.

    Returns `(lock_fd, lease_id, None, None)` on success, or `(None, None, state, reason)` fail-closed.
    """
    if active_job:
        return None, None, "blocked_active_job", (
            "Aktif bir AnkaRe görevi çalışırken resmi agy oturum/hesap geçişi başlatılamaz. "
            "Önce görevi durdurun veya duraklatın."
        )
    lease_id = uuid.uuid4().hex
    try:
        from rea_antigravity_adapter import acquire_cli_session_login_lease, release_cli_session_login_lease
        acquired, owner_kind = acquire_cli_session_login_lease(lease_id)
    except Exception as exc:
        return None, None, "blocked_unsafe_lock", (
            f"Antigravity CLI oturum kirası doğrulanamadı (fail-closed): {_sanitize_diagnostic_text(str(exc), max_len=160)}"
        )
    if not acquired:
        if owner_kind == "login_terminal":
            return None, None, "blocked_active_session_lease", (
                "Resmi bir Antigravity CLI oturum geçiş terminali zaten açık; "
                "ikinci bir login terminali veya eşzamanlı işlem başlatılamaz (fail-closed)."
            )
        return None, None, "blocked_active_session_lease", (
            "Aktif bir Antigravity CLI çıkarım kirası (lease) yürütülüyor; "
            "ortak küresel agy oturumu şu anda değiştirilemez (fail-closed)."
        )

    def _release_lease():
        try:
            release_cli_session_login_lease(lease_id)
        except Exception:
            pass

    if sandbox_dir is None:
        from ankare_antigravity_mcp_bridge_v5 import SANDBOX as _V5_SANDBOX
        sb = Path(_V5_SANDBOX)
    else:
        sb = Path(sandbox_dir)

    try:
        if sb.is_symlink():
            _release_lease()
            return None, None, "blocked_unsafe_lock", (
                "Antigravity oturum kilit dizini symlink olamaz (fail-closed)."
            )
        sb.mkdir(mode=0o700, parents=True, exist_ok=True)
        sbst = sb.lstat()
        if not stat.S_ISDIR(sbst.st_mode) or sbst.st_uid != os.getuid():
            _release_lease()
            return None, None, "blocked_unsafe_lock", (
                "Antigravity oturum kilit dizini sahipliği güvenli değil (fail-closed)."
            )
        os.chmod(sb, 0o700)
    except OSError as exc:
        _release_lease()
        return None, None, "blocked_unsafe_lock", (
            f"Antigravity oturum kilit dizini hazırlanamadı (fail-closed): {_sanitize_diagnostic_text(str(exc), max_len=160)}"
        )

    lock_path = sb / "cli_session.lock"
    if lock_path.is_symlink():
        _release_lease()
        return None, None, "blocked_unsafe_lock", (
            "Antigravity ortak oturum kilit dosyası symlink olamaz (fail-closed)."
        )

    try:
        fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    except OSError as exc:
        _release_lease()
        return None, None, "blocked_unsafe_lock", (
            f"Antigravity ortak oturum kilidi açılamadı (fail-closed): {_sanitize_diagnostic_text(str(exc), max_len=160)}"
        )
    try:
        fst = os.fstat(fd)
        if (not stat.S_ISREG(fst.st_mode)
                or fst.st_uid != os.getuid()
                or (stat.S_IMODE(fst.st_mode) & 0o077)):
            os.close(fd)
            _release_lease()
            return None, None, "blocked_unsafe_lock", (
                "Antigravity ortak oturum kilit dosyası düzenli, kullanıcıya ait ve 0600 olmalıdır (fail-closed)."
            )
        os.set_inheritable(fd, False)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        _release_lease()
        return None, None, "blocked_session_lock_busy", (
            "Başka bir AnkaRe süreci ortak Antigravity CLI oturum kilidini (cli_session.lock) tutuyor; "
            "aktif çıkarım veya açık login terminali bitmeden oturum geçişi başlatılamaz (fail-closed)."
        )
    except OSError as exc:
        os.close(fd)
        _release_lease()
        return None, None, "blocked_unsafe_lock", (
            f"Antigravity ortak oturum kilidi alınamadı (fail-closed): {_sanitize_diagnostic_text(str(exc), max_len=160)}"
        )
    return fd, lease_id, None, None


def _release_lock_and_lease(lock_fd, lease_id):
    if lock_fd is not None:
        try:
            os.close(lock_fd)
        except OSError:
            pass
    if lease_id is not None:
        try:
            from rea_antigravity_adapter import release_cli_session_login_lease
            release_cli_session_login_lease(lease_id)
        except Exception:
            pass


def official_cli_switch_plan(agy_path=None) -> dict:
    """Honest disclosure of official agy CLI account-switching capabilities & required user actions."""
    cli = Path(agy_path) if agy_path is not None else (Path.home() / ".gemini" / "bin" / "agy")
    valid_cli, _ = _validate_executable_path(cli, label="Resmi agy CLI", forbid_equals=True)
    cli_present = valid_cli is not None
    cli_display = valid_cli if valid_cli is not None else str(cli)
    return {
        "schema": "ankare.antigravity-switch-plan/1",
        "cli_path": cli_display,
        "cli_present": cli_present,
        "multi_account_api_supported": False,
        "auto_switch_supported": False,
        "cli_session_scope": "single_global_keyring_session",
        "requires_interactive_user_action": True,
        "command_interactive": [cli_display, "--mode", "plan"],
        "command_login_only": [cli_display, "acp", "--login"],
        "steps": [
            f"1. Yerel terminalde boş geçici çalışma dizininde plan modunda resmi `{cli_display} --mode plan` oturumunu açın (AnkaRe alt CLI ortamını T3/SSH/yabancı anahtarlardan izole eder).",
            "2. Mevcut farklı bir hesap açıksa `agy` içinde `/logout` komutunu çalıştırıp çıkış yapın.",
            "3. `agy --mode plan` oturumunu yeniden başlatın (veya `agy acp --login` çalıştırın) ve seçtiğiniz Google hesabıyla tarayıcı OAuth girişini tamamlayın.",
            "4. Login terminalini kapatıp AnkaRe'ye dönün ve 'Aktif CLI oturumunu doğrula (0 çağrı)' düğmesine tıklayın. Doğrulama geçmeden seçim başarılı sayılmaz.",
        ],
        "limitation_note": (
            "Resmi agy CLI (v1.5.16) çoklu-hesap profili veya otomatik hesap değiştirme API'si sunmaz; "
            "makine genelinde tek bir küresel keyring oturumu kullanır. AnkaRe hiçbir token/oturum dosyasını "
            "kopyalamaz, taşımaz veya T3 deposuyla paylaşmaz."
        ),
    }


def _canonical_terminal_kind(exe_name: str, resolved_name: str):
    """Map resolved or candidate wrapper names (e.g. gnome-terminal.wrapper) to a known safe terminal kind."""
    supported = ("konsole", "gnome-terminal", "xfce4-terminal", "alacritty", "kitty", "xterm")
    for raw in (resolved_name, exe_name):
        if not isinstance(raw, str):
            continue
        base = raw
        for suf in (".wrapper", ".real", ".bin"):
            if base.endswith(suf):
                base = base[: -len(suf)]
        if base in supported:
            return base
    return None


def _find_terminal_command(child_exec_argv: list, *, workdir: Path, environ=None):
    """Locate a validated supported desktop terminal emulator and construct a shell-free argv list."""
    search_path = _trusted_search_path(environ)
    if not search_path:
        return None
    candidates = (
        "konsole",
        "gnome-terminal",
        "xfce4-terminal",
        "alacritty",
        "kitty",
        "xterm",
        "x-terminal-emulator",
    )
    wd_str = str(workdir)
    for exe in candidates:
        found = shutil.which(exe, path=search_path)
        if not found:
            continue
        valid_term, _ = _validate_executable_path(found, label=exe)
        if valid_term is None:
            continue
        resolved_name = Path(valid_term).name
        kind = _canonical_terminal_kind(exe, resolved_name)
        if kind is None:
            # Fail-closed: skip unrecognized/unsupported terminal wrappers whose foreground/workdir contract is unknown.
            continue
        if kind == "konsole":
            argv = [valid_term, "--separate", "--workdir", wd_str, "-e", *child_exec_argv]
        elif kind == "gnome-terminal":
            argv = [valid_term, "--wait", f"--working-directory={wd_str}", "--", *child_exec_argv]
        elif kind == "xfce4-terminal":
            argv = [valid_term, "--disable-server", f"--working-directory={wd_str}", "-x", *child_exec_argv]
        elif kind == "alacritty":
            argv = [valid_term, "--working-directory", wd_str, "-e", *child_exec_argv]
        elif kind == "kitty":
            argv = [valid_term, "--directory", wd_str, "--", *child_exec_argv]
        else:  # xterm
            argv = [valid_term, "-e", *child_exec_argv]
        return kind, valid_term, argv
    return None


def launch_official_cli_login(
    agy_path=None,
    *,
    launcher=None,
    environ=None,
    active_job: bool = False,
    sandbox_dir=None,
    startup_probe_seconds: float = _DEFAULT_STARTUP_PROBE_SECONDS,
    workdir_base=None,
    cancel_event=None,
    _x11_socket_dir=None,
) -> dict:
    """Launch official interactive `agy` CLI in an isolated temp workdir & sanitized environment.

    Security & honesty invariants:
    - Atomically acquires and holds BOTH the in-process CLI session login lease AND cross-process
      `cli_session.lock` (`fcntl.flock(LOCK_EX)`) for the FULL lifetime of the launched login
      terminal / interactive child (including SCM_RIGHTS lock-FD transfer to the child wrapper so
      daemonizing terminals and parent crashes still preserve mutual exclusion until child exit).
    - Preserves only validated local graphical variables (WAYLAND_DISPLAY, DISPLAY, XAUTHORITY,
      XDG_SESSION_TYPE) on the OUTER desktop terminal emulator process, while launching inner
      `agy --mode plan` via `/usr/bin/env -i` with ONLY sanitized allowlisted CLI env.
    - Uses shell-free argv, validated terminal & CLI binaries, and a fresh empty 0700 temp
      working directory outside $HOME (avoids home-wide trust prompts).
    - Observes rapid startup exit/failure and cancellation honestly; NEVER reports window
      visibility as verified (`window_verified=False`, `launch_state='launched_unverified'`) and
      NEVER assumes account change (`verified=False`, `requires_reprobe=True`).
    """
    plan = official_cli_switch_plan(agy_path)

    if cancel_event is not None and cancel_event.is_set():
        return {
            "launched": False,
            "launch_state": "cancelled",
            "window_verified": False,
            "verified": False,
            "requires_reprobe": True,
            "reason": "Resmi agy oturum başlatma isteği başlatılmadan önce iptal edildi (fail-closed).",
            "plan": plan,
        }

    # 1. Atomically acquire in-process login lease AND cross-process cli_session.lock.
    lock_fd, lease_id, sess_state, sess_reason = _acquire_shared_cli_session_lock(
        active_job=active_job,
        sandbox_dir=sandbox_dir,
    )
    if lock_fd is None:
        return {
            "launched": False,
            "launch_state": sess_state,
            "window_verified": False,
            "verified": False,
            "requires_reprobe": True,
            "reason": sess_reason,
            "plan": plan,
        }

    # Helper to release lock/lease on any early-return or error path before session ownership transfer.
    lock_owned_here = True

    def _release_if_owned():
        nonlocal lock_owned_here, lock_fd, lease_id
        if lock_owned_here:
            lock_owned_here = False
            _release_lock_and_lease(lock_fd, lease_id)
            lock_fd = None
            lease_id = None

    try:
        # 2. Validate CLI executable path (strict unless custom test launcher is supplied).
        raw_cli = Path(agy_path) if agy_path is not None else (Path.home() / ".gemini" / "bin" / "agy")
        valid_cli, cli_err = _validate_executable_path(raw_cli, label="Resmi agy CLI", forbid_equals=True)
        if valid_cli is None and launcher is None:
            _release_if_owned()
            return {
                "launched": False,
                "launch_state": "cli_missing_or_invalid",
                "window_verified": False,
                "verified": False,
                "requires_reprobe": True,
                "reason": f"Resmi agy CLI doğrulanamadı veya çalıştırılamıyor: {cli_err}",
                "plan": plan,
            }

        # 3. Build strictly separated outer terminal env vs inner child CLI env.
        terminal_env, child_cli_env, iso_meta = _build_login_environments(
            environ,
            _x11_socket_dir=_x11_socket_dir,
        )

        # 4. Caller-injected launcher hook (used in offline tests/PoCs; receives strict child_cli_env).
        if launcher is not None:
            try:
                if cancel_event is not None and cancel_event.is_set():
                    return {
                        "launched": False,
                        "launch_state": "cancelled",
                        "window_verified": False,
                        "verified": False,
                        "requires_reprobe": True,
                        "env_isolation": iso_meta,
                        "reason": "Resmi agy oturum başlatıcısı iptal edildi (fail-closed).",
                        "plan": plan,
                    }
                res = launcher(plan["command_interactive"], dict(child_cli_env))
            except (TimeoutError, subprocess.TimeoutExpired):
                return {
                    "launched": False,
                    "launch_state": "launch_timeout",
                    "window_verified": False,
                    "verified": False,
                    "requires_reprobe": True,
                    "env_isolation": iso_meta,
                    "reason": "Resmi agy oturum başlatıcısı zaman aşımına uğradı (fail-closed).",
                    "plan": plan,
                }
            except OSError as exc:
                return {
                    "launched": False,
                    "launch_state": "exec_failed",
                    "window_verified": False,
                    "verified": False,
                    "requires_reprobe": True,
                    "env_isolation": iso_meta,
                    "reason": f"Resmi agy oturum başlatıcısı çalıştırılamadı: {_sanitize_diagnostic_text(str(exc))}",
                    "plan": plan,
                }
            finally:
                _release_if_owned()
            if cancel_event is not None and cancel_event.is_set():
                return {
                    "launched": False,
                    "launch_state": "cancelled",
                    "window_verified": False,
                    "verified": False,
                    "requires_reprobe": True,
                    "env_isolation": iso_meta,
                    "reason": "Resmi agy oturum başlatıcısı iptal edildi (fail-closed).",
                    "plan": plan,
                }
            launched = bool(res.get("launched", True)) if isinstance(res, dict) else bool(res)
            custom_state = res.get("launch_state") if isinstance(res, dict) else None
            launch_state = (
                str(custom_state) if custom_state
                else ("launched_unverified" if launched else "cancelled_or_failed")
            )
            return {
                "launched": launched,
                "launch_state": launch_state,
                "window_verified": False,
                "verified": False,
                "requires_reprobe": True,
                "env_isolation": iso_meta,
                "reason": (
                    _sanitize_diagnostic_text(str(res.get("reason")))
                    if isinstance(res, dict) and res.get("reason")
                    else (
                        "Resmi agy oturum akışı başlatıldı (pencere görünürlüğü doğrulanmadı; oturum değişimi varsayılmaz). "
                        "Giriş/hesap geçişini tamamladıktan sonra 'Aktif CLI oturumunu doğrula (0 çağrı)' ile yeniden doğrulayın."
                        if launched else "Resmi agy oturum akışı başlatılamadı veya iptal edildi."
                    )
                ),
                "plan": plan,
            }

        # 5. Real desktop terminal launch requires a validated local Wayland or X11 graphical session.
        if not (iso_meta["wayland_ready"] or iso_meta["x11_ready"]):
            rej_note = (
                f" ({'; '.join(iso_meta['gui_rejections'])})"
                if iso_meta["gui_rejections"] else ""
            )
            _release_if_owned()
            return {
                "launched": False,
                "launch_state": "headless_or_missing_display",
                "window_verified": False,
                "verified": False,
                "requires_reprobe": True,
                "env_isolation": iso_meta,
                "reason": (
                    f"Doğrulanmış yerel Wayland/X11 grafik oturumu bulunamadı (başsız veya eksik/geçersiz ekran ortamı){rej_note}. "
                    f"Yerel masaüstü terminalinizde boş bir geçici dizinde `{valid_cli} --mode plan` çalıştırıp "
                    "`/logout` + resmi OAuth girişi sonrası 'Aktif CLI oturumunu doğrula (0 çağrı)' ile doğrulayın."
                ),
                "plan": plan,
            }

        # 6. Locate validated `env` and Python binaries for strict inner CLI isolation & lock-holder wrapper.
        env_bin = _find_env_binary(environ)
        if env_bin is None:
            _release_if_owned()
            return {
                "launched": False,
                "launch_state": "env_binary_missing",
                "window_verified": False,
                "verified": False,
                "requires_reprobe": True,
                "env_isolation": iso_meta,
                "reason": "Güvenli `/usr/bin/env` ikilisi doğrulanamadı; izole alt CLI başlatılamadı (fail-closed).",
                "plan": plan,
            }

        py_bin, py_err = _validate_executable_path(sys.executable, label="Python", forbid_equals=True)
        if py_bin is None:
            _release_if_owned()
            return {
                "launched": False,
                "launch_state": "python_binary_invalid",
                "window_verified": False,
                "verified": False,
                "requires_reprobe": True,
                "env_isolation": iso_meta,
                "reason": f"Güvenli Python yürütücüsü doğrulanamadı (fail-closed): {py_err}",
                "plan": plan,
            }

        # 7. Create separate empty 0700 temp working directory outside $HOME AND short-path 0700 control dir.
        try:
            workdir = _create_isolated_login_workdir(base_dir=workdir_base)
        except (OSError, ValueError) as exc:
            _release_if_owned()
            return {
                "launched": False,
                "launch_state": "workdir_failed",
                "window_verified": False,
                "verified": False,
                "requires_reprobe": True,
                "env_isolation": iso_meta,
                "reason": f"İzole boş geçici çalışma dizini oluşturulamadı: {_sanitize_diagnostic_text(str(exc))}",
                "plan": plan,
            }

        ctl_base = "/tmp" if Path("/tmp").is_dir() else tempfile.gettempdir()
        ctl_dir = Path(tempfile.mkdtemp(prefix="agctl-", dir=ctl_base))
        os.chmod(ctl_dir, 0o700)
        holder_script = ctl_dir / "h.py"
        ctl_sock_path = ctl_dir / "s"
        srv_sock = None
        peer_sock = None

        def _cleanup_pre_monitor():
            nonlocal srv_sock, peer_sock
            if peer_sock is not None:
                try:
                    peer_sock.close()
                except OSError:
                    pass
                peer_sock = None
            if srv_sock is not None:
                try:
                    srv_sock.close()
                except OSError:
                    pass
                srv_sock = None
            shutil.rmtree(ctl_dir, ignore_errors=True)
            shutil.rmtree(workdir, ignore_errors=True)
            _release_if_owned()

        try:
            hfd = os.open(str(holder_script), os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            with os.fdopen(hfd, "w", encoding="utf-8") as hfh:
                hfh.write(_LOGIN_SESSION_HOLDER_SRC)
            srv_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv_sock.bind(str(ctl_sock_path))
            os.chmod(ctl_sock_path, 0o600)
            srv_sock.listen(2)
        except OSError as exc:
            _cleanup_pre_monitor()
            return {
                "launched": False,
                "launch_state": "control_socket_failed",
                "window_verified": False,
                "verified": False,
                "requires_reprobe": True,
                "env_isolation": iso_meta,
                "reason": f"Oturum kilit kontrol soketi oluşturulamadı (fail-closed): {_sanitize_diagnostic_text(str(exc))}",
                "plan": plan,
            }

        child_env_args = [f"{k}={v}" for k, v in sorted(child_cli_env.items())]
        child_exec_argv = [
            env_bin, "-i", "--", *child_env_args,
            py_bin, "-I", "-B", str(holder_script), str(ctl_sock_path),
            valid_cli, "--mode", "plan",
        ]

        found_term = _find_terminal_command(child_exec_argv, workdir=workdir, environ=environ)
        if found_term is None:
            _cleanup_pre_monitor()
            return {
                "launched": False,
                "launch_state": "terminal_not_found",
                "window_verified": False,
                "verified": False,
                "requires_reprobe": True,
                "env_isolation": iso_meta,
                "reason": (
                    "Doğrulanmış ve desteklenen masaüstü terminal öykünücüsü bulunamadı. "
                    f"Yerel terminalinizde boş geçici bir dizinde `{valid_cli} --mode plan` komutunu "
                    "manuel çalıştırıp `/logout` + giriş yaptıktan sonra yeniden doğrulayın."
                ),
                "plan": plan,
            }

        if cancel_event is not None and cancel_event.is_set():
            _cleanup_pre_monitor()
            return {
                "launched": False,
                "launch_state": "cancelled",
                "window_verified": False,
                "verified": False,
                "requires_reprobe": True,
                "env_isolation": iso_meta,
                "reason": "Resmi agy oturum başlatma isteği Popen öncesinde iptal edildi (fail-closed).",
                "plan": plan,
            }

        term_name, term_path, term_argv = found_term
        probe_window = max(0.05, min(float(startup_probe_seconds), _MAX_STARTUP_PROBE_SECONDS))

        # 8. Spawn terminal with anonymous unlinked stderr file (captures early errors without SIGPIPE).
        stderr_tmp = None
        try:
            stderr_tmp = tempfile.TemporaryFile(mode="w+b")
            proc = subprocess.Popen(
                term_argv,
                cwd=str(workdir),
                env=terminal_env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=stderr_tmp,
                shell=False,
                close_fds=True,
                start_new_session=True,
            )
        except OSError as exc:
            if stderr_tmp is not None:
                try:
                    stderr_tmp.close()
                except OSError:
                    pass
            _cleanup_pre_monitor()
            return {
                "launched": False,
                "launch_state": "exec_failed",
                "window_verified": False,
                "verified": False,
                "requires_reprobe": True,
                "terminal": term_name,
                "env_isolation": iso_meta,
                "reason": f"Resmi agy terminali ({term_name}) başlatılamadı: {_sanitize_diagnostic_text(str(exc))}",
                "plan": plan,
            }

        # 9. Observe startup, perform SCM_RIGHTS lock transfer when child connects, and honor cancel_event.
        deadline = time.monotonic() + probe_window
        child_connected = False
        child_exited_early = False
        lock_transferred = False
        cancelled_mid_probe = False

        def _poll_ctl_connect(wait_s: float):
            nonlocal srv_sock, peer_sock, child_connected, lock_transferred
            if srv_sock is None or peer_sock is not None:
                return
            try:
                rlist, _, _ = select.select([srv_sock], [], [], max(0.0, wait_s))
            except (OSError, ValueError):
                return
            if not rlist:
                return
            try:
                conn, _ = srv_sock.accept()
            except OSError:
                return
            if not _peer_uid_matches(conn):
                try:
                    conn.close()
                except OSError:
                    pass
                return
            if cancel_event is not None and cancel_event.is_set():
                try:
                    conn.sendall(b"ABORT")
                except OSError:
                    pass
                try:
                    conn.close()
                except OSError:
                    pass
                return
            try:
                conn.settimeout(1.5)
                socket.send_fds(conn, [b"LOCK"], [lock_fd])
                ack = conn.recv(8)
                if ack == b"OK":
                    conn.settimeout(None)
                    peer_sock = conn
                    child_connected = True
                    lock_transferred = True
                    try:
                        srv_sock.close()
                    except OSError:
                        pass
                    srv_sock = None
                else:
                    conn.close()
            except OSError:
                try:
                    conn.close()
                except OSError:
                    pass

        rc = proc.poll()
        while time.monotonic() < deadline:
            if cancel_event is not None and cancel_event.is_set():
                cancelled_mid_probe = True
                break
            rem = max(0.005, min(0.03, deadline - time.monotonic()))
            if not child_connected:
                _poll_ctl_connect(rem)
            else:
                try:
                    rlist, _, _ = select.select([peer_sock], [], [], rem)
                    if rlist:
                        data = peer_sock.recv(16)
                        if not data:
                            child_exited_early = True
                            break
                except OSError:
                    child_exited_early = True
                    break
            rc = proc.poll()
            if rc is not None and rc != 0 and not child_connected:
                break
            if rc is not None and child_exited_early:
                break

        stderr_snippet = ""
        try:
            stderr_tmp.seek(0)
            raw_err = stderr_tmp.read(8192).decode("utf-8", "replace")
            stderr_snippet = _sanitize_diagnostic_text(raw_err, max_len=240)
        except OSError:
            stderr_snippet = ""
        finally:
            try:
                stderr_tmp.close()
            except OSError:
                pass

        if cancelled_mid_probe or (cancel_event is not None and cancel_event.is_set()):
            if peer_sock is not None:
                try:
                    peer_sock.sendall(b"STOP")
                except OSError:
                    pass
                stop_dl = time.monotonic() + 1.5
                while time.monotonic() < stop_dl:
                    try:
                        rlist, _, _ = select.select([peer_sock], [], [], 0.03)
                        if rlist and not peer_sock.recv(16):
                            break
                    except OSError:
                        break
            _safe_terminate_proc(proc, grace=0.5)
            _cleanup_pre_monitor()
            return {
                "launched": False,
                "launch_state": "cancelled",
                "window_verified": False,
                "verified": False,
                "requires_reprobe": True,
                "terminal": term_name,
                "env_isolation": iso_meta,
                "reason": "Resmi agy oturum terminali zaman aşımı/iptal nedeniyle güvenle sonlandırıldı ve kilit bırakıldı (fail-closed).",
                "plan": plan,
            }

        rc = proc.poll()
        # Check if terminal/child failed or exited early without leaving an active login child.
        if (rc is not None and not child_connected) or (child_connected and child_exited_early):
            if rc is None:
                try:
                    rc = proc.wait(timeout=0.5)
                except (OSError, subprocess.SubprocessError):
                    rc = 0
            else:
                try:
                    proc.wait(timeout=0.5)
                except (OSError, subprocess.SubprocessError):
                    pass
            _cleanup_pre_monitor()
            if rc != 0:
                diag_bit = f" ({stderr_snippet})" if stderr_snippet else ""
                return {
                    "launched": False,
                    "launch_state": "early_exit_failed",
                    "window_verified": False,
                    "verified": False,
                    "requires_reprobe": True,
                    "pid": proc.pid,
                    "exit_code": int(rc),
                    "terminal": term_name,
                    "diagnostic_stderr": stderr_snippet,
                    "env_isolation": iso_meta,
                    "reason": (
                        f"Resmi agy terminali ({term_name}) başlatıldıktan hemen sonra hata kodu {rc} ile kapandı"
                        f"{diag_bit}. Pencere açılmadı; oturum değişmedi (fail-closed)."
                    ),
                    "plan": plan,
                }
            return {
                "launched": False,
                "launch_state": "early_exit_zero_unverified",
                "window_verified": False,
                "verified": False,
                "requires_reprobe": True,
                "pid": proc.pid,
                "exit_code": 0,
                "terminal": term_name,
                "diagnostic_stderr": stderr_snippet,
                "env_isolation": iso_meta,
                "reason": (
                    f"Resmi agy terminali ({term_name}) etkileşimli oturum doğrulanamadan hemen (çıkış kodu 0) sonlandı; "
                    "pencere açıldığı doğrulanamadı. Gerekirse yerel terminalden manuel başlatıp yeniden doğrulayın."
                ),
                "plan": plan,
            }

        # 10. Transfer lock & lease lifetime ownership to background session monitor.
        session = _LoginTerminalSession(
            lease_id=lease_id,
            proc=proc,
            lock_fd=lock_fd,
            srv_sock=srv_sock,
            peer_sock=peer_sock,
            workdir=workdir,
            ctl_dir=ctl_dir,
            terminal_name=term_name,
            lock_transferred=lock_transferred,
        )
        lock_owned_here = False
        session.start_monitor()

        return {
            "launched": True,
            "launch_state": "launched_unverified",
            "window_verified": False,
            "pid": proc.pid,
            "lease_id": session.lease_id,
            "session_lock_held": True,
            "lock_transferred_to_child": lock_transferred,
            "terminal_detached_parent": (rc is not None and child_connected),
            "terminal": term_name,
            "terminal_path": term_path,
            "workdir": str(workdir),
            "verified": False,
            "requires_reprobe": True,
            "env_isolation": iso_meta,
            "reason": (
                f"Resmi agy terminali ({term_name}) izole boş çalışma dizininde başlatıldı, pencere görünürlüğü "
                "doğrulanmadı (başlatıldı, doğrulanmadı). Ortak CLI oturum kilidi terminal kapanana dek tutulur; "
                "işlem bitince terminali kapatıp 'Aktif CLI oturumunu doğrula (0 çağrı)' ile yeniden doğrulayın."
            ),
            "plan": plan,
        }
    except Exception:
        _release_if_owned()
        raise


def inspect_legacy_antigravity_profiles(document) -> list:
    """Return list of Antigravity profile locations lacking explicit expected_account (legacy v1..v4)."""
    issues = []
    if not isinstance(document, dict):
        return issues

    def _check_profile(prof, location):
        if not isinstance(prof, dict) or prof.get("provider") != "antigravity":
            return
        from rea_antigravity_adapter import is_account_verifying_bridge
        bp = prof.get("bridge_path")
        exp = prof.get("expected_account")
        if not bp or not is_account_verifying_bridge(bp) or exp is None:
            issues.append({
                "location": location,
                "model": prof.get("model"),
                "bridge_path": bp,
                "has_expected_account": exp is not None,
                "code": "legacy_antigravity_account_unpinned",
                "message": (
                    f"{location}: Eski Antigravity profili ({prof.get('model')}) açık expected_account "
                    "ve v5 hesap-doğrulamalı köprü içermiyor; sessiz hesap atanmaz. "
                    "Lütfen GUI'den açık hesap seçerek profili yeniden oluşturun veya yeniden atayın."
                ),
            })
        else:
            try:
                validate_expected_account_binding(exp)
            except ValueError as exc:
                issues.append({
                    "location": location,
                    "model": prof.get("model"),
                    "bridge_path": bp,
                    "has_expected_account": True,
                    "code": "invalid_antigravity_expected_account",
                    "message": f"{location}: Geçersiz expected_account bağlaması: {exc}",
                })

    if document.get("provider") == "antigravity":
        _check_profile(document, "profile")
        return issues

    # Role policy document
    if isinstance(document.get("profiles"), dict):
        for pid, prof in document["profiles"].items():
            _check_profile(prof, f"role_policy.profiles[{pid[:12]}]")

    # Engineer policy document
    if isinstance(document.get("profile"), dict):
        _check_profile(document["profile"], "engineer_policy.profile")

    return issues


def require_production_antigravity_account_binding(document, *, context="production_dispatch"):
    """Fail closed in production entrypoints when any Antigravity profile lacks explicit expected_account."""
    issues = inspect_legacy_antigravity_profiles(document)
    if issues:
        first = issues[0]
        raise RecoveryRequired(
            f"[{context}] {first['message']} (toplam {len(issues)} eski/eksik Antigravity profili)"
        )
    return True
