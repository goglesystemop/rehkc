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
import shutil
import stat
import subprocess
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
_STDERR_SECRET_RE = re.compile(
    r"(?:sk-[A-Za-z0-9_-]{8,}|ya29\.[A-Za-z0-9._-]{8,}|AIza[A-Za-z0-9_-]{12,}|"
    r"Bearer\s+[A-Za-z0-9._~+/=-]{6,}|"
    r"(?i:\b(?:token|secret|password|passwd|api[_-]?key|credential)\s*[:=]\s*\S+))"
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


def _sanitize_diagnostic_text(raw: str, *, max_len: int = 300) -> str:
    if not isinstance(raw, str) or not raw:
        return ""
    cleaned = _ANSI_ESC_RE.sub("", raw)
    cleaned = _STDERR_SECRET_RE.sub("[redacted-secret]", cleaned)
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
        else:
            disp_num = raw_disp[1:].split(".", 1)[0]
            xsock = x11_dir / f"X{disp_num}"
            try:
                if xsock.is_symlink():
                    gui_rejections.append("Yerel X11 soketi symlink olamaz")
                else:
                    xst = xsock.lstat()
                    if stat.S_ISSOCK(xst.st_mode):
                        gui_vars["DISPLAY"] = raw_disp
                        x11_ready = True
                    else:
                        gui_rejections.append("Yerel X11 soketi doğrulanamadı")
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


def _check_shared_cli_session_available(*, active_job: bool = False, sandbox_dir=None):
    """Enforce active-job and shared CLI session lock/lease contract fail-closed before login launch."""
    if active_job:
        return False, "blocked_active_job", (
            "Aktif bir AnkaRe görevi çalışırken resmi agy oturum/hesap geçişi başlatılamaz. "
            "Önce görevi durdurun veya duraklatın."
        )
    try:
        from rea_antigravity_adapter import is_cli_session_lease_active
        if is_cli_session_lease_active():
            return False, "blocked_active_session_lease", (
                "Aktif bir Antigravity CLI çıkarım kirası (lease) yürütülüyor; "
                "ortak küresel agy oturumu şu anda değiştirilemez (fail-closed)."
            )
    except Exception as exc:
        return False, "blocked_unsafe_lock", (
            f"Antigravity CLI oturum kirası doğrulanamadı (fail-closed): {_sanitize_diagnostic_text(str(exc), max_len=160)}"
        )

    if sandbox_dir is None:
        from ankare_antigravity_mcp_bridge_v5 import SANDBOX as _V5_SANDBOX
        sb = Path(_V5_SANDBOX)
    else:
        sb = Path(sandbox_dir)

    if sb.is_symlink():
        return False, "blocked_unsafe_lock", (
            "Antigravity oturum kilit dizini symlink olamaz (fail-closed)."
        )
    lock_path = sb / "cli_session.lock"
    if lock_path.is_symlink():
        return False, "blocked_unsafe_lock", (
            "Antigravity ortak oturum kilit dosyası symlink olamaz (fail-closed)."
        )
    if not lock_path.exists():
        return True, "ok", None

    try:
        fd = os.open(str(lock_path), os.O_RDWR | os.O_NOFOLLOW)
    except OSError as exc:
        return False, "blocked_unsafe_lock", (
            f"Antigravity ortak oturum kilidi doğrulanamadı (fail-closed): {exc}"
        )
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False, "blocked_session_lock_busy", (
                "Başka bir AnkaRe süreci ortak Antigravity CLI oturum kilidini (cli_session.lock) tutuyor; "
                "aktif çıkarım bitmeden oturum geçişi başlatılamaz (fail-closed)."
            )
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
    finally:
        os.close(fd)
    return True, "ok", None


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
            "4. AnkaRe'ye dönüp 'Aktif CLI oturumunu doğrula (0 çağrı)' düğmesine tıklayın. Doğrulama geçmeden seçim başarılı sayılmaz.",
        ],
        "limitation_note": (
            "Resmi agy CLI (v1.5.16) çoklu-hesap profili veya otomatik hesap değiştirme API'si sunmaz; "
            "makine genelinde tek bir küresel keyring oturumu kullanır. AnkaRe hiçbir token/oturum dosyasını "
            "kopyalamaz, taşımaz veya T3 deposuyla paylaşmaz."
        ),
    }


def _find_terminal_command(child_exec_argv: list, *, workdir: Path, environ=None):
    """Locate a validated desktop terminal emulator and construct a shell-free argv list."""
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
        if resolved_name == "konsole":
            argv = [valid_term, "--separate", "--workdir", wd_str, "-e", *child_exec_argv]
        elif resolved_name == "gnome-terminal":
            argv = [valid_term, "--wait", f"--working-directory={wd_str}", "--", *child_exec_argv]
        elif resolved_name == "xfce4-terminal":
            argv = [valid_term, "--disable-server", f"--working-directory={wd_str}", "-x", *child_exec_argv]
        elif resolved_name == "alacritty":
            argv = [valid_term, "--working-directory", wd_str, "-e", *child_exec_argv]
        elif resolved_name == "kitty":
            argv = [valid_term, "--directory", wd_str, "--", *child_exec_argv]
        else:
            argv = [valid_term, "-e", *child_exec_argv]
        return resolved_name, valid_term, argv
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
    _x11_socket_dir=None,
) -> dict:
    """Launch official interactive `agy` CLI in an isolated temp workdir & sanitized environment.

    Security & honesty invariants:
    - Enforces active-job & shared CLI session lock/lease (`cli_session.lock`) fail-closed.
    - Preserves only validated local graphical variables (WAYLAND_DISPLAY, DISPLAY, XAUTHORITY,
      XDG_SESSION_TYPE) on the OUTER desktop terminal emulator process, while launching inner
      `agy --mode plan` via `/usr/bin/env -i` with ONLY sanitized allowlisted CLI env.
    - Uses shell-free argv, validated terminal & CLI binaries, and a fresh empty 0700 temp
      working directory outside $HOME (avoids home-wide trust prompts).
    - Observes rapid startup exit/failure honestly; NEVER reports window visibility as verified
      (`window_verified=False`, `launch_state='launched_unverified'`) and NEVER assumes account
      change (`verified=False`, `requires_reprobe=True`).
    """
    plan = official_cli_switch_plan(agy_path)

    # 1. Enforce active job and shared session lock/lease contract before doing anything.
    sess_ok, sess_state, sess_reason = _check_shared_cli_session_available(
        active_job=active_job,
        sandbox_dir=sandbox_dir,
    )
    if not sess_ok:
        return {
            "launched": False,
            "launch_state": sess_state,
            "window_verified": False,
            "verified": False,
            "requires_reprobe": True,
            "reason": sess_reason,
            "plan": plan,
        }

    # 2. Validate CLI executable path (strict unless custom test launcher is supplied).
    raw_cli = Path(agy_path) if agy_path is not None else (Path.home() / ".gemini" / "bin" / "agy")
    valid_cli, cli_err = _validate_executable_path(raw_cli, label="Resmi agy CLI", forbid_equals=True)
    if valid_cli is None and launcher is None:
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

    # 6. Locate validated `env` binary for strict inner CLI environment isolation.
    env_bin = _find_env_binary(environ)
    if env_bin is None:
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

    # 7. Create separate empty 0700 temp working directory outside $HOME.
    try:
        workdir = _create_isolated_login_workdir(base_dir=workdir_base)
    except (OSError, ValueError) as exc:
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

    def _cleanup_workdir():
        try:
            shutil.rmtree(workdir, ignore_errors=True)
        except OSError:
            pass

    child_env_args = [f"{k}={v}" for k, v in sorted(child_cli_env.items())]
    child_exec_argv = [env_bin, "-i", "--", *child_env_args, valid_cli, "--mode", "plan"]

    found_term = _find_terminal_command(child_exec_argv, workdir=workdir, environ=environ)
    if found_term is None:
        _cleanup_workdir()
        return {
            "launched": False,
            "launch_state": "terminal_not_found",
            "window_verified": False,
            "verified": False,
            "requires_reprobe": True,
            "env_isolation": iso_meta,
            "reason": (
                "Doğrulanmış masaüstü terminal öykünücüsü bulunamadı. "
                f"Yerel terminalinizde boş geçici bir dizinde `{valid_cli} --mode plan` komutunu "
                "manuel çalıştırıp `/logout` + giriş yaptıktan sonra yeniden doğrulayın."
            ),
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
            start_new_session=True,
        )
    except OSError as exc:
        if stderr_tmp is not None:
            try:
                stderr_tmp.close()
            except OSError:
                pass
        _cleanup_workdir()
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

    # 9. Observe early startup exit/failure honestly before returning.
    deadline = time.monotonic() + probe_window
    rc = proc.poll()
    while rc is None and time.monotonic() < deadline:
        time.sleep(min(0.05, max(0.01, deadline - time.monotonic())))
        rc = proc.poll()

    stderr_snippet = ""
    try:
        stderr_tmp.seek(0)
        raw_err = stderr_tmp.read(4096).decode("utf-8", "replace")
        stderr_snippet = _sanitize_diagnostic_text(raw_err, max_len=260)
    except OSError:
        stderr_snippet = ""
    finally:
        try:
            stderr_tmp.close()
        except OSError:
            pass

    if rc is not None:
        try:
            proc.wait(timeout=0.5)
        except (OSError, subprocess.SubprocessError):
            pass
        _cleanup_workdir()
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

    # Reap detached terminal child asynchronously once it eventually exits (prevents zombies
    # and removes the temporary working directory if it remained empty).
    def _reap_and_cleanup():
        try:
            proc.wait()
        except OSError:
            pass
        try:
            workdir.rmdir()
        except OSError:
            pass

    threading.Thread(target=_reap_and_cleanup, name="ankare-agy-term-reaper", daemon=True).start()

    return {
        "launched": True,
        "launch_state": "launched_unverified",
        "window_verified": False,
        "pid": proc.pid,
        "terminal": term_name,
        "terminal_path": term_path,
        "workdir": str(workdir),
        "verified": False,
        "requires_reprobe": True,
        "env_isolation": iso_meta,
        "reason": (
            f"Resmi agy terminali ({term_name}) izole boş çalışma dizininde başlatıldı, pencere görünürlüğü "
            "doğrulanmadı (başlatıldı, doğrulanmadı). Gerçek oturum değişimi asla varsayılmaz; "
            "işlem bitince 'Aktif CLI oturumunu doğrula (0 çağrı)' ile yeniden doğrulayın."
        ),
        "plan": plan,
    }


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
