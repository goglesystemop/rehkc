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


def official_cli_switch_plan(agy_path=None) -> dict:
    """Honest disclosure of official agy CLI account-switching capabilities & required user actions."""
    cli = Path(agy_path) if agy_path is not None else (Path.home() / ".gemini" / "bin" / "agy")
    cli_present = bool(cli.is_file() and os.access(cli, os.X_OK))
    return {
        "schema": "ankare.antigravity-switch-plan/1",
        "cli_path": str(cli),
        "cli_present": cli_present,
        "multi_account_api_supported": False,
        "auto_switch_supported": False,
        "cli_session_scope": "single_global_keyring_session",
        "requires_interactive_user_action": True,
        "command_interactive": [str(cli)],
        "command_login_only": [str(cli), "acp", "--login"],
        "steps": [
            f"1. Yerel terminalde resmi `{cli}` oturumunu açın (AnkaRe ortamı T3/SSH değişkenlerinden izole eder).",
            "2. Mevcut farklı bir hesap açıksa `agy` içinde `/logout` komutunu çalıştırıp çıkış yapın.",
            "3. `agy` oturumunu yeniden başlatın (veya `agy acp --login` çalıştırın) ve seçtiğiniz Google hesabıyla tarayıcı OAuth girişini tamamlayın.",
            "4. AnkaRe'ye dönüp 'Aktif CLI oturumunu doğrula (0 çağrı)' düğmesine tıklayın. Doğrulama geçmeden seçim başarılı sayılmaz.",
        ],
        "limitation_note": (
            "Resmi agy CLI (v1.5.16) çoklu-hesap profili veya otomatik hesap değiştirme API'si sunmaz; "
            "makine genelinde tek bir küresel keyring oturumu kullanır. AnkaRe hiçbir token/oturum dosyasını "
            "kopyalamaz, taşımaz veya T3 deposuyla paylaşmaz."
        ),
    }


def _find_terminal_command(cli_path: str):
    """Locate an installed desktop terminal emulator to launch interactive official `agy`."""
    candidates = (
        ("konsole", ["-e", cli_path]),
        ("gnome-terminal", ["--", cli_path]),
        ("xfce4-terminal", ["-x", cli_path]),
        ("alacritty", ["-e", cli_path]),
        ("kitty", [cli_path]),
        ("xterm", ["-e", cli_path]),
        ("x-terminal-emulator", ["-e", cli_path]),
    )
    for exe, args in candidates:
        found = shutil.which(exe)
        if found:
            return [found, *args]
    return None


def launch_official_cli_login(agy_path=None, *, launcher=None, environ=None) -> dict:
    """Launch official interactive `agy` CLI in a sanitized environment for user-driven login/switch.

    NEVER claims login or account switching succeeded; always requires a subsequent fresh probe.
    """
    from ankare_antigravity_mcp_bridge_v5 import sanitized_cli_env

    plan = official_cli_switch_plan(agy_path)
    if not plan["cli_present"] and launcher is None:
        return {
            "launched": False,
            "verified": False,
            "requires_reprobe": True,
            "reason": f"Resmi agy CLI bulunamadı veya çalıştırılamıyor: {plan['cli_path']}",
            "plan": plan,
        }
    clean_env, iso_meta = sanitized_cli_env(environ)
    if launcher is not None:
        res = launcher(plan["command_interactive"], clean_env)
        launched = bool(res.get("launched", True)) if isinstance(res, dict) else bool(res)
        return {
            "launched": launched,
            "verified": False,
            "requires_reprobe": True,
            "env_isolation": iso_meta,
            "reason": (
                res.get("reason") if isinstance(res, dict) and res.get("reason")
                else (
                    "Resmi agy oturum akışı başlatıldı. Giriş/hesap geçişini tamamladıktan sonra "
                    "'Aktif CLI oturumunu doğrula (0 çağrı)' ile yeniden doğrulayın."
                    if launched else "Resmi agy oturum akışı başlatılamadı veya iptal edildi."
                )
            ),
            "plan": plan,
        }
    term_cmd = _find_terminal_command(plan["cli_path"])
    if term_cmd is None:
        return {
            "launched": False,
            "verified": False,
            "requires_reprobe": True,
            "env_isolation": iso_meta,
            "reason": (
                f"Masaüstü terminal öykünücüsü bulunamadı. Yerel terminalinizde `{plan['cli_path']}` "
                "komutunu manuel çalıştırıp `/logout` + giriş yaptıktan sonra yeniden doğrulayın."
            ),
            "plan": plan,
        }
    try:
        proc = subprocess.Popen(
            term_cmd,
            env=clean_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError as exc:
        return {
            "launched": False,
            "verified": False,
            "requires_reprobe": True,
            "env_isolation": iso_meta,
            "reason": f"Resmi agy terminali açılamadı: {exc}",
            "plan": plan,
        }
    return {
        "launched": True,
        "pid": proc.pid,
        "verified": False,
        "requires_reprobe": True,
        "env_isolation": iso_meta,
        "reason": (
            "Resmi agy terminali izole ortamda açıldı. Oturum değişimi henüz doğrulanmadı; "
            "işlem bitince 'Aktif CLI oturumunu doğrula (0 çağrı)' ile doğrulayın."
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
