#!/usr/bin/env python3
"""AnkaRe MCP stdio -> official Antigravity CLI bridge (v5, account-verified).

Security & governance invariants:
- Preserves pinned v4 bridge untouched as a separate version; v5 adds fresh,
  invocation-scoped account attribution and pre/post-dispatch account gating.
- Uses ONLY the installed official Antigravity CLI (~/.gemini/bin/agy).
- NEVER extracts OAuth tokens, browser cookies, T3 Code sessions, keyring items,
  or private session files.
- Runs `agy` in a sanitized allowlist-only subprocess environment that strips
  inherited SSH_* variables and T3_*/ANTIGRAVITY_*/AGY_*/GEMINI_*/OPENAI_*/
  ANTHROPIC_*/CODEX_* variables so AnkaRe is strictly isolated from T3 Code and
  foreign providers.
- Passes a fresh private per-invocation `--log-file` to `agy` and extracts ONLY
  safe account attribution metadata (canonical SHA-256 + masked email + auth
  method/source) from THAT exact invocation's log, then unlinks the temp file.
  NEVER reads stale global cli.log files and NEVER emits raw email PII over stdio.
- Enforces an exclusive cross-process CLI session lease lock (`cli_session.lock`)
  because official `agy` CLI uses one global keyring session without multi-account
  isolation.
- `antigravity_complete` REQUIRES `expected_account_sha256` (fail-closed) and
  verifies exact match BEFORE launching inference AND AGAIN from the completion
  subprocess's own `--log-file` AFTER exit (TOCTOU detection, fail-closed).
- Honest boundary: reports `account_identity_attestation="cli_invocation_log_observed"`,
  `account_cryptographically_attested=False`, `atomic_cli_account_binding=False`,
  `cli_multi_account_api_supported=False`, and `actual_model_verified=False`.
"""
import contextlib
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
import uuid

AGY = Path.home() / ".gemini/bin/agy"
SANDBOX = Path.home() / ".cache" / "ankare-antigravity-sandbox"
VERSION = "0.5.0"
MAX_INPUT = 30000
MAX_RESPONSE = 30000

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{0,119}$")
_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
_EMAIL_RE = re.compile(
    r"^[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_EFFORT_SUFFIXES = ("-xhigh", "-high", "-medium", "-low", "-max")
_SAFE_ENV_KEYS = frozenset((
    "HOME", "USER", "LOGNAME", "LANG", "TZ", "TMPDIR", "TERM",
    "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS",
    "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE",
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
    "http_proxy", "https_proxy", "no_proxy",
))
_SSH_ENV_KEYS = frozenset(("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY", "SSH_AUTH_SOCK"))
_FOREIGN_KEY_VARS = frozenset(("GEMINI_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY"))

# Strict regexes for official agy CLI auth attribution log lines only.
_APPLY_AUTH_RE = re.compile(
    r"applyAuthResult:\s*email=([^\s,;]+)(?:,\s*authMethod=([^\s,;]*))?(?:,\s*quotaProject=([^\s,;]*))?"
)
_OAUTH_SUCCESS_RE = re.compile(
    r"OAuth:\s*authenticated successfully as\s+([^\s,;]+)"
)
_CHAINED_AUTH_RE = re.compile(
    r"ChainedAuth:\s*authenticated via\s+([^\s(]+)(?:\s*\(effective:\s*([^)\s]+)\))?"
)


def sanitized_cli_env(environ=None):
    """Build an allowlisted subprocess environment isolated from SSH & T3/ACP sessions."""
    src = os.environ if environ is None else environ
    clean = {}
    for k, v in src.items():
        if k in _SAFE_ENV_KEYS or k.startswith("LC_"):
            clean[k] = v
    home = clean.get("HOME") or str(Path.home())
    clean["HOME"] = home
    agy_bin = str(AGY.parent)
    raw_path = src.get("PATH") or "/usr/local/bin:/usr/bin:/bin"
    path_parts = [
        p for p in raw_path.split(os.pathsep)
        if p and not p.startswith("/tmp/.mount_")
    ]
    if agy_bin not in path_parts:
        path_parts.insert(0, agy_bin)
    clean["PATH"] = os.pathsep.join(path_parts)
    meta = {
        "mode": "sanitized_allowlist",
        "stripped_ssh_env": any(k in src for k in _SSH_ENV_KEYS),
        "stripped_host_session_env": any(
            k in ("GEMINI_HOME", "APPDIR", "APPIMAGE")
            or k.startswith(("ANTIGRAVITY_", "AGY_", "T3_", "T3CODE_", "CODEX_"))
            for k in src
        ),
        "stripped_foreign_api_keys": any(k in src for k in _FOREIGN_KEY_VARS),
    }
    return clean, meta


def _mask_email(norm_email: str) -> str:
    local, domain = norm_email.split("@", 1)
    if len(local) <= 1:
        ml = "*"
    elif len(local) == 2:
        ml = local[0] + "*"
    else:
        ml = local[:2] + "***"
    return f"{ml}@{domain}"


def _normalize_email(raw: str):
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip().lower()
    if not cleaned or len(cleaned) > 254 or not _EMAIL_RE.fullmatch(cleaned):
        return None
    return cleaned


def parse_invocation_auth_log(log_text: str, *, invocation_id: str, observed_at_utc: str) -> dict:
    """Parse ONLY safe account identity metadata from a single fresh agy invocation log.

    Fail-closed on missing, malformed, or conflicting account lines.
    NEVER returns raw unmasked email.
    """
    base = {
        "account_status": "unverified_missing_auth_log",
        "account_verified": False,
        "account_sha256": None,
        "account_masked": None,
        "auth_method": None,
        "auth_source": None,
        "observed_account_count": 0,
        "account_identity_attestation": "unverified",
        "account_cryptographically_attested": False,
        "log_invocation_id": invocation_id,
        "observed_at_utc": observed_at_utc,
        "fresh_invocation_log": True,
    }
    if not isinstance(log_text, str) or not log_text.strip():
        return base

    valid_emails = set()
    invalid_seen = False
    auth_methods = set()
    auth_sources = set()

    for line in log_text.splitlines():
        m_apply = _APPLY_AUTH_RE.search(line)
        if m_apply:
            raw_email = m_apply.group(1)
            norm = _normalize_email(raw_email)
            if norm is None:
                invalid_seen = True
            else:
                valid_emails.add(norm)
            if m_apply.group(2):
                auth_methods.add(m_apply.group(2).strip()[:64])
        m_oauth = _OAUTH_SUCCESS_RE.search(line)
        if m_oauth:
            raw_email = m_oauth.group(1)
            norm = _normalize_email(raw_email)
            if norm is None:
                invalid_seen = True
            else:
                valid_emails.add(norm)
        m_chain = _CHAINED_AUTH_RE.search(line)
        if m_chain:
            eff = (m_chain.group(2) or m_chain.group(1) or "").strip()[:64]
            if eff:
                auth_sources.add(eff)

    if len(valid_emails) > 1 or (valid_emails and invalid_seen):
        base["account_status"] = "conflicting_identity"
        base["observed_account_count"] = len(valid_emails) + (1 if invalid_seen else 0)
        return base
    if invalid_seen and not valid_emails:
        base["account_status"] = "unverified_malformed_identity"
        return base
    if not valid_emails:
        return base

    sole_email = next(iter(valid_emails))
    sha = hashlib.sha256(sole_email.encode("utf-8")).hexdigest()
    masked = _mask_email(sole_email)
    base.update(
        account_status="verified",
        account_verified=True,
        account_sha256=sha,
        account_masked=masked,
        auth_method=(sorted(auth_methods)[0] if len(auth_methods) == 1 else ("multiple" if auth_methods else "unknown")),
        auth_source=(sorted(auth_sources)[0] if len(auth_sources) == 1 else ("multiple" if auth_sources else "unknown")),
        observed_account_count=1,
        account_identity_attestation="cli_invocation_log_observed",
        account_cryptographically_attested=False,
    )
    return base


def _read_private_log_file(log_path: Path, *, invocation_id: str, observed_at_utc: str) -> dict:
    """Safely read a freshly created invocation log (refusing symlinks and oversized files)."""
    try:
        if log_path.is_symlink() or not log_path.exists():
            info = parse_invocation_auth_log("", invocation_id=invocation_id, observed_at_utc=observed_at_utc)
            info["account_status"] = "unverified_log_unavailable"
            return info
        fd = os.open(str(log_path), os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size > 2 * 1024 * 1024:
                info = parse_invocation_auth_log("", invocation_id=invocation_id, observed_at_utc=observed_at_utc)
                info["account_status"] = "unverified_log_unavailable"
                return info
            text = fh.read()
        return parse_invocation_auth_log(text, invocation_id=invocation_id, observed_at_utc=observed_at_utc)
    except OSError:
        info = parse_invocation_auth_log("", invocation_id=invocation_id, observed_at_utc=observed_at_utc)
        info["account_status"] = "unverified_log_unavailable"
        return info


def _parse_model_metadata(slug, label):
    if slug.startswith("gemini-"):
        family = "gemini"
    elif slug.startswith("claude-"):
        family = "claude"
    elif slug.startswith("gpt-"):
        family = "gpt-oss"
    else:
        family = "other"
    effort = None
    for suf in _EFFORT_SUFFIXES:
        if slug.endswith(suf):
            effort = suf[1:]
            break
    return {
        "slug": slug,
        "label": label,
        "family": family,
        "catalog_effort": effort,
        "is_orchestrator": "orchestrator" in slug,
    }


def _parse_models_stdout(stdout):
    models = {}
    details = {}
    for raw_line in (stdout or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if "\t" in raw_line:
            slug, label = raw_line.split("\t", 1)
        else:
            parts = re.split(r"\s{2,}", line, maxsplit=1)
            if len(parts) != 2:
                continue
            slug, label = parts
        slug = slug.strip()
        label = label.strip()
        if (not _SLUG_RE.fullmatch(slug)
                or not slug.startswith(("gemini-", "claude-", "gpt-"))
                or not label or len(label) > 256 or not label.isprintable()):
            continue
        models[slug] = label
        details[slug] = _parse_model_metadata(slug, label)
    return models, details


class TerminalProviderRejection(RuntimeError):
    """Typed terminal provider rejection emitted strictly from official CLI exit or pre-dispatch gate."""

    def __init__(self, message, *, model, http_status, error_code, extra=None, schema="ankare.antigravity-terminal-error/1"):
        super().__init__(message)
        meta = dict(
            schema=schema,
            category="provider_rejected",
            http_status=int(http_status),
            error_code=str(error_code),
            terminal_event="error",
            source="official_cli_terminal_exit",
            requested_model=model,
        )
        if isinstance(extra, dict):
            for k, v in extra.items():
                if k not in meta:
                    meta[k] = v
        self.metadata = meta


class TerminalQuotaRejection(TerminalProviderRejection):
    """Proof of terminal 429 from the official CLI exit, not a socket failure."""

    def __init__(self, model):
        super().__init__(
            "Antigravity provider quota exhausted",
            model=model,
            http_status=429,
            error_code="resource_exhausted",
        )


class TerminalAccountRejection(TerminalProviderRejection):
    """Pre-dispatch fail-closed rejection on expected_account verification failure (0 inference sent)."""

    def __init__(self, message, *, model, error_code, expected_account_sha256=None,
                 observed_account_sha256=None, observed_account_masked=None, account_status=None):
        super().__init__(
            message,
            model=model,
            http_status=403,
            error_code=error_code,
            schema="ankare.antigravity-terminal-error/2",
            extra={
                "source": "pre_dispatch_account_gate",
                "pre_dispatch_blocked": True,
                "expected_account_sha256": expected_account_sha256,
                "observed_account_sha256": observed_account_sha256,
                "observed_account_masked": observed_account_masked,
                "account_status": account_status,
            },
        )
        self.metadata["source"] = "pre_dispatch_account_gate"


@contextlib.contextmanager
def cli_session_lease(*, expected_account_sha256=None, model=None, wait_timeout=0.0):
    """Exclusive cross-process lease around the global single-account `agy` CLI session."""
    SANDBOX.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(SANDBOX, 0o700)
    except OSError:
        pass
    lock_path = SANDBOX / "cli_session.lock"
    if lock_path.is_symlink():
        raise TerminalAccountRejection(
            "Antigravity CLI session lock symlink refused",
            model=model,
            error_code="cli_session_busy",
            expected_account_sha256=expected_account_sha256,
            account_status="lock_unsafe",
        )
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    acquired = False
    deadline = time.monotonic() + max(0.0, float(wait_timeout))
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    holder_acct = None
                    try:
                        os.lseek(fd, 0, os.SEEK_SET)
                        raw = os.read(fd, 1024).decode("utf-8", "replace")
                        holder = json.loads(raw) if raw.strip() else {}
                        if isinstance(holder, dict):
                            holder_acct = holder.get("account_sha256")
                    except Exception:
                        pass
                    if (expected_account_sha256 and holder_acct
                            and holder_acct != expected_account_sha256):
                        raise TerminalAccountRejection(
                            "Concurrent Antigravity dispatch for a different account blocked (single global CLI session)",
                            model=model,
                            error_code="concurrent_different_account_blocked",
                            expected_account_sha256=expected_account_sha256,
                            observed_account_sha256=holder_acct,
                            account_status="concurrent_different_account_blocked",
                        )
                    raise TerminalAccountRejection(
                        "Antigravity global CLI session is busy with another active dispatch",
                        model=model,
                        error_code="cli_session_busy",
                        expected_account_sha256=expected_account_sha256,
                        observed_account_sha256=holder_acct,
                        account_status="cli_session_busy",
                    )
                time.sleep(0.05)
        try:
            os.ftruncate(fd, 0)
            os.lseek(fd, 0, os.SEEK_SET)
            os.write(
                fd,
                json.dumps({
                    "pid": os.getpid(),
                    "account_sha256": expected_account_sha256,
                    "acquired_utc": datetime.now(timezone.utc).isoformat(),
                }, separators=(",", ":")).encode("utf-8"),
            )
            os.fsync(fd)
        except OSError:
            pass
        yield
    finally:
        if acquired:
            try:
                os.ftruncate(fd, 0)
            except OSError:
                pass
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(fd)


def _confirmed_quota_rejection(process):
    if process.returncode == 0:
        return False
    diagnostic = ((process.stderr or "") + "\n" + (process.stdout or ""))[:12000]
    return bool(
        re.search(r"\b429\b", diagnostic)
        and re.search(r"\bRESOURCE_EXHAUSTED\b", diagnostic, re.I)
        and re.search(r"\b(?:quota|limit)\b", diagnostic, re.I)
    )


def _confirmed_auth_rejection(process):
    if process.returncode == 0:
        return None
    diagnostic = ((process.stderr or "") + "\n" + (process.stdout or ""))[:12000]
    if re.search(r"please sign in|not signed in|sign in to view|login required|authentication required", diagnostic, re.I):
        return (401, "unauthorized")
    if re.search(r"\b401\b", diagnostic) and re.search(r"\b(?:UNAUTHENTICATED|unauthorized|invalid_grant|invalid_token)\b", diagnostic, re.I):
        return (401, "unauthorized")
    if re.search(r"\b403\b", diagnostic) and re.search(r"\b(?:PERMISSION_DENIED|forbidden|not authorized)\b", diagnostic, re.I):
        return (403, "permission_denied")
    return None


def _confirmed_not_found_rejection(process):
    if process.returncode == 0:
        return None
    diagnostic = ((process.stderr or "") + "\n" + (process.stdout or ""))[:12000]
    if (re.search(r"\b404\b", diagnostic) and re.search(r"\b(?:NOT_FOUND|not found)\b", diagnostic, re.I)) or re.search(
        r"\b(?:model not found|unknown model|invalid model)\b", diagnostic, re.I
    ):
        return (404, "model_not_found")
    return None


def cli_version():
    """Query official `agy --version` in sanitized env (non-billable, local only)."""
    if not (AGY.is_file() and os.access(AGY, os.X_OK)):
        return None
    env, _ = sanitized_cli_env()
    try:
        r = subprocess.run(
            [str(AGY), "--version"],
            cwd=SANDBOX,
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    for line in (r.stdout or "").splitlines():
        val = line.strip()
        if val and len(val) <= 64 and val.isprintable():
            return val
    return None


def catalog_detailed_fresh():
    """Run a FRESH, uncached, invocation-scoped `agy --log-file <tmp> models` query.

    Never uses cached catalog or global cli.log. Returns (models, details, ver, auth_info, iso_meta).
    """
    SANDBOX.mkdir(parents=True, exist_ok=True)
    env, iso_meta = sanitized_cli_env()
    invocation_id = uuid.uuid4().hex
    with tempfile.TemporaryDirectory(prefix="ankare-agy-log-") as tmp_dir:
        os.chmod(tmp_dir, 0o700)
        log_path = Path(tmp_dir) / f"agy-models-{invocation_id}.log"
        r = subprocess.run(
            [str(AGY), "--log-file", str(log_path), "models"],
            cwd=SANDBOX,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        observed_utc = datetime.now(timezone.utc).isoformat()
        auth_info = _read_private_log_file(log_path, invocation_id=invocation_id, observed_at_utc=observed_utc)
    if r.returncode:
        auth = _confirmed_auth_rejection(r)
        if auth is not None:
            raise TerminalProviderRejection(
                "Antigravity CLI sign-in required; launch ~/.gemini/bin/agy interactively to sign in",
                model=None,
                http_status=auth[0],
                error_code=auth[1],
            )
        if _confirmed_quota_rejection(r):
            raise TerminalQuotaRejection(None)
        raise RuntimeError("Antigravity model catalogue unavailable")
    models, details = _parse_models_stdout(r.stdout)
    if not models:
        raise RuntimeError("Antigravity returned an empty model catalogue")
    ver = cli_version()
    return models, details, ver, auth_info, iso_meta


def health(args=None):
    """Read-only official CLI version, env-isolation, catalogue & fresh account check (0 billable calls)."""
    args = args or {}
    expected_sha = args.get("expected_account_sha256")
    if expected_sha is not None:
        if not isinstance(expected_sha, str) or not _SHA256_RE.fullmatch(expected_sha):
            raise ValueError("expected_account_sha256 must be a 64-char lowercase hex SHA-256")
    _, iso_meta = sanitized_cli_env()
    cli_ok = bool(AGY.is_file() and os.access(AGY, os.X_OK))
    base = {
        "schema": "ankare.antigravity-health/2",
        "bridge_version": VERSION,
        "cli_path": str(AGY),
        "cli_present": cli_ok,
        "cli_version": None,
        "env_isolation": iso_meta,
        "authenticated": False,
        "status": "cli_missing",
        "models_count": 0,
        "gemini_models_count": 0,
        "claude_models_count": 0,
        "gpt_models_count": 0,
        "orchestrator_models_count": 0,
        "models": {},
        "model_details": {},
        "account_status": "unprobed",
        "account_verified": False,
        "account_sha256": None,
        "account_masked": None,
        "auth_method": None,
        "auth_source": None,
        "observed_account_count": 0,
        "account_identity_attestation": "unverified",
        "account_cryptographically_attested": False,
        "expected_account_sha256": expected_sha,
        "account_match": None,
        "observed_at_utc": datetime.now(timezone.utc).isoformat(),
        "log_invocation_id": None,
        "cli_multi_account_api_supported": False,
        "cli_session_scope": "single_global_keyring_session",
        "atomic_cli_account_binding": False,
        "actual_model_verified": False,
        "billable_calls_made": 0,
        "diagnostic": "",
    }
    if not cli_ok:
        base["diagnostic"] = "Official Antigravity CLI (~/.gemini/bin/agy) is missing or not executable."
        return base
    ver = cli_version()
    base["cli_version"] = ver
    try:
        models, details, _, auth_info, iso_meta = catalog_detailed_fresh()
    except TerminalProviderRejection as exc:
        code = exc.metadata.get("error_code")
        if code in ("unauthorized", "permission_denied"):
            base["status"] = "auth_required"
            base["account_status"] = "auth_required"
            base["diagnostic"] = (
                "Antigravity CLI requires standalone sign-in (run ~/.gemini/bin/agy in a local terminal). "
                "T3 Code session is never scraped."
            )
        elif code == "resource_exhausted":
            base["status"] = "quota_exhausted"
            base["account_status"] = "quota_exhausted"
            base["diagnostic"] = "Antigravity CLI reported HTTP 429 RESOURCE_EXHAUSTED."
        else:
            base["status"] = "cli_error"
            base["account_status"] = "cli_error"
            base["diagnostic"] = str(exc)[:240]
        return base
    except subprocess.TimeoutExpired:
        base["status"] = "timeout"
        base["account_status"] = "timeout"
        base["diagnostic"] = "Antigravity CLI catalogue check timed out (no automatic retry)."
        return base
    except Exception as exc:
        base["status"] = "cli_error"
        base["account_status"] = "cli_error"
        base["diagnostic"] = str(exc)[:240]
        return base

    gemini_n = sum(1 for d in details.values() if d["family"] == "gemini" and not d["is_orchestrator"])
    claude_n = sum(1 for d in details.values() if d["family"] == "claude")
    gpt_n = sum(1 for d in details.values() if d["family"] == "gpt-oss")
    orch_n = sum(1 for d in details.values() if d["is_orchestrator"])

    acct_verified = bool(auth_info.get("account_verified"))
    acct_status = auth_info.get("account_status") or "unverified_missing_auth_log"
    obs_sha = auth_info.get("account_sha256")
    obs_masked = auth_info.get("account_masked")

    if not acct_verified or not obs_sha:
        eff_status = "account_conflicting" if acct_status == "conflicting_identity" else "account_unverified"
        acct_match = False if expected_sha is not None else None
        diag = (
            f"Official agy CLI {ver or 'unknown'} returned catalogue ({len(models)} models) "
            f"but active CLI account identity could not be verified ({acct_status}); fail-closed (authenticated=true alone is insufficient)."
        )
    elif expected_sha is not None and obs_sha != expected_sha:
        eff_status = "account_mismatch"
        acct_match = False
        diag = (
            f"Account mismatch (fail-closed): active agy CLI account {obs_masked} (#{obs_sha[:10]}) "
            f"does not match expected_account (#{expected_sha[:10]}). Switch account interactively in agy and re-probe."
        )
    else:
        eff_status = "ready"
        acct_match = True if expected_sha is not None else None
        diag = (
            f"Official agy CLI {ver or 'unknown'} verified via invocation log as {obs_masked} (#{obs_sha[:10]}): "
            f"{len(models)} models ({gemini_n} Gemini, {claude_n} Claude, {gpt_n} GPT-OSS, {orch_n} Orchestrator). "
            "Account attestation: cli_invocation_log_observed (non-cryptographic); actual_model_verified=False."
        )

    base.update(
        env_isolation=iso_meta,
        authenticated=True,
        status=eff_status,
        models_count=len(models),
        gemini_models_count=gemini_n,
        claude_models_count=claude_n,
        gpt_models_count=gpt_n,
        orchestrator_models_count=orch_n,
        models=models,
        model_details=details,
        account_status=acct_status,
        account_verified=acct_verified,
        account_sha256=obs_sha,
        account_masked=obs_masked,
        auth_method=auth_info.get("auth_method"),
        auth_source=auth_info.get("auth_source"),
        observed_account_count=auth_info.get("observed_account_count", 0),
        account_identity_attestation=auth_info.get("account_identity_attestation", "unverified"),
        account_cryptographically_attested=False,
        expected_account_sha256=expected_sha,
        account_match=acct_match,
        observed_at_utc=auth_info.get("observed_at_utc"),
        log_invocation_id=auth_info.get("log_invocation_id"),
        diagnostic=diag,
    )
    return base


def completion(args):
    model = args.get("model")
    role = args.get("role")
    body = args.get("input")
    schema = args.get("schema")
    expected_sha = args.get("expected_account_sha256")
    if not all(isinstance(x, str) and x.strip() for x in (model, role, body)):
        raise ValueError("model, role and input must be nonempty strings")
    if len(body) > MAX_INPUT or len(role) > 120 or len(model) > 120:
        raise ValueError("Input or identifier exceeds size limit")
    if not isinstance(expected_sha, str) or not _SHA256_RE.fullmatch(expected_sha):
        raise TerminalAccountRejection(
            "Antigravity v5 completion requires explicit expected_account_sha256 (fail-closed)",
            model=model,
            error_code="expected_account_required",
            expected_account_sha256=None,
            account_status="expected_account_missing",
        )
    if schema is not None:
        if not isinstance(schema, dict) or len(json.dumps(schema)) > 16000:
            raise ValueError("Invalid or oversized response schema")

    # Hold exclusive cross-process CLI session lease across [fresh pre-check -> completion -> post-check].
    with cli_session_lease(expected_account_sha256=expected_sha, model=model, wait_timeout=0.0):
        try:
            models, _, ver, pre_auth, iso_meta = catalog_detailed_fresh()
        except TerminalProviderRejection as exc:
            raise TerminalProviderRejection(
                str(exc),
                model=model,
                http_status=exc.metadata["http_status"],
                error_code=exc.metadata["error_code"],
            ) from exc
        if not pre_auth.get("account_verified") or not pre_auth.get("account_sha256"):
            err_code = (
                "account_conflicting"
                if pre_auth.get("account_status") == "conflicting_identity"
                else "account_unverified"
            )
            raise TerminalAccountRejection(
                f"Pre-dispatch fail-closed: active agy CLI account could not be verified ({pre_auth.get('account_status')})",
                model=model,
                error_code=err_code,
                expected_account_sha256=expected_sha,
                observed_account_sha256=None,
                observed_account_masked=None,
                account_status=pre_auth.get("account_status"),
            )
        if pre_auth["account_sha256"] != expected_sha:
            raise TerminalAccountRejection(
                f"Pre-dispatch fail-closed: active agy CLI account {pre_auth['account_masked']} "
                f"(#{pre_auth['account_sha256'][:10]}) != expected_account (#{expected_sha[:10]})",
                model=model,
                error_code="account_mismatch",
                expected_account_sha256=expected_sha,
                observed_account_sha256=pre_auth["account_sha256"],
                observed_account_masked=pre_auth["account_masked"],
                account_status="account_mismatch",
            )
        if model not in models:
            raise TerminalProviderRejection(
                "Requested model is absent from live Antigravity catalogue",
                model=model,
                http_status=404,
                error_code="model_not_found",
            )

        prompt = (
            "You are responding to a single AnkaRe analysis-role request.\n"
            "Role: " + role + "\n"
            "Return only the answer to this role request; do not edit files or execute tools.\n"
            "Request:\n" + body
        )
        env, iso_meta = sanitized_cli_env()
        comp_invocation_id = uuid.uuid4().hex
        with tempfile.TemporaryDirectory(prefix="ankare-agy-comp-") as tmp_dir:
            os.chmod(tmp_dir, 0o700)
            comp_log_path = Path(tmp_dir) / f"agy-complete-{comp_invocation_id}.log"
            cmd = [
                str(AGY),
                "--log-file", str(comp_log_path),
                "--model", model,
                "--mode", "plan",
                "--disable-slash-commands",
                "--output-format", "json",
                "--print-timeout", "180s",
                "--print=" + prompt,
            ]
            if schema is not None:
                cmd.insert(-1, "--json-schema=" + json.dumps(schema, ensure_ascii=False, separators=(",", ":")))
            try:
                p = subprocess.run(cmd, cwd=SANDBOX, env=env, capture_output=True, text=True, timeout=180)
            except subprocess.TimeoutExpired:
                raise RuntimeError("Antigravity completion timeout; outcome unresolved; do not retry blindly")
            post_utc = datetime.now(timezone.utc).isoformat()
            post_auth = _read_private_log_file(
                comp_log_path, invocation_id=comp_invocation_id, observed_at_utc=post_utc,
            )

        if p.returncode:
            if _confirmed_quota_rejection(p):
                raise TerminalQuotaRejection(model)
            auth = _confirmed_auth_rejection(p)
            if auth is not None:
                raise TerminalProviderRejection(
                    "Antigravity CLI authentication/permission rejected",
                    model=model,
                    http_status=auth[0],
                    error_code=auth[1],
                )
            nf = _confirmed_not_found_rejection(p)
            if nf is not None:
                raise TerminalProviderRejection(
                    "Antigravity model not found",
                    model=model,
                    http_status=nf[0],
                    error_code=nf[1],
                )
            raise RuntimeError("Antigravity CLI failed (exit %s); no automatic retry" % p.returncode)

        # Post-dispatch TOCTOU & identity audit on THIS completion's own invocation log.
        if not post_auth.get("account_verified") or not post_auth.get("account_sha256"):
            raise RuntimeError(
                f"Antigravity post-dispatch account identity unverified ({post_auth.get('account_status')}); "
                "response rejected, outcome unresolved"
            )
        if post_auth["account_sha256"] != expected_sha:
            raise RuntimeError(
                f"Antigravity active CLI account changed during dispatch (TOCTOU mismatch: "
                f"observed #{post_auth['account_sha256'][:10]} != expected #{expected_sha[:10]}); "
                "response rejected, outcome unresolved"
            )

        try:
            obj = json.loads(p.stdout)
        except (ValueError, TypeError):
            raise RuntimeError("Antigravity did not return valid CLI JSON")
        if obj.get("status") != "SUCCESS" or not isinstance(obj.get("response"), str):
            raise RuntimeError("Antigravity returned non-success status; no automatic retry")
        if schema is not None and not isinstance(obj.get("structured_output"), (dict, list)):
            raise RuntimeError("Structured output absent in CLI result")

        return {
            "requested_model": model,
            "attested_model": None,
            "role": role,
            "response": obj["response"][:MAX_RESPONSE],
            "structured_output": obj.get("structured_output") if schema is not None else None,
            "truncated": len(obj["response"]) > MAX_RESPONSE,
            "usage": obj.get("usage"),
            "duration_seconds": obj.get("duration_seconds"),
            "cli_version": ver,
            "env_isolation": iso_meta,
            "transport": "official_antigravity_cli",
            "model_identity_independently_verified": False,
            "agent_runtime": True,
            "expected_account_sha256": expected_sha,
            "pre_dispatch_account_sha256": pre_auth["account_sha256"],
            "observed_account_sha256": post_auth["account_sha256"],
            "observed_account_masked": post_auth["account_masked"],
            "account_verified": True,
            "account_identity_attestation": post_auth["account_identity_attestation"],
            "account_cryptographically_attested": False,
            "atomic_cli_account_binding": False,
            "cli_multi_account_api_supported": False,
            "post_dispatch_log_invocation_id": post_auth["log_invocation_id"],
        }


TOOLS = [
    {
        "name": "antigravity_health",
        "description": "Read-only official Antigravity CLI version, env isolation, catalogue & fresh invocation-scoped account check; zero inference.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "expected_account_sha256": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "antigravity_models",
        "description": "List models and fresh invocation-scoped active account metadata from authenticated Antigravity CLI; no inference.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "antigravity_complete",
        "description": "One role-scoped response through official Antigravity CLI with mandatory pre/post-dispatch expected_account verification. No retries, no API key.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "model": {"type": "string"},
                "role": {"type": "string"},
                "input": {"type": "string"},
                "schema": {"type": "object"},
                "expected_account_sha256": {"type": "string"},
            },
            "required": ["model", "role", "input", "expected_account_sha256"],
            "additionalProperties": False,
        },
    },
]


def emit(value):
    sys.stdout.write(json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def handle(req):
    method = req.get("method")
    if method == "initialize":
        return {
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "ankare-antigravity-bridge", "version": VERSION},
        }
    if method == "ping":
        return {}
    if method == "tools/list":
        return {"tools": TOOLS}
    if method == "tools/call":
        params = req.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            raise ValueError("Invalid arguments")
        if name == "antigravity_health":
            if set(args) - {"expected_account_sha256"}:
                raise ValueError("Unknown antigravity_health argument")
            result = health(args)
        elif name == "antigravity_models":
            if args:
                raise ValueError("antigravity_models takes no arguments")
            models, details, ver, auth_info, iso_meta = catalog_detailed_fresh()
            result = {
                "models": models,
                "model_details": details,
                "cli_version": ver,
                "env_isolation": iso_meta,
                "source": "agy models",
                "account_status": auth_info["account_status"],
                "account_verified": auth_info["account_verified"],
                "account_sha256": auth_info["account_sha256"],
                "account_masked": auth_info["account_masked"],
                "auth_method": auth_info["auth_method"],
                "auth_source": auth_info["auth_source"],
                "account_identity_attestation": auth_info["account_identity_attestation"],
                "account_cryptographically_attested": False,
                "observed_at_utc": auth_info["observed_at_utc"],
                "log_invocation_id": auth_info["log_invocation_id"],
                "cli_multi_account_api_supported": False,
                "atomic_cli_account_binding": False,
            }
        elif name == "antigravity_complete":
            if set(args) - {"model", "role", "input", "schema", "expected_account_sha256"}:
                raise ValueError("Unknown completion argument")
            result = completion(args)
        else:
            raise ValueError("Unknown MCP tool")
        return {
            "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}],
            "isError": False,
        }
    raise LookupError("Unknown MCP method")


def main():
    SANDBOX.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(SANDBOX, 0o700)
    except OSError:
        pass
    for line in sys.stdin:
        try:
            req = json.loads(line)
            if not isinstance(req, dict):
                continue
            if req.get("method", "").startswith("notifications/"):
                continue
            ident = req.get("id")
            if ident is None:
                continue
            try:
                result = handle(req)
                emit({"jsonrpc": "2.0", "id": ident, "result": result})
            except Exception as exc:
                # Error contents avoid raw prompts, raw emails, and CLI stderr.
                msg = (
                    json.dumps(exc.metadata, separators=(",", ":"))
                    if isinstance(exc, TerminalProviderRejection)
                    else str(exc)[:350]
                )
                if req.get("method") == "tools/call":
                    emit({
                        "jsonrpc": "2.0",
                        "id": ident,
                        "result": {"content": [{"type": "text", "text": msg}], "isError": True},
                    })
                else:
                    emit({
                        "jsonrpc": "2.0",
                        "id": ident,
                        "error": {"code": -32603, "message": msg},
                    })
        except Exception:
            continue


if __name__ == "__main__":
    main()
