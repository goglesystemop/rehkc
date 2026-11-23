#!/usr/bin/env python3
"""AnkaRe MCP stdio -> official Antigravity CLI bridge (v4).

Security & governance invariants:
- Uses ONLY the installed official Antigravity CLI (~/.gemini/bin/agy).
- NEVER extracts OAuth tokens, browser cookies, T3 Code sessions, or private files.
- Runs `agy` in a sanitized allowlist-only subprocess environment that strips
  inherited SSH_* variables (which otherwise break local desktop keyring lookup)
  and strips T3_*/ANTIGRAVITY_*/AGY_*/GEMINI_*/OPENAI_*/ANTHROPIC_*/CODEX_*
  variables so AnkaRe is strictly isolated from T3 Code and foreign providers.
- stdio JSON-RPC; one completion per request; zero automatic retries.
- Reports requested_model vs attested_model (None / unverified) honestly.
"""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

AGY = Path.home() / ".gemini/bin/agy"
SANDBOX = Path.home() / ".cache" / "ankare-antigravity-sandbox"
VERSION = "0.4.0"
MAX_INPUT = 30000
MAX_RESPONSE = 30000
_catalog = (0.0, {}, {}, None)

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{0,119}$")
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
    """Typed terminal provider rejection emitted strictly from official CLI exit."""
    def __init__(self, message, *, model, http_status, error_code):
        super().__init__(message)
        self.metadata = dict(
            schema="ankare.antigravity-terminal-error/1",
            category="provider_rejected",
            http_status=int(http_status),
            error_code=str(error_code),
            terminal_event="error",
            source="official_cli_terminal_exit",
            requested_model=model,
        )


class TerminalQuotaRejection(TerminalProviderRejection):
    """Proof of terminal 429 from the official CLI exit, not a socket failure."""
    def __init__(self, model):
        super().__init__(
            "Antigravity provider quota exhausted",
            model=model,
            http_status=429,
            error_code="resource_exhausted",
        )


def _confirmed_quota_rejection(process):
    """A generic exit code, 'limit' or 429 alone is NOT definitive evidence."""
    if process.returncode == 0:
        return False
    diagnostic = ((process.stderr or "") + "\n" + (process.stdout or ""))[:12000]
    return bool(
        re.search(r"\b429\b", diagnostic)
        and re.search(r"\bRESOURCE_EXHAUSTED\b", diagnostic, re.I)
        and re.search(r"\b(?:quota|limit)\b", diagnostic, re.I)
    )


def _confirmed_auth_rejection(process):
    """Detect definite CLI authentication or permission rejection (401/403)."""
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
    """Detect definite model-not-found terminal rejection (404)."""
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


def catalog_detailed():
    global _catalog
    if time.monotonic() - _catalog[0] < 45 and _catalog[1]:
        return _catalog[1], _catalog[2], _catalog[3]
    env, _ = sanitized_cli_env()
    r = subprocess.run(
        [str(AGY), "models"],
        cwd=SANDBOX,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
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
    _catalog = (time.monotonic(), models, details, ver)
    return models, details, ver


def catalog():
    models, _, _ = catalog_detailed()
    return models


def health():
    """Read-only official CLI version, env-isolation & catalogue check (0 billable calls)."""
    _, iso_meta = sanitized_cli_env()
    cli_ok = bool(AGY.is_file() and os.access(AGY, os.X_OK))
    base = {
        "schema": "ankare.antigravity-health/1",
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
        models, details, _ = catalog_detailed()
    except TerminalProviderRejection as exc:
        code = exc.metadata.get("error_code")
        if code in ("unauthorized", "permission_denied"):
            base["status"] = "auth_required"
            base["diagnostic"] = (
                "Antigravity CLI requires standalone sign-in (run ~/.gemini/bin/agy in a local terminal). "
                "T3 Code session is never scraped."
            )
        elif code == "resource_exhausted":
            base["status"] = "quota_exhausted"
            base["diagnostic"] = "Antigravity CLI reported HTTP 429 RESOURCE_EXHAUSTED."
        else:
            base["status"] = "cli_error"
            base["diagnostic"] = str(exc)[:240]
        return base
    except subprocess.TimeoutExpired:
        base["status"] = "timeout"
        base["diagnostic"] = "Antigravity CLI catalogue check timed out (no automatic retry)."
        return base
    except Exception as exc:
        base["status"] = "cli_error"
        base["diagnostic"] = str(exc)[:240]
        return base

    gemini_n = sum(1 for d in details.values() if d["family"] == "gemini" and not d["is_orchestrator"])
    claude_n = sum(1 for d in details.values() if d["family"] == "claude")
    gpt_n = sum(1 for d in details.values() if d["family"] == "gpt-oss")
    orch_n = sum(1 for d in details.values() if d["is_orchestrator"])
    base.update(
        authenticated=True,
        status="ready",
        models_count=len(models),
        gemini_models_count=gemini_n,
        claude_models_count=claude_n,
        gpt_models_count=gpt_n,
        orchestrator_models_count=orch_n,
        models=models,
        model_details=details,
        diagnostic=(
            f"Official agy CLI {ver or 'unknown'} authenticated in isolated env: "
            f"{len(models)} models ({gemini_n} Gemini, {claude_n} Claude, {gpt_n} GPT-OSS, {orch_n} Orchestrator). "
            "Model identity remains requested-only (actual_model_verified=False)."
        ),
    )
    return base


def completion(args):
    model = args.get("model")
    role = args.get("role")
    body = args.get("input")
    schema = args.get("schema")
    if not all(isinstance(x, str) and x.strip() for x in (model, role, body)):
        raise ValueError("model, role and input must be nonempty strings")
    if len(body) > MAX_INPUT or len(role) > 120 or len(model) > 120:
        raise ValueError("Input or identifier exceeds size limit")
    models = catalog()
    if model not in models:
        raise ValueError("Requested model is absent from live Antigravity catalogue")
    if schema is not None:
        if not isinstance(schema, dict) or len(json.dumps(schema)) > 16000:
            raise ValueError("Invalid or oversized response schema")
    prompt = (
        "You are responding to a single AnkaRe analysis-role request.\n"
        "Role: " + role + "\n"
        "Return only the answer to this role request; do not edit files or execute tools.\n"
        "Request:\n" + body
    )
    cmd = [
        str(AGY),
        "--model", model,
        "--mode", "plan",
        "--disable-slash-commands",
        "--output-format", "json",
        "--print-timeout", "180s",
        "--print=" + prompt,
    ]
    if schema is not None:
        cmd.insert(-1, "--json-schema=" + json.dumps(schema, ensure_ascii=False, separators=(",", ":")))
    env, iso_meta = sanitized_cli_env()
    try:
        p = subprocess.run(cmd, cwd=SANDBOX, env=env, capture_output=True, text=True, timeout=180)
    except subprocess.TimeoutExpired:
        # No automatic retry: the model request may already have been processed.
        raise RuntimeError("Antigravity completion timeout; outcome unresolved; do not retry blindly")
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
        "cli_version": _catalog[3],
        "env_isolation": iso_meta,
        "transport": "official_antigravity_cli",
        "model_identity_independently_verified": False,
        "agent_runtime": True,
    }


TOOLS = [
    {
        "name": "antigravity_health",
        "description": "Read-only official Antigravity CLI version, env isolation, auth & catalogue check; zero inference.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "antigravity_models",
        "description": "List models from the authenticated Antigravity CLI; no inference.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "antigravity_complete",
        "description": "One role-scoped response through the official Antigravity CLI using the selected model. No retries, no API key.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "model": {"type": "string"},
                "role": {"type": "string"},
                "input": {"type": "string"},
                "schema": {"type": "object"},
            },
            "required": ["model", "role", "input"],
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
            if args:
                raise ValueError("antigravity_health takes no arguments")
            result = health()
        elif name == "antigravity_models":
            if args:
                raise ValueError("antigravity_models takes no arguments")
            models, details, ver = catalog_detailed()
            _, iso_meta = sanitized_cli_env()
            result = {
                "models": models,
                "model_details": details,
                "cli_version": ver,
                "env_isolation": iso_meta,
                "source": "agy models",
            }
        elif name == "antigravity_complete":
            if set(args) - {"model", "role", "input", "schema"}:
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
                # Error contents avoid raw prompts and CLI stderr.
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
            # Invalid stdio JSON cannot compromise stdout framing.
            continue


if __name__ == "__main__":
    main()
