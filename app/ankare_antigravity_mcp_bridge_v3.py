#!/usr/bin/env python3
"""Experimental AnkaRe MCP -> official Antigravity CLI bridge.
No OAuth token extraction, private endpoints, or API keys.
stdio JSON-RPC; one completion per request; no automatic retries.
"""
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import time

AGY = Path.home() / ".gemini/bin/agy"
SANDBOX = Path.home() / ".cache" / "ankare-antigravity-sandbox"
VERSION = "0.1.0"
MAX_INPUT = 30000
MAX_RESPONSE = 30000
_catalog = (0.0, {})


def catalog():
    global _catalog
    if time.monotonic() - _catalog[0] < 45 and _catalog[1]:
        return _catalog[1]
    r = subprocess.run([str(AGY), "models"], cwd=SANDBOX,
                       capture_output=True, text=True, timeout=30)
    if r.returncode:
        raise RuntimeError("Antigravity model catalogue unavailable")
    models = {}
    for line in r.stdout.splitlines():
        if "\t" in line:
            slug, label = line.split("\t", 1)
            if slug.startswith(("gemini-", "claude-", "gpt-")):
                models[slug] = label.strip()
    if not models:
        raise RuntimeError("Antigravity returned an empty model catalogue")
    _catalog = (time.monotonic(), models)
    return models



class TerminalQuotaRejection(RuntimeError):
    """Proof of terminal 429 from the official CLI exit, not a socket failure."""
    def __init__(self, model):
        super().__init__('Antigravity provider quota exhausted')
        self.metadata = dict(
            schema='ankare.antigravity-terminal-error/1',
            category='provider_rejected',
            http_status=429,
            error_code='resource_exhausted',
            terminal_event='error',
            source='official_cli_terminal_exit',
            requested_model=model,
        )


def _confirmed_quota_rejection(process):
    """A generic exit code, 'limit' or 429 alone is NOT definitive evidence."""
    if process.returncode == 0:
        return False
    diagnostic=((process.stderr or '')+'\n'+(process.stdout or ''))[:12000]
    return bool(re.search(r'\b429\b', diagnostic)
                and re.search(r'\bRESOURCE_EXHAUSTED\b', diagnostic, re.I)
                and re.search(r'\b(?:quota|limit)\b', diagnostic, re.I))

def completion(args):
    model = args.get("model")
    role = args.get("role")
    body = args.get("input")
    schema = args.get("schema")
    if not all(isinstance(x, str) and x.strip() for x in (model, role, body)):
        raise ValueError("model, role and input must be nonempty strings")
    if len(body) > MAX_INPUT or len(role) > 120 or len(model) > 120:
        raise ValueError("Input or identifier exceeds size limit")
    if model not in catalog():
        raise ValueError("Requested model is absent from live Antigravity catalogue")
    if schema is not None:
        if not isinstance(schema, dict) or len(json.dumps(schema)) > 16000:
            raise ValueError("Invalid or oversized response schema")
    prompt = ("You are responding to a single AnkaRe analysis-role request.\n"
              "Role: " + role + "\n"
              "Return only the answer to this role request; do not edit files or execute tools.\n"
              "Request:\n" + body)
    cmd = [str(AGY), "--model", model, "--mode", "plan",
           "--output-format", "json", "--print=" + prompt]
    if schema is not None:
        cmd.insert(-1, "--json-schema=" + json.dumps(schema, ensure_ascii=False, separators=(",", ":")))
    try:
        p = subprocess.run(cmd, cwd=SANDBOX, capture_output=True,
                           text=True, timeout=180)
    except subprocess.TimeoutExpired:
        # No automatic retry: the model request may already have been processed.
        raise RuntimeError("Antigravity completion timeout; outcome unresolved; do not retry blindly")
    if p.returncode:
        if _confirmed_quota_rejection(p):
            raise TerminalQuotaRejection(model)
        raise RuntimeError("Antigravity CLI failed (exit %s); no automatic retry" % p.returncode)
    try:
        obj = json.loads(p.stdout)
    except (ValueError, TypeError):
        raise RuntimeError("Antigravity did not return valid CLI JSON")
    if obj.get("status") != "SUCCESS" or not isinstance(obj.get("response"), str):
        raise RuntimeError("Antigravity returned non-success status; no automatic retry")
    if schema is not None and not isinstance(obj.get("structured_output"), (dict, list)):
        raise RuntimeError("Structured output absent in CLI result")
    return {"requested_model": model, "role": role,
            "response": obj["response"][:MAX_RESPONSE],
            "structured_output": obj.get("structured_output") if schema is not None else None,
            "truncated": len(obj["response"]) > MAX_RESPONSE,
            "usage": obj.get("usage"),
            "duration_seconds": obj.get("duration_seconds"),
            "transport": "official_antigravity_cli",
            "model_identity_independently_verified": False,
            "agent_runtime": True}


TOOLS = [
    {"name": "antigravity_models",
     "description": "List models from the authenticated Antigravity CLI; no inference.",
     "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "antigravity_complete",
     "description": "One role-scoped response through the official Antigravity CLI using the selected model. No retries, no API key.",
     "inputSchema": {"type": "object",
                     "properties": {
                         "model": {"type": "string"},
                         "role": {"type": "string"},
                         "input": {"type": "string"},
                         "schema": {"type": "object"}
                     },
                     "required": ["model", "role", "input"],
                     "additionalProperties": False}}
]


def emit(value):
    sys.stdout.write(json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def handle(req):
    method, ident = req.get("method"), req.get("id")
    if method == "initialize":
        return {"protocolVersion": "2025-06-18",
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "ankare-antigravity-bridge", "version": VERSION}}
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
        if name == "antigravity_models":
            result = {"models": catalog(), "source": "agy models"}
        elif name == "antigravity_complete":
            if set(args) - {"model", "role", "input", "schema"}:
                raise ValueError("Unknown completion argument")
            result = completion(args)
        else:
            raise ValueError("Unknown MCP tool")
        return {"content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}],
                "isError": False}
    raise LookupError("Unknown MCP method")


def main():
    SANDBOX.mkdir(exist_ok=True)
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
                msg = json.dumps(exc.metadata, separators=(",", ":")) if isinstance(
                    exc, TerminalQuotaRejection) else str(exc)[:350]
                if req.get("method") == "tools/call":
                    emit({"jsonrpc": "2.0", "id": ident,
                          "result": {"content": [{"type": "text", "text": msg}],
                                     "isError": True}})
                else:
                    emit({"jsonrpc": "2.0", "id": ident,
                          "error": {"code": -32603, "message": msg}})
        except Exception:
            # Invalid stdio JSON cannot compromise stdout framing.
            continue


if __name__ == "__main__":
    main()
