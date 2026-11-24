"""AnkaRe decision transport over MCP stdio → official Antigravity CLI.

Only uses an installed authenticated CLI; never extracts OAuth material or
speaks private endpoints. Remote transport outcomes are never auto-retried.
"""
from contextlib import contextmanager
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import threading
import time

from rea_inference import InferenceNotSent, InferenceUnresolved, ProviderRejected
from rea_model_adapter import validate, ModelOutputError
from rea_task_store import RecoveryRequired


MCP_TRANSPORT = "mcp-stdio:official-antigravity-cli"
LEGACY_BRIDGE = Path(__file__).with_name("ankare_antigravity_mcp_bridge.py")
LEGACY_BRIDGE_SHA256 = "1df4669ac7463bf789ecb29732dc0a5725e14393620d4087acf42c6158d76cbf"
PREVIOUS_BRIDGE = Path(__file__).with_name("ankare_antigravity_mcp_bridge_v2.py")
PREVIOUS_BRIDGE_SHA256 = "66a0ba705af723bd7f9a5590ff2f2a9a8dd3e75f2c0aef3a341af4d04b67f4e1"
V3_BRIDGE = Path(__file__).with_name("ankare_antigravity_mcp_bridge_v3.py")
V3_BRIDGE_SHA256 = "7ff0fdc53cae142505df957dce7a9e50da854b4886938cd61d82f1734d659ee7"
DEFAULT_BRIDGE = Path(__file__).with_name("ankare_antigravity_mcp_bridge_v4.py")
BRIDGE_SHA256 = "342192206417289416ad79dcb63f732af54b7a7c50b71006db8c0423f0c2d5be"
BRIDGE_VERSION = "v4"
MAX_INPUT_V1 = 12000
MAX_INPUT_V2 = 30000
DECISION_READY = "Antigravity MCP rol çağrısı kullanılabilir; CLI model kimliği bağımsız doğrulanmaz."


def bridge_digest(path):
    path = Path(path).resolve(strict=True)
    if not path.is_file():
        raise ValueError("Antigravity MCP bridge must be a file")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def trusted_bridge(path):
    path = Path(path).resolve(strict=True)
    known = {DEFAULT_BRIDGE.absolute(): BRIDGE_SHA256,
             V3_BRIDGE.absolute(): V3_BRIDGE_SHA256,
             PREVIOUS_BRIDGE.absolute(): PREVIOUS_BRIDGE_SHA256,
             LEGACY_BRIDGE.absolute(): LEGACY_BRIDGE_SHA256}
    if path not in known or bridge_digest(path) != known[path]:
        raise RecoveryRequired("Unreviewed Antigravity bridge refused")
    return path


def _is_typed_terminal_bridge(path):
    return Path(path).resolve() in (DEFAULT_BRIDGE.resolve(), V3_BRIDGE.resolve())


_ACTIVE_CHECK = threading.local()


@contextmanager
def _binding_check(check):
    previous = getattr(_ACTIVE_CHECK, "fn", None)
    _ACTIVE_CHECK.fn = check
    try:
        yield
    finally:
        _ACTIVE_CHECK.fn = previous


def _kill_process_group(process):
    try:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGKILL)
        else:
            process.kill()
    except (ProcessLookupError, OSError):
        pass


def _close_pipes(process):
    for pipe in (process.stdin, process.stdout, process.stderr):
        if pipe is not None and not getattr(pipe, "closed", True):
            try:
                pipe.close()
            except OSError:
                pass


def mcp_call(path, name, arguments=None, *, timeout=40, check=None):
    """Short-lived MCP client; two protocol messages, no unsolicited retries."""
    if name not in ("antigravity_health", "antigravity_models", "antigravity_complete"):
        raise ValueError("Unsupported AnkaRe MCP tool")
    path = trusted_bridge(path)
    eff_check = check if check is not None else getattr(_ACTIVE_CHECK, "fn", None)
    if callable(eff_check) and name != "antigravity_complete":
        eff_check()
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                    "clientInfo": {"name": "AnkaRe", "version": "0.1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
         "params": {"name": name, "arguments": arguments or {}}},
    ]
    data = "".join(json.dumps(msg, ensure_ascii=False, separators=(",", ":")) + "\n"
                   for msg in messages)
    try:
        process = subprocess.Popen([sys.executable, str(path)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True, start_new_session=os.name=='posix')
    except OSError as exc:
        # No bridge process started on a local launcher error.
        raise InferenceNotSent("Antigravity bridge could not be started") from exc
    done = threading.Event()
    interrupted = []
    watcher = None
    with process:
        if callable(eff_check):
            def _watch():
                while not done.wait(0.05):
                    try:
                        eff_check()
                    except Exception as stop_exc:
                        interrupted.append(stop_exc)
                        _kill_process_group(process)
                        if not done.wait(2.0):
                            _close_pipes(process)
                        return
            watcher = threading.Thread(target=_watch, name="ankare-mcp-cancel-watch", daemon=True)
            watcher.start()
        try:
            stdout, _ = process.communicate(data, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            done.set()
            if not interrupted:
                _kill_process_group(process)
            try:
                process.communicate(timeout=2)
            except (subprocess.TimeoutExpired, ValueError, OSError):
                # A detached descendant must not keep this caller waiting on
                # inherited pipes. The exact bridge process is still reaped.
                _close_pipes(process)
            if not interrupted:
                raise InferenceUnresolved("Antigravity MCP timeout; dispatch outcome unknown",
                                          {"transport": MCP_TRANSPORT, "mcp_tool": name}) from exc
            stdout = ""
        except (ValueError, OSError):
            if not interrupted:
                raise
            stdout = ""
        finally:
            done.set()
            if watcher is not None:
                watcher.join(timeout=0.5)
    if interrupted:
        stop_exc = interrupted[0]
        if name == "antigravity_complete":
            raise InferenceUnresolved(
                "Antigravity MCP interrupted after dispatch; outcome unknown",
                {
                    "transport": MCP_TRANSPORT,
                    "mcp_tool": name,
                    "interrupted_by": type(stop_exc).__name__,
                    "reason": str(stop_exc)[:200],
                },
            ) from stop_exc
        raise stop_exc
    if process.returncode:
        raise InferenceUnresolved("Antigravity MCP process failed after dispatch",
                                  {"transport": MCP_TRANSPORT, "mcp_tool": name})
    try:
        if len(stdout.encode()) > 256*1024:
            raise ValueError("Oversized MCP reply")
        first, answer = [json.loads(line) for line in stdout.splitlines() if line.strip()]
        if (first.get("jsonrpc") != "2.0" or answer.get("jsonrpc") != "2.0"
                or type(first.get("id")) is not int or first["id"]!=1
                or type(answer.get("id")) is not int or answer["id"]!=2
                or first["result"]["protocolVersion"]!="2025-06-18"
                or first["result"]["serverInfo"]["name"]!="ankare-antigravity-bridge"):
            raise ValueError("Bad MCP initialization")
        value = answer["result"]
        content = value["content"]
        if len(content)!=1 or content[0]["type"]!="text":
            raise ValueError("Invalid MCP tool result")
        raw_text = content[0]["text"]
    except (ValueError, TypeError, KeyError, IndexError, AttributeError) as exc:
        raise InferenceUnresolved("Malformed Antigravity MCP reply",
                                  {"transport": MCP_TRANSPORT, "mcp_tool": name}) from exc
    if value.get("isError"):
        # Only a pinned bridge's terminal provider-status envelope can authorize typed classification.
        # Plain strings, generic exit codes, timeouts and unrecognized errors remain unknown.
        try:
            terminal = json.loads(raw_text)
        except (TypeError, ValueError):
            terminal = None
        expected_keys = {
            "schema", "category", "http_status", "error_code",
            "terminal_event", "source", "requested_model",
        }
        if (_is_typed_terminal_bridge(path)
                and isinstance(terminal, dict)
                and set(terminal) == expected_keys
                and terminal.get("schema") == "ankare.antigravity-terminal-error/1"
                and terminal.get("category") == "provider_rejected"
                and terminal.get("terminal_event") == "error"
                and terminal.get("source") == "official_cli_terminal_exit"):
            req_model = (arguments or {}).get("model") if name == "antigravity_complete" else None
            if terminal.get("requested_model") == req_model:
                st = terminal.get("http_status")
                code = terminal.get("error_code")
                prov = {
                    "transport": MCP_TRANSPORT,
                    "mcp_tool": name,
                    "terminal_event": "error",
                    "error_code": code,
                    "http_status": st,
                    "source": "official_cli_terminal_exit",
                    "requested_model": req_model,
                }
                if st == 429 and code == "resource_exhausted":
                    raise ProviderRejected("Antigravity provider quota exhausted (HTTP 429)", prov)
                if (st == 401 and code == "unauthorized") or (st == 403 and code == "permission_denied"):
                    raise ProviderRejected(
                        f"Antigravity CLI authentication/permission rejected (HTTP {st})", prov
                    )
                if name == "antigravity_complete" and st == 404 and code == "model_not_found":
                    raise ProviderRejected("Antigravity model not found (HTTP 404)", prov)
        raise InferenceUnresolved("Antigravity MCP reported failure (no automatic retry)",
                                  {"transport": MCP_TRANSPORT, "mcp_tool": name,
                                   "error": str(raw_text)[:350]})
    try:
        decoded = json.loads(raw_text)
    except (ValueError, TypeError) as exc:
        raise InferenceUnresolved("Malformed Antigravity MCP reply",
                                  {"transport": MCP_TRANSPORT, "mcp_tool": name}) from exc
    if not isinstance(decoded, dict):
        raise InferenceUnresolved("Antigravity MCP returned non-object result",
                                  {"transport": MCP_TRANSPORT, "mcp_tool": name})
    return decoded


def probe_health(path=DEFAULT_BRIDGE, *, timeout=35):
    """Read-only official Antigravity CLI version, env isolation & catalogue check (0 inference)."""
    path = trusted_bridge(path)
    value = mcp_call(path, "antigravity_health", timeout=timeout)
    if value.get("schema") != "ankare.antigravity-health/1":
        raise ValueError("Invalid Antigravity health payload")
    return value


def list_models_detailed(path=DEFAULT_BRIDGE):
    """Return validated (models, model_details, meta) from official Antigravity CLI (no inference)."""
    value = mcp_call(path, "antigravity_models", timeout=40)
    models = value.get("models")
    if (not isinstance(models, dict) or not 1 <= len(models) <= 256
            or any(not isinstance(key, str) or not re.fullmatch(r'[a-z0-9][a-z0-9.-]{0,119}', key)
                   or not isinstance(label, str) or not 1 <= len(label.strip()) <= 256 or not label.isprintable()
                   for key, label in models.items())):
        raise ValueError("Antigravity returned an invalid or empty model inventory")
    details = value.get("model_details") if isinstance(value.get("model_details"), dict) else {}
    meta = {
        "cli_version": value.get("cli_version"),
        "env_isolation": value.get("env_isolation"),
        "source": value.get("source", "agy models"),
    }
    return models, details, meta


def list_models(path=DEFAULT_BRIDGE):
    models, _, _ = list_models_detailed(path)
    return models


class AntigravityMcpAdapter:
    """Role-scoped structured decisions via authenticated Antigravity CLI.

    This client asks the CLI for a *specific model* but the CLI reply has no
    independent signed model attestation. The transport reports this truth.
    """
    provider = "antigravity"

    def __init__(self, model, consent, *, bridge_path=DEFAULT_BRIDGE,
                 expected_digest=None, context=32768, max_calls=12,
                 decision_binding=None):
        from rea_cloud_adapter import CloudConsent
        if not isinstance(consent, CloudConsent):
            raise ValueError("Cloud transfer grant required")
        if not isinstance(model, str) or not model or len(model) > 120:
            raise ValueError("Invalid Antigravity model")
        if type(context) is not int or not 4096 <= context <= 32768:
            raise ValueError("Invalid Antigravity context budget")
        if type(max_calls) is not int or not 1 <= max_calls <= 24:
            raise ValueError("Invalid Antigravity call budget")
        self.bridge_path = str(trusted_bridge(bridge_path))
        self.bridge_sha256 = bridge_digest(self.bridge_path)
        if expected_digest is not None and expected_digest != self.bridge_sha256:
            raise ValueError("Pinned Antigravity bridge changed")
        if decision_binding is not None:
            from rea_model_capabilities import validate_binding
            validate_binding(decision_binding, MCP_TRANSPORT)
        self.model = model
        self.consent = consent
        self.context = context
        self.output_tokens = 1024
        self.max_calls = max_calls
        self.calls = 0
        self.request_timeout = 210
        self.lock = threading.Lock()
        self.gate = threading.BoundedSemaphore(1)
        self.decision_binding = copy.deepcopy(decision_binding)
        self.unresolved = None
        self._observer = None

    @contextmanager
    def observing(self, callback):
        previous = self._observer
        self._observer = callback
        try:
            yield
        finally:
            self._observer = previous

    def _emit_event(self, payload):
        cb = self._observer
        if cb is not None:
            try:
                cb(payload)
            except Exception:
                pass

    @property
    def identity(self):
        value = dict(provider=self.provider, model=self.model,
                     origin="local-official-antigravity-cli",
                     transport=MCP_TRANSPORT, authentication="existing_antigravity_login",
                     bridge_path=self.bridge_path, bridge_sha256=self.bridge_sha256,
                     requested_model_only=True, actual_model_verified=False,
                     input_context_budget=self.context,
                     transfer={"target_sha256": self.consent.target_sha256,
                               "goal": self.consent.allow_goal,
                               "task_scope": self.consent.allow_task_scope,
                               "evidence_excerpts": self.consent.allow_excerpts})
        if self.decision_binding is not None:
            value["decision_binding"] = copy.deepcopy(self.decision_binding)
        return value

    def prepare(self):
        if self.bridge_sha256 != bridge_digest(self.bridge_path):
            raise InferenceNotSent("Pinned bridge changed; no model call made")
        models = list_models(self.bridge_path)
        if self.model not in models:
            raise InferenceNotSent("Chosen Antigravity model absent from current catalogue")
        self._emit_event({
            "provider": self.provider,
            "phase": "prepare_catalog_confirmed",
            "requested_model": self.model,
            "attested_model": None,
            "actual_model_verified": False,
            "bridge_sha256": self.bridge_sha256[:12],
            "catalog_models_count": len(models),
        })
        return dict(state="model_catalogue_confirmed", requested_model=self.model,
                    gui_required=False, cli_launch="on_demand", cli_persistent=False,
                    actual_model_verified=False, inference_verified=False,
                    decision_admission="operator_selected", reason=DECISION_READY)

    def complete(self, messages, schema=None, *, tools=None,
                 check=lambda: None, timeout=None):
        if tools is not None or not isinstance(schema, dict):
            raise ValueError("Antigravity role adapter requires a decision schema")
        started = time.monotonic()
        check()
        projected = self.consent.project(messages, schema)
        input_doc = json.dumps({"messages": projected}, ensure_ascii=False,
                               separators=(",", ":"))
        limit = MAX_INPUT_V1 if Path(self.bridge_path).resolve() == LEGACY_BRIDGE.resolve() else MAX_INPUT_V2
        if len(input_doc) > limit or len(json.dumps(schema, ensure_ascii=False)) > 16000:
            raise ValueError("Antigravity MCP request exceeds bridge bounds")
        if len(input_doc.encode()) + len(json.dumps(schema).encode()) > self.context - self.output_tokens - 256:
            raise ValueError("Antigravity input exceeds configured budget")
        if self.unresolved is not None:
            raise InferenceUnresolved("Previous Antigravity request unresolved", self.unresolved)
        with _binding_check(check):
            self.prepare()
        check()
        if not self.gate.acquire(timeout=max(1, timeout or self.request_timeout)):
            raise InferenceNotSent("Antigravity model gate unavailable")
        try:
            check()
            with self.lock:
                if self.calls >= self.max_calls:
                    raise InferenceNotSent("Antigravity model call budget exhausted")
                self.calls += 1
                ordinal = self.calls
            transfer_sha256 = hashlib.sha256(input_doc.encode("utf-8")).hexdigest()
            role_name = json.loads(projected[1]["content"])["role"]
            args = {"model": self.model, "role": role_name,
                    "input": input_doc, "schema": schema}
            self._emit_event({
                "provider": self.provider,
                "phase": "mcp_dispatch_started",
                "requested_model": self.model,
                "attested_model": None,
                "actual_model_verified": False,
                "role": role_name,
                "call": ordinal,
                "transfer_sha256": transfer_sha256,
                "input_bytes": len(input_doc.encode("utf-8")),
                "bridge_sha256": self.bridge_sha256[:12],
            })
            try:
                with _binding_check(check):
                    raw = mcp_call(self.bridge_path, "antigravity_complete", args,
                                   timeout=timeout or self.request_timeout)
                check()
            except ProviderRejected as exc:
                # Provider sent a definitive terminal refusal; no model result is pending.
                # RoleModels may use only the operator's pre-authorized fallback bench.
                self._emit_event({
                    "provider": self.provider,
                    "phase": "mcp_dispatch_rejected",
                    "requested_model": self.model,
                    "attested_model": None,
                    "actual_model_verified": False,
                    "call": ordinal,
                    "http_status": (exc.provenance or {}).get("http_status"),
                    "error_code": (exc.provenance or {}).get("error_code"),
                    "terminal_event": (exc.provenance or {}).get("terminal_event"),
                })
                raise
            except InferenceUnresolved as exc:
                self.unresolved = copy.deepcopy(exc.provenance)
                self._emit_event({
                    "provider": self.provider,
                    "phase": "mcp_dispatch_unresolved",
                    "requested_model": self.model,
                    "attested_model": None,
                    "actual_model_verified": False,
                    "call": ordinal,
                })
                raise
            except Exception as exc:
                provenance = {"transport": MCP_TRANSPORT,
                              "requested_model": self.model, "call": ordinal}
                self.unresolved = provenance
                self._emit_event({
                    "provider": self.provider,
                    "phase": "mcp_dispatch_unresolved",
                    "requested_model": self.model,
                    "attested_model": None,
                    "actual_model_verified": False,
                    "call": ordinal,
                })
                raise InferenceUnresolved("Antigravity response could not be verified",
                                          provenance) from exc
            if raw.get("requested_model") != self.model or raw.get("role") != args["role"]:
                provenance = {"requested_model": self.model, "call": ordinal}
                self.unresolved = provenance
                raise InferenceUnresolved("MCP response binding mismatch", provenance)
            value = raw.get("structured_output")
            try:
                validate(value, schema)
            except (ValueError, TypeError, KeyError) as exc:
                raise ModelOutputError("Antigravity structured decision rejected: " + str(exc),
                                       {"model": self.model, "transport": self.identity,
                                        "content": str(value)[:4000], "usage": raw.get("usage")}) from exc
            elapsed = round(time.monotonic() - started, 3)
            usage = raw.get("usage") or {}
            prov = {
                "requested_model": self.model,
                "attested_model": raw.get("attested_model"),
                "actual_model_verified": False,
                "model_identity_attestation": "unverified_cli_requested_only",
                "cli_version": raw.get("cli_version"),
                "status": "SUCCESS",
                "mcp_tool": "antigravity_complete",
                "duration_seconds": raw.get("duration_seconds"),
                "transfer_sha256": transfer_sha256,
            }
            self._emit_event({
                "provider": self.provider,
                "phase": "mcp_dispatch_completed",
                "requested_model": self.model,
                "attested_model": prov["attested_model"],
                "actual_model_verified": False,
                "call": ordinal,
                "elapsed": elapsed,
                "usage": usage,
                "transfer_sha256": transfer_sha256,
            })
            return dict(value=value, model=self.model, transport=self.identity,
                        provenance=prov,
                        usage=usage, call=ordinal,
                        transfer_sha256=transfer_sha256,
                        elapsed=elapsed)
        finally:
            self.gate.release()
