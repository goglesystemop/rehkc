"""AnkaRe decision transport over MCP stdio → official Antigravity CLI.

Only uses an installed authenticated CLI; never extracts OAuth material or
speaks private endpoints. Remote transport outcomes are never auto-retried.
"""
from contextlib import contextmanager, nullcontext
import copy
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess
import sys
import threading
import time

from rea_inference import InferenceNotSent, InferenceUnresolved, ProviderRejected
from rea_model_adapter import validate, ModelOutputError
from rea_orchestrator import AnalysisStopped
from rea_task_store import BudgetExhausted, RecoveryRequired, SafePauseReached


MCP_TRANSPORT = "mcp-stdio:official-antigravity-cli"
LEGACY_BRIDGE = Path(__file__).with_name("ankare_antigravity_mcp_bridge.py")
LEGACY_BRIDGE_SHA256 = "1df4669ac7463bf789ecb29732dc0a5725e14393620d4087acf42c6158d76cbf"
PREVIOUS_BRIDGE = Path(__file__).with_name("ankare_antigravity_mcp_bridge_v2.py")
PREVIOUS_BRIDGE_SHA256 = "66a0ba705af723bd7f9a5590ff2f2a9a8dd3e75f2c0aef3a341af4d04b67f4e1"
V3_BRIDGE = Path(__file__).with_name("ankare_antigravity_mcp_bridge_v3.py")
V3_BRIDGE_SHA256 = "7ff0fdc53cae142505df957dce7a9e50da854b4886938cd61d82f1734d659ee7"
V4_BRIDGE = Path(__file__).with_name("ankare_antigravity_mcp_bridge_v4.py")
V4_BRIDGE_SHA256 = "342192206417289416ad79dcb63f732af54b7a7c50b71006db8c0423f0c2d5be"
DEFAULT_BRIDGE = V4_BRIDGE
BRIDGE_SHA256 = V4_BRIDGE_SHA256
BRIDGE_VERSION = "v4"
V5_BRIDGE = Path(__file__).with_name("ankare_antigravity_mcp_bridge_v5.py")
V5_BRIDGE_SHA256 = "23101630d8667a4f0830a775f4754055417b294993a2c6c5813d8e00fe7b0451"
ACCOUNT_VERIFIED_BRIDGE = V5_BRIDGE
ACCOUNT_VERIFIED_BRIDGE_SHA256 = V5_BRIDGE_SHA256
ACCOUNT_VERIFIED_BRIDGE_VERSION = "v5"
MAX_INPUT_V1 = 12000
MAX_INPUT_V2 = 30000
DECISION_READY = "Antigravity MCP rol çağrısı kullanılabilir; CLI model kimliği bağımsız doğrulanmaz."

_ACCOUNT_TERMINAL_ERROR_CODES = frozenset((
    "expected_account_required",
    "account_mismatch",
    "account_unverified",
    "account_conflicting",
    "cli_session_busy",
    "concurrent_different_account_blocked",
))

# Process-wide lease for the single global `agy` CLI session: prevents concurrent
# multi-account interleaving and concurrent login-terminal / inference races across
# threads/roles/adapters in the same process.
_CLI_LEASE_LOCK = threading.Lock()
_CLI_LEASE_ACTIVE_ACCOUNT = None
_CLI_LEASE_OWNER_THREAD = None
_CLI_LEASE_OWNER_TOKEN = None
_CLI_LEASE_OWNER_KIND = None


def is_cli_session_lease_active() -> bool:
    """Return True if an in-process Antigravity CLI dispatch or login-terminal lease is held."""
    with _CLI_LEASE_LOCK:
        return _CLI_LEASE_OWNER_THREAD is not None or _CLI_LEASE_OWNER_TOKEN is not None


def cli_session_lease_owner_kind():
    """Return 'login_terminal', 'dispatch', or None for the active in-process CLI session lease."""
    with _CLI_LEASE_LOCK:
        if _CLI_LEASE_OWNER_TOKEN is not None:
            return _CLI_LEASE_OWNER_KIND or "login_terminal"
        if _CLI_LEASE_OWNER_THREAD is not None:
            return "dispatch"
        return None


def is_login_terminal_session_active() -> bool:
    """Return True while an AnkaRe-managed official login terminal holds the shared CLI lease."""
    return cli_session_lease_owner_kind() == "login_terminal"


def acquire_cli_session_login_lease(token: str):
    """Atomically acquire the process-wide CLI session lease for an official login terminal.

    Returns `(True, None)` on success or `(False, existing_owner_kind)` if busy.
    """
    global _CLI_LEASE_ACTIVE_ACCOUNT, _CLI_LEASE_OWNER_TOKEN, _CLI_LEASE_OWNER_KIND
    if not isinstance(token, str) or not token:
        raise ValueError("Invalid login lease token")
    with _CLI_LEASE_LOCK:
        if _CLI_LEASE_OWNER_TOKEN is not None:
            return False, (_CLI_LEASE_OWNER_KIND or "login_terminal")
        if _CLI_LEASE_OWNER_THREAD is not None:
            return False, "dispatch"
        _CLI_LEASE_OWNER_TOKEN = token
        _CLI_LEASE_OWNER_KIND = "login_terminal"
        _CLI_LEASE_ACTIVE_ACCOUNT = None
        return True, None


def release_cli_session_login_lease(token: str) -> bool:
    """Release the process-wide login terminal CLI session lease if owned by `token`."""
    global _CLI_LEASE_ACTIVE_ACCOUNT, _CLI_LEASE_OWNER_TOKEN, _CLI_LEASE_OWNER_KIND
    with _CLI_LEASE_LOCK:
        if _CLI_LEASE_OWNER_TOKEN == token:
            _CLI_LEASE_OWNER_TOKEN = None
            _CLI_LEASE_OWNER_KIND = None
            _CLI_LEASE_ACTIVE_ACCOUNT = None
            return True
        return False


def _ensure_cli_session_not_held_by_login(*, mcp_tool="antigravity_health", expected_account_sha256=None):
    """Fail closed before probe/catalogue/prepare if an official login terminal holds the session."""
    if is_login_terminal_session_active():
        raise ProviderRejected(
            "Resmi Antigravity CLI oturum/hesap geçiş terminali açıkken oturum doğrulaması veya sevk yapılamaz; "
            "önce login terminalini kapatın (fail-closed)",
            {
                "transport": MCP_TRANSPORT,
                "mcp_tool": mcp_tool,
                "terminal_event": "error",
                "http_status": 403,
                "error_code": "cli_session_busy",
                "source": "pre_dispatch_account_gate",
                "expected_account_sha256": expected_account_sha256,
                "lease_owner_kind": "login_terminal",
                "pre_dispatch_blocked": True,
            },
        )
    # Also check cross-process cli_session.lock on the production v5 sandbox (non-blocking).
    try:
        import fcntl
        from ankare_antigravity_mcp_bridge_v5 import SANDBOX as _V5_SANDBOX
        lock_path = Path(_V5_SANDBOX) / "cli_session.lock"
        if lock_path.is_symlink():
            raise ProviderRejected(
                "Antigravity ortak oturum kilit dosyası symlink olamaz (fail-closed)",
                {
                    "transport": MCP_TRANSPORT,
                    "mcp_tool": mcp_tool,
                    "terminal_event": "error",
                    "http_status": 403,
                    "error_code": "cli_session_busy",
                    "source": "pre_dispatch_account_gate",
                    "expected_account_sha256": expected_account_sha256,
                    "pre_dispatch_blocked": True,
                },
            )
        if lock_path.exists():
            fd = os.open(str(lock_path), os.O_RDWR | os.O_NOFOLLOW)
            try:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    raise ProviderRejected(
                        "Başka bir AnkaRe süreci veya açık login terminali ortak Antigravity CLI oturum kilidini tutuyor (fail-closed)",
                        {
                            "transport": MCP_TRANSPORT,
                            "mcp_tool": mcp_tool,
                            "terminal_event": "error",
                            "http_status": 403,
                            "error_code": "cli_session_busy",
                            "source": "pre_dispatch_account_gate",
                            "expected_account_sha256": expected_account_sha256,
                            "pre_dispatch_blocked": True,
                        },
                    )
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            finally:
                os.close(fd)
    except ProviderRejected:
        raise
    except OSError:
        pass


@contextmanager
def _acquire_cli_session_lease(expected_account_sha256):
    """Process-wide exclusive lease for global `agy` CLI dispatches.

    Because official `agy` CLI has no multi-account isolation, concurrent dispatches
    targeting a different account fail closed immediately, and concurrent dispatches
    for the same account or while a login terminal is active are also blocked fail-closed
    to prevent session races.
    """
    global _CLI_LEASE_ACTIVE_ACCOUNT, _CLI_LEASE_OWNER_THREAD, _CLI_LEASE_OWNER_KIND
    with _CLI_LEASE_LOCK:
        if _CLI_LEASE_OWNER_TOKEN is not None:
            raise ProviderRejected(
                "Resmi Antigravity CLI oturum/hesap geçiş terminali açıkken canlı çıkarım yapılamaz (fail-closed)",
                {
                    "transport": MCP_TRANSPORT,
                    "mcp_tool": "antigravity_complete",
                    "terminal_event": "error",
                    "http_status": 403,
                    "error_code": "cli_session_busy",
                    "source": "pre_dispatch_account_gate",
                    "expected_account_sha256": expected_account_sha256,
                    "lease_owner_kind": _CLI_LEASE_OWNER_KIND or "login_terminal",
                    "pre_dispatch_blocked": True,
                },
            )
        if _CLI_LEASE_OWNER_THREAD is not None:
            if (_CLI_LEASE_ACTIVE_ACCOUNT is not None
                    and expected_account_sha256 is not None
                    and _CLI_LEASE_ACTIVE_ACCOUNT != expected_account_sha256):
                raise ProviderRejected(
                    "Eşzamanlı farklı Antigravity hesap çağrısı engellendi: resmi agy CLI tek küresel oturum kullanır",
                    {
                        "transport": MCP_TRANSPORT,
                        "mcp_tool": "antigravity_complete",
                        "terminal_event": "error",
                        "http_status": 403,
                        "error_code": "concurrent_different_account_blocked",
                        "source": "pre_dispatch_account_gate",
                        "expected_account_sha256": expected_account_sha256,
                        "active_lease_account_sha256": _CLI_LEASE_ACTIVE_ACCOUNT,
                        "pre_dispatch_blocked": True,
                    },
                )
            raise ProviderRejected(
                "Antigravity küresel CLI oturumu başka bir aktif çağrı tarafından kullanılıyor",
                {
                    "transport": MCP_TRANSPORT,
                    "mcp_tool": "antigravity_complete",
                    "terminal_event": "error",
                    "http_status": 403,
                    "error_code": "cli_session_busy",
                    "source": "pre_dispatch_account_gate",
                    "expected_account_sha256": expected_account_sha256,
                    "active_lease_account_sha256": _CLI_LEASE_ACTIVE_ACCOUNT,
                    "pre_dispatch_blocked": True,
                },
            )
        _CLI_LEASE_OWNER_THREAD = threading.get_ident()
        _CLI_LEASE_OWNER_KIND = "dispatch"
        _CLI_LEASE_ACTIVE_ACCOUNT = expected_account_sha256
    try:
        yield
    finally:
        with _CLI_LEASE_LOCK:
            if _CLI_LEASE_OWNER_THREAD == threading.get_ident():
                _CLI_LEASE_OWNER_THREAD = None
                _CLI_LEASE_OWNER_KIND = None
                _CLI_LEASE_ACTIVE_ACCOUNT = None


def bridge_digest(path):
    path = Path(path).resolve(strict=True)
    if not path.is_file():
        raise ValueError("Antigravity MCP bridge must be a file")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def trusted_bridge(path):
    path = Path(path).resolve(strict=True)
    known = {V5_BRIDGE.absolute(): V5_BRIDGE_SHA256,
             DEFAULT_BRIDGE.absolute(): BRIDGE_SHA256,
             V3_BRIDGE.absolute(): V3_BRIDGE_SHA256,
             PREVIOUS_BRIDGE.absolute(): PREVIOUS_BRIDGE_SHA256,
             LEGACY_BRIDGE.absolute(): LEGACY_BRIDGE_SHA256}
    if path not in known or bridge_digest(path) != known[path]:
        raise RecoveryRequired("Unreviewed Antigravity bridge refused")
    return path


def _is_typed_terminal_bridge(path):
    return Path(path).resolve() in (V5_BRIDGE.resolve(), DEFAULT_BRIDGE.resolve(), V3_BRIDGE.resolve())


def is_account_verifying_bridge(path):
    try:
        return Path(path).resolve() == V5_BRIDGE.resolve()
    except OSError:
        return False


_ACTIVE_CHECK = threading.local()
_DISPATCH_HOOK = threading.local()
PREPARED_PROOF_TTL_SECONDS = 30.0


@contextmanager
def _binding_check(check):
    previous = getattr(_ACTIVE_CHECK, "fn", None)
    _ACTIVE_CHECK.fn = check
    try:
        yield
    finally:
        _ACTIVE_CHECK.fn = previous


@contextmanager
def _binding_dispatch_hook(hook):
    previous = getattr(_DISPATCH_HOOK, "fn", None)
    _DISPATCH_HOOK.fn = hook
    try:
        yield
    finally:
        _DISPATCH_HOOK.fn = previous


MAX_MCP_STDOUT_BYTES = 256 * 1024
MAX_MCP_STDERR_BYTES = 16 * 1024
_REAL_POPEN = subprocess.Popen


def _kill_process_group(process):
    """Terminate owned bridge process tree. Caller ensures process has not yet been reaped."""
    try:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGKILL)
        elif os.name == "nt":
            try:
                subprocess.run(
                    ["taskkill.exe", "/PID", str(process.pid), "/T", "/F"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=3,
                    check=False,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            except (OSError, subprocess.SubprocessError):
                pass
            if process.poll() is None:
                process.kill()
        else:
            process.kill()
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _has_real_stdio_fds(process):
    if not isinstance(process, _REAL_POPEN):
        return False
    try:
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream is None:
                return False
            fd = stream.fileno()
            if type(fd) is not int or fd < 0:
                return False
        return True
    except (OSError, ValueError, TypeError, AttributeError):
        return False


def _communicate_posix_nonblocking(process, data_bytes, *, timeout, eff_check):
    """Single-threaded non-blocking stdio loop on POSIX.

    Eliminates cross-thread pipe.close() data races, poll(2) hangs when detached
    grandchildren inherit stdout/stderr, stdout/stderr pipe backpressure deadlocks,
    and post-waitpid os.killpg PID-reuse races.
    """
    stdout_buf = bytearray()
    stderr_buf = bytearray()
    data_view = memoryview(data_bytes)
    write_off = 0
    reaped = False
    exited_at = None
    interrupted_exc = None
    timed_out = False
    deadline = time.monotonic() + max(0.01, float(timeout))

    stdin_stream = process.stdin
    stdout_stream = process.stdout
    stderr_stream = process.stderr
    stdin_fd = stdin_stream.fileno()
    stdout_fd = stdout_stream.fileno()
    stderr_fd = stderr_stream.fileno()

    os.set_blocking(stdin_fd, False)
    os.set_blocking(stdout_fd, False)
    os.set_blocking(stderr_fd, False)

    sel = selectors.DefaultSelector()
    open_streams = {
        "stdin": (stdin_stream, stdin_fd),
        "stdout": (stdout_stream, stdout_fd),
        "stderr": (stderr_stream, stderr_fd),
    }

    def _close_stream(tag):
        entry = open_streams.pop(tag, None)
        if entry is None:
            return
        stream, fd = entry
        try:
            sel.unregister(fd)
        except (KeyError, ValueError, OSError):
            pass
        try:
            stream.close()
        except OSError:
            pass

    def _reap_after_kill():
        nonlocal reaped
        if not reaped:
            _kill_process_group(process)
            try:
                process.wait(timeout=2.0)
                reaped = True
            except subprocess.TimeoutExpired:
                try:
                    process.kill()
                    process.wait(timeout=0.5)
                    reaped = True
                except (subprocess.TimeoutExpired, OSError):
                    pass

    def _drain_fd(tag, target_buf, cap):
        entry = open_streams.get(tag)
        if entry is None:
            return
        _, fd = entry
        while True:
            try:
                chunk = os.read(fd, 65536)
            except InterruptedError:
                continue
            except BlockingIOError:
                return
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    return
                _close_stream(tag)
                return
            if not chunk:
                _close_stream(tag)
                return
            if len(target_buf) < cap:
                keep = cap - len(target_buf)
                target_buf.extend(chunk[:keep])

    try:
        if len(data_view) > 0:
            sel.register(stdin_fd, selectors.EVENT_WRITE, "stdin")
        else:
            _close_stream("stdin")
        sel.register(stdout_fd, selectors.EVENT_READ, "stdout")
        sel.register(stderr_fd, selectors.EVENT_READ, "stderr")

        while True:
            if callable(eff_check):
                try:
                    eff_check()
                except BaseException as stop_exc:
                    interrupted_exc = stop_exc
                    _reap_after_kill()
                    break

            now = time.monotonic()
            remaining = deadline - now
            if remaining <= 0:
                timed_out = True
                _reap_after_kill()
                break

            if "stdout" not in open_streams and "stderr" not in open_streams:
                break

            if not reaped and process.poll() is not None:
                reaped = True
                exited_at = now

            if reaped:
                _drain_fd("stdout", stdout_buf, MAX_MCP_STDOUT_BYTES + 1)
                _drain_fd("stderr", stderr_buf, MAX_MCP_STDERR_BYTES)
                if "stdout" not in open_streams and "stderr" not in open_streams:
                    break
                if exited_at is not None and (time.monotonic() - exited_at) >= 0.05:
                    # Direct bridge exited and buffered output was drained; do not
                    # block on a detached grandchild holding inherited pipe FDs.
                    break

            wait_slice = min(0.05, max(0.001, remaining))
            if exited_at is not None:
                wait_slice = min(wait_slice, 0.02)
            events = sel.select(timeout=wait_slice)

            for key, _ in events:
                tag = key.data
                if tag == "stdin" and "stdin" in open_streams:
                    while write_off < len(data_view):
                        try:
                            written = os.write(stdin_fd, data_view[write_off:write_off + 65536])
                        except InterruptedError:
                            continue
                        except BlockingIOError:
                            break
                        except (BrokenPipeError, OSError) as exc:
                            if getattr(exc, "errno", None) in (errno.EAGAIN, errno.EWOULDBLOCK):
                                break
                            _close_stream("stdin")
                            break
                        if written <= 0:
                            break
                        write_off += written
                    if write_off >= len(data_view):
                        _close_stream("stdin")
                elif tag == "stdout":
                    _drain_fd("stdout", stdout_buf, MAX_MCP_STDOUT_BYTES + 1)
                elif tag == "stderr":
                    _drain_fd("stderr", stderr_buf, MAX_MCP_STDERR_BYTES)
    finally:
        for tag in ("stdin", "stdout", "stderr"):
            _close_stream(tag)
        try:
            sel.close()
        except OSError:
            pass
        if not reaped:
            try:
                process.wait(timeout=2.0)
                reaped = True
            except subprocess.TimeoutExpired:
                _reap_after_kill()

    return bytes(stdout_buf).decode("utf-8", "replace"), interrupted_exc, timed_out


def _communicate_windows_bounded(process, data_bytes, *, timeout, eff_check):
    """Bounded Windows pipe runner with process-tree kill and zero cross-thread close() races."""
    stdout_chunks = []
    stdout_len = [0]
    eof_out = threading.Event()
    eof_err = threading.Event()
    reaped = False
    exited_at = None
    interrupted_exc = None
    timed_out = False
    deadline = time.monotonic() + max(0.01, float(timeout))

    def _write_stdin():
        stream = process.stdin
        if stream is None:
            return
        try:
            if data_bytes:
                stream.write(data_bytes)
                stream.flush()
        except OSError:
            pass
        finally:
            try:
                stream.close()
            except OSError:
                pass

    def _drain_stdout():
        stream = process.stdout
        if stream is None:
            eof_out.set()
            return
        try:
            while True:
                blk = stream.read(16384)
                if not blk:
                    break
                if stdout_len[0] < MAX_MCP_STDOUT_BYTES + 1:
                    keep = (MAX_MCP_STDOUT_BYTES + 1) - stdout_len[0]
                    stdout_chunks.append(blk[:keep])
                    stdout_len[0] += min(len(blk), keep)
        except OSError:
            pass
        finally:
            eof_out.set()
            try:
                stream.close()
            except OSError:
                pass

    def _drain_stderr():
        stream = process.stderr
        if stream is None:
            eof_err.set()
            return
        try:
            while True:
                blk = stream.read(16384)
                if not blk:
                    break
        except OSError:
            pass
        finally:
            eof_err.set()
            try:
                stream.close()
            except OSError:
                pass

    def _reap_after_kill():
        nonlocal reaped
        if not reaped:
            _kill_process_group(process)
            try:
                process.wait(timeout=2.0)
                reaped = True
            except subprocess.TimeoutExpired:
                pass

    t_in = threading.Thread(target=_write_stdin, name="ankare-mcp-stdin", daemon=True)
    t_out = threading.Thread(target=_drain_stdout, name="ankare-mcp-stdout", daemon=True)
    t_err = threading.Thread(target=_drain_stderr, name="ankare-mcp-stderr", daemon=True)
    t_in.start()
    t_out.start()
    t_err.start()

    try:
        while True:
            if callable(eff_check):
                try:
                    eff_check()
                except BaseException as stop_exc:
                    interrupted_exc = stop_exc
                    _reap_after_kill()
                    break
            now = time.monotonic()
            if now >= deadline:
                timed_out = True
                _reap_after_kill()
                break
            if eof_out.is_set() and eof_err.is_set():
                break
            if not reaped and process.poll() is not None:
                reaped = True
                exited_at = now
            if reaped and exited_at is not None and (time.monotonic() - exited_at) >= 0.1:
                break
            eof_out.wait(timeout=0.05)
    finally:
        if not reaped:
            try:
                process.wait(timeout=2.0)
                reaped = True
            except subprocess.TimeoutExpired:
                _reap_after_kill()
        t_out.join(timeout=0.1)
        t_err.join(timeout=0.1)

    raw_bytes = b"".join(
        c if isinstance(c, (bytes, bytearray)) else str(c).encode("utf-8", "replace")
        for c in stdout_chunks
    )
    return raw_bytes.decode("utf-8", "replace"), interrupted_exc, timed_out


def _communicate_mock_popen(process, data_text, *, timeout, eff_check):
    """Fallback strictly for unit tests that patch subprocess.Popen with a Mock."""
    done = threading.Event()
    interrupted = []
    watcher = None
    with process:
        if callable(eff_check):
            def _watch():
                while not done.wait(0.05):
                    try:
                        eff_check()
                    except BaseException as stop_exc:
                        interrupted.append(stop_exc)
                        _kill_process_group(process)
                        return
            watcher = threading.Thread(target=_watch, name="ankare-mcp-mock-watch", daemon=True)
            watcher.start()
        try:
            out, _ = process.communicate(data_text, timeout=timeout)
            if isinstance(out, (bytes, bytearray)):
                out = bytes(out).decode("utf-8", "replace")
            return out or "", (interrupted[0] if interrupted else None), False
        except subprocess.TimeoutExpired:
            done.set()
            if not interrupted:
                _kill_process_group(process)
            try:
                process.communicate(timeout=2)
            except (subprocess.TimeoutExpired, ValueError, OSError):
                pass
            return "", (interrupted[0] if interrupted else None), not bool(interrupted)
        finally:
            done.set()
            if watcher is not None:
                watcher.join(timeout=0.5)


def mcp_call(path, name, arguments=None, *, timeout=40, check=None):
    """Short-lived MCP client; two protocol messages, no unsolicited retries."""
    if name not in ("antigravity_health", "antigravity_models", "antigravity_complete"):
        raise ValueError("Unsupported AnkaRe MCP tool")
    path = trusted_bridge(path)
    eff_check = check if check is not None else getattr(_ACTIVE_CHECK, "fn", None)
    if callable(eff_check):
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
    popen_kwargs = dict(
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
        start_new_session=(os.name == "posix"),
    )
    if os.name == "nt":
        popen_kwargs["creationflags"] = (
            getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            | getattr(subprocess, "CREATE_NO_WINDOW", 0)
        )
    if callable(eff_check):
        eff_check()
    dispatch_hook = getattr(_DISPATCH_HOOK, "fn", None)
    if callable(dispatch_hook) and name == "antigravity_complete":
        dispatch_hook()
    try:
        process = subprocess.Popen([sys.executable, str(path)], **popen_kwargs)
    except OSError as exc:
        # No bridge process started on a local launcher error.
        raise InferenceNotSent("Antigravity bridge could not be started") from exc

    if _has_real_stdio_fds(process):
        data_bytes = data.encode("utf-8")
        if os.name == "posix":
            stdout, interrupted_exc, timed_out = _communicate_posix_nonblocking(
                process, data_bytes, timeout=timeout, eff_check=eff_check,
            )
        else:
            stdout, interrupted_exc, timed_out = _communicate_windows_bounded(
                process, data_bytes, timeout=timeout, eff_check=eff_check,
            )
    else:
        stdout, interrupted_exc, timed_out = _communicate_mock_popen(
            process, data, timeout=timeout, eff_check=eff_check,
        )

    if interrupted_exc is not None:
        if name == "antigravity_complete":
            raise InferenceUnresolved(
                "Antigravity MCP interrupted after dispatch; outcome unknown",
                {
                    "transport": MCP_TRANSPORT,
                    "mcp_tool": name,
                    "interrupted_by": type(interrupted_exc).__name__,
                    "reason": str(interrupted_exc)[:200],
                },
            ) from interrupted_exc
        raise interrupted_exc
    if timed_out:
        raise InferenceUnresolved("Antigravity MCP timeout; dispatch outcome unknown",
                                  {"transport": MCP_TRANSPORT, "mcp_tool": name})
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
        expected_keys_v1 = {
            "schema", "category", "http_status", "error_code",
            "terminal_event", "source", "requested_model",
        }
        expected_keys_v2 = expected_keys_v1 | {
            "pre_dispatch_blocked", "expected_account_sha256",
            "observed_account_sha256", "observed_account_masked", "account_status",
        }
        if (_is_typed_terminal_bridge(path)
                and isinstance(terminal, dict)
                and terminal.get("category") == "provider_rejected"
                and terminal.get("terminal_event") == "error"):
            req_model = (arguments or {}).get("model") if name == "antigravity_complete" else None
            if (set(terminal) == expected_keys_v1
                    and terminal.get("schema") == "ankare.antigravity-terminal-error/1"
                    and terminal.get("source") == "official_cli_terminal_exit"
                    and terminal.get("requested_model") == req_model):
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
            elif (is_account_verifying_bridge(path)
                    and set(terminal) == expected_keys_v2
                    and terminal.get("schema") == "ankare.antigravity-terminal-error/2"
                    and terminal.get("source") == "pre_dispatch_account_gate"
                    and terminal.get("pre_dispatch_blocked") is True
                    and terminal.get("requested_model") == req_model
                    and terminal.get("error_code") in _ACCOUNT_TERMINAL_ERROR_CODES):
                code = terminal.get("error_code")
                prov = {
                    "transport": MCP_TRANSPORT,
                    "mcp_tool": name,
                    "terminal_event": "error",
                    "error_code": code,
                    "http_status": terminal.get("http_status", 403),
                    "source": "pre_dispatch_account_gate",
                    "requested_model": req_model,
                    "pre_dispatch_blocked": True,
                    "expected_account_sha256": terminal.get("expected_account_sha256"),
                    "observed_account_sha256": terminal.get("observed_account_sha256"),
                    "observed_account_masked": terminal.get("observed_account_masked"),
                    "account_status": terminal.get("account_status"),
                }
                raise ProviderRejected(
                    f"Antigravity pre-dispatch account gate blocked ({code})", prov
                )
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


_REAL_MCP_CALL = mcp_call


def probe_health(path=DEFAULT_BRIDGE, *, expected_account=None, expected_account_sha256=None,
                 timeout=35, check=None):
    """Read-only official Antigravity CLI version, env isolation, catalogue & account check (0 inference)."""
    eff_check = check if check is not None else getattr(_ACTIVE_CHECK, "fn", None)
    if callable(eff_check):
        eff_check()
    path = trusted_bridge(path)
    args = {}
    eff_sha = expected_account_sha256
    if expected_account is not None:
        from rea_antigravity_accounts import expected_account_binding
        binding = expected_account_binding(expected_account)
        if eff_sha is not None and eff_sha != binding["account_sha256"]:
            raise ValueError("Conflicting expected_account and expected_account_sha256")
        eff_sha = binding["account_sha256"]
    if eff_sha is not None:
        if not is_account_verifying_bridge(path):
            raise ValueError("expected_account verification requires pinned v5 Antigravity bridge")
        if not isinstance(eff_sha, str) or not re.fullmatch(r"[a-f0-9]{64}", eff_sha):
            raise ValueError("Invalid expected_account_sha256")
        args["expected_account_sha256"] = eff_sha
    if is_account_verifying_bridge(path):
        _ensure_cli_session_not_held_by_login(
            mcp_tool="antigravity_health",
            expected_account_sha256=eff_sha,
        )
    with _binding_check(eff_check) if callable(eff_check) else nullcontext():
        if args:
            value = mcp_call(path, "antigravity_health", args, timeout=timeout)
        else:
            value = mcp_call(path, "antigravity_health", timeout=timeout)
    if callable(eff_check):
        eff_check()
    expected_schema = "ankare.antigravity-health/2" if is_account_verifying_bridge(path) else "ankare.antigravity-health/1"
    if value.get("schema") != expected_schema:
        raise ValueError("Invalid Antigravity health payload")
    return value


def list_models_detailed(path=DEFAULT_BRIDGE, *, check=None):
    """Return validated (models, model_details, meta) from official Antigravity CLI (no inference)."""
    eff_check = check if check is not None else getattr(_ACTIVE_CHECK, "fn", None)
    if callable(eff_check):
        eff_check()
    if is_account_verifying_bridge(path):
        _ensure_cli_session_not_held_by_login(mcp_tool="antigravity_models")
    with _binding_check(eff_check) if callable(eff_check) else nullcontext():
        value = mcp_call(path, "antigravity_models", timeout=40)
    if callable(eff_check):
        eff_check()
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
    for k in (
        "account_status", "account_verified", "account_sha256", "account_masked",
        "auth_method", "auth_source", "account_identity_attestation",
        "account_cryptographically_attested", "observed_at_utc", "log_invocation_id",
        "cli_multi_account_api_supported", "atomic_cli_account_binding",
    ):
        if k in value:
            meta[k] = value.get(k)
    return models, details, meta


def list_models(path=DEFAULT_BRIDGE, *, check=None):
    eff_check = check if check is not None else getattr(_ACTIVE_CHECK, "fn", None)
    with _binding_check(eff_check) if callable(eff_check) else nullcontext():
        models, _, _ = list_models_detailed(path)
    return models


_REAL_LIST_MODELS = list_models


class AntigravityMcpAdapter:
    """Role-scoped structured decisions via authenticated Antigravity CLI.

    This client asks the CLI for a *specific model* but the CLI reply has no
    independent signed model attestation. The transport reports this truth.
    When bound to the pinned v5 bridge, every dispatch requires an explicit
    `expected_account`, verifies fresh invocation-scoped CLI account match
    before dispatch, holds a single-session lease, and re-verifies post-dispatch.
    """
    provider = "antigravity"

    def __init__(self, model, consent, *, bridge_path=DEFAULT_BRIDGE,
                 expected_digest=None, context=32768, max_calls=12,
                 decision_binding=None, expected_account=None):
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
        self._account_verifying = is_account_verifying_bridge(self.bridge_path)
        if self._account_verifying:
            if expected_account is None:
                raise ValueError("Antigravity v5 adapter requires an explicit expected_account binding")
            from rea_antigravity_accounts import expected_account_binding
            self.expected_account = expected_account_binding(expected_account)
        else:
            if expected_account is not None:
                raise ValueError("expected_account enforcement requires pinned v5 Antigravity bridge")
            self.expected_account = None
        if decision_binding is not None:
            from rea_model_capabilities import validate_binding
            validate_binding(decision_binding, MCP_TRANSPORT)
        self.model = model
        self.consent = consent
        self.context = context
        self.output_tokens = 1024
        self.max_calls = max_calls
        self.calls = 0
        self._dispatch_seq = 0
        self._prepared_proof = None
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
            phase = payload.get("phase") if isinstance(payload, dict) else None
            try:
                cb(payload)
            except (AnalysisStopped, RecoveryRequired):
                # Pre-dispatch stop/ownership signals from ctx.publish must abort before Popen.
                if phase in ("prepare_catalog_confirmed", "mcp_dispatch_started"):
                    raise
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
        if self.expected_account is not None:
            value["expected_account"] = copy.deepcopy(self.expected_account)
            value["account_identity_attestation"] = "cli_invocation_log_observed"
            value["account_cryptographically_attested"] = False
        if self.decision_binding is not None:
            value["decision_binding"] = copy.deepcopy(self.decision_binding)
        return value

    def prepare(self, *, check=None):
        with self.lock:
            self._prepared_proof = None
        eff_check = check if check is not None else getattr(_ACTIVE_CHECK, "fn", None)
        if callable(eff_check):
            eff_check()
        if self.bridge_sha256 != bridge_digest(self.bridge_path):
            raise InferenceNotSent("Pinned bridge changed; no model call made")
        observed_account_sha = None
        observed_account_masked = None
        account_attestation = "unverified_legacy_bridge"
        if self._account_verifying:
            exp_sha = self.expected_account["account_sha256"]
            exp_masked = self.expected_account["masked_email"]
            try:
                with _binding_check(eff_check) if callable(eff_check) else nullcontext():
                    health = probe_health(
                        self.bridge_path,
                        expected_account_sha256=exp_sha,
                        check=eff_check,
                    )
            except ProviderRejected:
                raise
            except InferenceNotSent:
                raise
            except InferenceUnresolved as exc:
                raise InferenceNotSent("Antigravity CLI account/catalogue probe unavailable before dispatch: " + str(exc)) from exc
            except ValueError as exc:
                raise InferenceNotSent("Antigravity CLI health payload invalid before dispatch: " + str(exc)) from exc
            if callable(eff_check):
                eff_check()
            st = health.get("status")
            acct_st = health.get("account_status")
            obs_sha = health.get("account_sha256")
            obs_masked = health.get("account_masked")
            prov_base = {
                "transport": MCP_TRANSPORT,
                "mcp_tool": "antigravity_health",
                "terminal_event": "error",
                "source": "pre_dispatch_account_gate",
                "requested_model": self.model,
                "pre_dispatch_blocked": True,
                "expected_account_sha256": exp_sha,
                "expected_account_masked": exp_masked,
                "observed_account_sha256": obs_sha,
                "observed_account_masked": obs_masked,
                "account_status": acct_st,
            }
            if st == "auth_required":
                raise ProviderRejected(
                    "Antigravity CLI sign-in required before dispatch",
                    dict(prov_base, http_status=401, error_code="unauthorized"),
                )
            if st == "quota_exhausted":
                raise ProviderRejected(
                    "Antigravity provider quota exhausted (HTTP 429)",
                    dict(prov_base, http_status=429, error_code="resource_exhausted", source="official_cli_terminal_exit"),
                )
            if st == "account_conflicting" or acct_st == "conflicting_identity":
                raise ProviderRejected(
                    "Antigravity active CLI invocation log reported conflicting account identities (fail-closed)",
                    dict(prov_base, http_status=403, error_code="account_conflicting"),
                )
            if (st == "account_unverified"
                    or health.get("account_verified") is not True
                    or acct_st != "verified"
                    or not isinstance(obs_sha, str) or not re.fullmatch(r"[a-f0-9]{64}", obs_sha)):
                if st in ("cli_missing", "cli_error", "timeout"):
                    raise InferenceNotSent(
                        "Antigravity CLI unavailable before dispatch: " + str(health.get("diagnostic") or st)[:200]
                    )
                raise ProviderRejected(
                    "Antigravity active CLI account identity could not be verified (authenticated=true alone is insufficient)",
                    dict(prov_base, http_status=403, error_code="account_unverified"),
                )
            if st == "account_mismatch" or obs_sha != exp_sha or health.get("account_match") is not True:
                raise ProviderRejected(
                    f"Antigravity active CLI account mismatch: expected {exp_masked} (#{exp_sha[:10]}), "
                    f"observed {obs_masked or 'unknown'} (#{obs_sha[:10]}); switch CLI account interactively and re-verify",
                    dict(prov_base, http_status=403, error_code="account_mismatch"),
                )
            if st != "ready" or health.get("authenticated") is not True:
                raise InferenceNotSent(
                    "Antigravity CLI not ready before dispatch: " + str(health.get("diagnostic") or st)[:200]
                )
            models = health.get("models")
            if not isinstance(models, dict) or not models:
                raise InferenceNotSent("Antigravity returned an empty model catalogue before dispatch")
            observed_account_sha = obs_sha
            observed_account_masked = obs_masked
            account_attestation = health.get("account_identity_attestation") or "cli_invocation_log_observed"
        else:
            try:
                with _binding_check(eff_check) if callable(eff_check) else nullcontext():
                    models = list_models(self.bridge_path)
            except ProviderRejected:
                raise
            except InferenceNotSent:
                raise
            except InferenceUnresolved as exc:
                # Read-only catalogue query never dispatches model inference; do not mark inference unresolved.
                raise InferenceNotSent("Antigravity model catalogue unavailable before dispatch: " + str(exc)) from exc
            except ValueError as exc:
                raise InferenceNotSent("Antigravity model catalogue invalid before dispatch: " + str(exc)) from exc
            if callable(eff_check):
                eff_check()
        if self.model not in models:
            raise InferenceNotSent("Chosen Antigravity model absent from current catalogue")
        confirm_event = {
            "provider": self.provider,
            "phase": "prepare_catalog_confirmed",
            "requested_model": self.model,
            "attested_model": None,
            "actual_model_verified": False,
            "bridge_sha256": self.bridge_sha256[:12],
            "catalog_models_count": len(models),
        }
        if self._account_verifying:
            confirm_event.update(
                expected_account_sha256=self.expected_account["account_sha256"],
                expected_account_masked=self.expected_account["masked_email"],
                observed_account_sha256=observed_account_sha,
                observed_account_masked=observed_account_masked,
                account_verified=True,
                account_identity_attestation=account_attestation,
                account_cryptographically_attested=False,
            )
        observed_now = self._observer is not None
        self._emit_event(confirm_event)
        with self.lock:
            self._prepared_proof = {
                "model": self.model,
                "bridge_path": self.bridge_path,
                "bridge_sha256": self.bridge_sha256,
                "target_sha256": self.consent.target_sha256,
                "expected_account_sha256": (self.expected_account["account_sha256"] if self.expected_account else None),
                "observed_account_sha256": observed_account_sha,
                "catalog_models_count": len(models),
                "verified_at": time.monotonic(),
                "emitted_to_observer": observed_now,
                "event": copy.deepcopy(confirm_event),
            }
        prep_res = dict(state="model_catalogue_confirmed", requested_model=self.model,
                        gui_required=False, cli_launch="on_demand", cli_persistent=False,
                        actual_model_verified=False, inference_verified=False,
                        decision_admission="operator_selected", reason=DECISION_READY)
        if self._account_verifying:
            prep_res.update(
                account_verified=True,
                expected_account_sha256=self.expected_account["account_sha256"],
                observed_account_sha256=observed_account_sha,
                observed_account_masked=observed_account_masked,
                account_identity_attestation=account_attestation,
                account_cryptographically_attested=False,
            )
        return prep_res

    def _consume_prepared_proof(self):
        """Consume a fresh, single-use, identity-pinned preparation proof if valid."""
        with self.lock:
            proof = self._prepared_proof
            self._prepared_proof = None
        if not isinstance(proof, dict):
            return None
        exp_sha = self.expected_account["account_sha256"] if self.expected_account else None
        if (proof.get("model") != self.model
                or proof.get("bridge_path") != self.bridge_path
                or proof.get("bridge_sha256") != self.bridge_sha256
                or proof.get("target_sha256") != self.consent.target_sha256
                or proof.get("expected_account_sha256") != exp_sha):
            return None
        if self._account_verifying and proof.get("observed_account_sha256") != exp_sha:
            return None
        age = time.monotonic() - float(proof.get("verified_at", -1e9))
        if not 0.0 <= age <= PREPARED_PROOF_TTL_SECONDS:
            return None
        # Always re-verify local pinned bridge SHA-256 right before dispatch (0 subprocesses).
        if self.bridge_sha256 != bridge_digest(self.bridge_path):
            raise InferenceNotSent("Pinned bridge changed; no model call made")
        return proof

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
        proof = self._consume_prepared_proof()
        if proof is not None:
            check()
            if not proof.get("emitted_to_observer") and self._observer is not None:
                self._emit_event(copy.deepcopy(proof["event"]))
        else:
            try:
                with _binding_check(check):
                    self.prepare(check=check)
            finally:
                # Clear proof produced by our own internal prepare() on ALL exit paths so it cannot carry over.
                with self.lock:
                    self._prepared_proof = None
        check()
        if not self.gate.acquire(timeout=max(1, timeout or self.request_timeout)):
            raise InferenceNotSent("Antigravity model gate unavailable")
        try:
            check()
            exp_sha = self.expected_account["account_sha256"] if self._account_verifying else None
            lease_ctx = _acquire_cli_session_lease(exp_sha) if self._account_verifying else nullcontext()
            with lease_ctx:
                check()
                transfer_sha256 = hashlib.sha256(input_doc.encode("utf-8")).hexdigest()
                role_name = json.loads(projected[1]["content"])["role"]
                args = {"model": self.model, "role": role_name,
                        "input": input_doc, "schema": schema}
                if self._account_verifying:
                    args["expected_account_sha256"] = exp_sha
                with self.lock:
                    if self.calls >= self.max_calls:
                        raise InferenceNotSent("Antigravity model call budget exhausted")
                    self.calls += 1
                    ordinal = self.calls
                mcp_returned = False
                def _mark_dispatch():
                    with self.lock:
                        self._dispatch_seq += 1
                try:
                    check()
                    start_ev = {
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
                    }
                    if self._account_verifying:
                        start_ev.update(
                            expected_account_sha256=exp_sha,
                            expected_account_masked=self.expected_account["masked_email"],
                        )
                    self._emit_event(start_ev)
                    check()
                    if mcp_call is _REAL_MCP_CALL:
                        with _binding_check(check), _binding_dispatch_hook(_mark_dispatch):
                            raw = mcp_call(self.bridge_path, "antigravity_complete", args,
                                           timeout=timeout or self.request_timeout)
                    else:
                        _mark_dispatch()
                        with _binding_check(check):
                            raw = mcp_call(self.bridge_path, "antigravity_complete", args,
                                           timeout=timeout or self.request_timeout)
                    mcp_returned = True
                    check()
                except InferenceNotSent:
                    with self.lock:
                        if self.calls == ordinal:
                            self.calls -= 1
                    raise
                except ProviderRejected as exc:
                    if (exc.provenance or {}).get("pre_dispatch_blocked") is True:
                        with self.lock:
                            if self.calls == ordinal:
                                self.calls -= 1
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
                except (AnalysisStopped, BudgetExhausted, SafePauseReached, RecoveryRequired) as stop_exc:
                    if not mcp_returned:
                        # Raised before subprocess.Popen started (pre-dispatch cancel/deadline/bridge guard).
                        with self.lock:
                            if self.calls == ordinal:
                                self.calls -= 1
                        raise
                    provenance = {
                        "transport": MCP_TRANSPORT,
                        "mcp_tool": "antigravity_complete",
                        "requested_model": self.model,
                        "call": ordinal,
                        "interrupted_by": type(stop_exc).__name__,
                        "reason": str(stop_exc)[:200],
                    }
                    self.unresolved = copy.deepcopy(provenance)
                    self._emit_event({
                        "provider": self.provider,
                        "phase": "mcp_dispatch_unresolved",
                        "requested_model": self.model,
                        "attested_model": None,
                        "actual_model_verified": False,
                        "call": ordinal,
                    })
                    raise InferenceUnresolved(
                        "Antigravity MCP interrupted after dispatch; outcome unknown",
                        provenance,
                    ) from stop_exc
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
                if self._account_verifying:
                    obs_sha = raw.get("observed_account_sha256")
                    if (raw.get("account_verified") is not True
                            or raw.get("expected_account_sha256") != exp_sha
                            or obs_sha != exp_sha):
                        provenance = {
                            "transport": MCP_TRANSPORT,
                            "mcp_tool": "antigravity_complete",
                            "requested_model": self.model,
                            "call": ordinal,
                            "error_code": (
                                "post_dispatch_account_mismatch"
                                if obs_sha and obs_sha != exp_sha else "post_dispatch_account_unverified"
                            ),
                            "expected_account_sha256": exp_sha,
                            "observed_account_sha256": obs_sha,
                        }
                        self.unresolved = provenance
                        raise InferenceUnresolved(
                            "Antigravity post-dispatch account binding mismatch or unverified; response rejected",
                            provenance,
                        )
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
                if self._account_verifying:
                    prov.update(
                        expected_account_sha256=exp_sha,
                        expected_account_masked=self.expected_account["masked_email"],
                        observed_account_sha256=raw.get("observed_account_sha256"),
                        observed_account_masked=raw.get("observed_account_masked"),
                        account_verified=True,
                        account_identity_attestation=raw.get("account_identity_attestation") or "cli_invocation_log_observed",
                        account_cryptographically_attested=False,
                        atomic_cli_account_binding=False,
                        post_dispatch_log_invocation_id=raw.get("post_dispatch_log_invocation_id"),
                    )
                done_ev = {
                    "provider": self.provider,
                    "phase": "mcp_dispatch_completed",
                    "requested_model": self.model,
                    "attested_model": prov["attested_model"],
                    "actual_model_verified": False,
                    "call": ordinal,
                    "elapsed": elapsed,
                    "usage": usage,
                    "transfer_sha256": transfer_sha256,
                }
                if self._account_verifying:
                    done_ev.update(
                        observed_account_sha256=prov["observed_account_sha256"],
                        observed_account_masked=prov["observed_account_masked"],
                        account_verified=True,
                        account_identity_attestation=prov["account_identity_attestation"],
                        account_cryptographically_attested=False,
                    )
                self._emit_event(done_ev)
                return dict(value=value, model=self.model, transport=self.identity,
                            provenance=prov,
                            usage=usage, call=ordinal,
                            transfer_sha256=transfer_sha256,
                            elapsed=elapsed)
        finally:
            self.gate.release()
