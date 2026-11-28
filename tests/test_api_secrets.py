"""Offline unit tests for app/rea_api_secrets.py (Phase 1A).

Uses ONLY synthetic dummy secrets, injected fake backends/runners, and controlled
temporary fake helper scripts. NEVER touches the user's real OS keyring.
"""
from __future__ import annotations

import os
from pathlib import Path
import stat
import sys
import tempfile
import threading
import time
import traceback
import unittest
from unittest.mock import patch

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "app")]

from rea_api_secrets import (
    BACKEND_OS_KEYRING_LIBSECRET,
    DEFAULT_DEV_SERVICE_NAME,
    DEFAULT_STABLE_SERVICE_NAME,
    HardenedSubprocessRunner,
    LinuxLibsecretBackend,
    SecretBackendCancelledError,
    SecretBackendLockedError,
    SecretBackendTimeoutError,
    SecretBackendUnavailableError,
    SecretBindingMismatchError,
    SecretNotFoundError,
    SecretRef,
    SecretStore,
    SecretValidationError,
    SubprocessResult,
    UnsupportedPlatformSecretBackend,
    WindowsDpapiSecretBackendSeam,
    build_masked_hint,
    default_secret_backend,
    default_service_name,
    origin_binding_sha256,
    redact_text,
    validate_secret_value,
)

CANARY_SECRET_1 = "sk-synthetic-canary-secret-111122223333ABCD"
CANARY_SECRET_2 = "sk-synthetic-canary-secret-444455556666WXYZ"
INSTANCE_A = "prov_" + "a" * 32
INSTANCE_B = "prov_" + "b" * 32
ACCOUNT_1 = "acct_" + "1" * 32
ACCOUNT_2 = "acct_" + "2" * 32
ORIGIN_A = "https://api-a.example.test"
ORIGIN_B = "https://api-b.example.test"


class FakeLibsecretRunner:
    """In-memory fake subprocess runner emulating `/usr/bin/secret-tool` safely."""

    def __init__(self):
        self.items: dict[tuple[tuple[str, str], ...], bytes] = {}
        self.calls: list[dict] = []
        self.next_error: BaseException | None = None
        self.next_result: SubprocessResult | None = None

    @staticmethod
    def _parse_attrs(argv: list[str], start_idx: int) -> tuple[tuple[str, str], ...]:
        pairs = []
        i = start_idx
        while i + 1 < len(argv):
            pairs.append((argv[i], argv[i + 1]))
            i += 2
        return tuple(sorted(pairs))

    def run(
        self,
        argv,
        *,
        stdin_bytes: bytes,
        env,
        timeout_seconds: float,
        max_output_bytes: int,
        cancel_event=None,
    ) -> SubprocessResult:
        argv_list = list(argv)
        self.calls.append(
            {
                "argv": argv_list,
                "stdin_bytes": stdin_bytes,
                "env": dict(env),
                "timeout_seconds": timeout_seconds,
                "max_output_bytes": max_output_bytes,
            }
        )
        if self.next_error is not None:
            err = self.next_error
            self.next_error = None
            raise err
        if self.next_result is not None:
            res = self.next_result
            self.next_result = None
            return res

        cmd = argv_list[1]
        if cmd == "store":
            attrs = self._parse_attrs(argv_list, 3)  # skip exe, 'store', '--label=...'
            self.items[attrs] = stdin_bytes
            return SubprocessResult(returncode=0, stdout=b"", stderr=b"")
        if cmd == "lookup":
            attrs = self._parse_attrs(argv_list, 2)
            if attrs not in self.items:
                return SubprocessResult(returncode=1, stdout=b"", stderr=b"")
            return SubprocessResult(returncode=0, stdout=self.items[attrs] + b"\n", stderr=b"")
        if cmd == "clear":
            attrs = self._parse_attrs(argv_list, 2)
            self.items.pop(attrs, None)
            return SubprocessResult(returncode=0, stdout=b"", stderr=b"")
        return SubprocessResult(returncode=2, stdout=b"", stderr=b"unknown command")


def _make_fake_backend(runner: FakeLibsecretRunner | None = None, env: dict[str, str] | None = None):
    r = runner if runner is not None else FakeLibsecretRunner()
    fake_env = (
        {"DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus", "HOME": "/tmp/fakehome"}
        if env is None
        else env
    )
    backend = LinuxLibsecretBackend(
        executable_path="/usr/bin/secret-tool",
        runner=r,
        timeout_seconds=2.0,
        env_provider=lambda: fake_env,
        skip_executable_stat_check=True,
    )
    return backend, r


class TestApiSecrets(unittest.TestCase):
    def test_create_lookup_rotate_preserves_old_version_and_strict_binding(self):
        backend, runner = _make_fake_backend()
        store = SecretStore(backend=backend, service_name="ankare.test.api_provider")

        ref_v1 = store.create_secret(
            instance_id=INSTANCE_A,
            account_id=ACCOUNT_1,
            bound_origin=ORIGIN_A,
            raw_secret=CANARY_SECRET_1,
        )
        self.assertEqual(ref_v1.version, 1)
        self.assertEqual(ref_v1.masked_hint, "****ABCD")
        self.assertNotIn(CANARY_SECRET_1, str(ref_v1.to_dict()))

        # Verify subprocess hygiene: secret NEVER in argv or env, ONLY in stdin
        store_call = runner.calls[-1]
        self.assertTrue(all(CANARY_SECRET_1 not in arg for arg in store_call["argv"]))
        self.assertTrue(all(CANARY_SECRET_1 not in val for val in store_call["env"].values()))
        self.assertEqual(store_call["stdin_bytes"], CANARY_SECRET_1.encode("utf-8"))

        # Lookup v1 succeeds and SecretLease never leaks in repr/str
        with store.lookup_secret(
            ref_v1,
            expected_instance_id=INSTANCE_A,
            expected_account_id=ACCOUNT_1,
            expected_origin=ORIGIN_A,
            expected_version=1,
        ) as lease:
            self.assertNotIn(CANARY_SECRET_1, repr(lease))
            self.assertNotIn(CANARY_SECRET_1, str(lease))
            self.assertEqual(lease.reveal(), CANARY_SECRET_1)
        # Closed lease must refuse reveal
        with self.assertRaises(SecretValidationError):
            lease.reveal()

        # Rotate v1 -> v2; BOTH v1 and v2 remain resolvable independently
        ref_v2 = store.rotate_secret(
            previous_ref=ref_v1,
            expected_instance_id=INSTANCE_A,
            expected_account_id=ACCOUNT_1,
            bound_origin=ORIGIN_A,
            new_raw_secret=CANARY_SECRET_2,
        )
        self.assertEqual(ref_v2.secret_id, ref_v1.secret_id)
        self.assertEqual(ref_v2.version, 2)
        self.assertEqual(ref_v2.masked_hint, "****WXYZ")
        self.assertNotEqual(ref_v2.key_fingerprint_sha256, ref_v1.key_fingerprint_sha256)

        with store.lookup_secret(
            ref_v1,
            expected_instance_id=INSTANCE_A,
            expected_account_id=ACCOUNT_1,
            expected_origin=ORIGIN_A,
            expected_version=1,
        ) as lease_v1:
            self.assertEqual(lease_v1.reveal(), CANARY_SECRET_1)
        with store.lookup_secret(
            ref_v2,
            expected_instance_id=INSTANCE_A,
            expected_account_id=ACCOUNT_1,
            expected_origin=ORIGIN_A,
            expected_version=2,
        ) as lease_v2:
            self.assertEqual(lease_v2.reveal(), CANARY_SECRET_2)

        # Deleting v1 removes ONLY v1, leaving v2 intact
        store.delete_secret_version(
            ref_v1,
            expected_instance_id=INSTANCE_A,
            expected_account_id=ACCOUNT_1,
            expected_origin=ORIGIN_A,
        )
        with self.assertRaises(SecretNotFoundError):
            store.lookup_secret(
                ref_v1,
                expected_instance_id=INSTANCE_A,
                expected_account_id=ACCOUNT_1,
                expected_origin=ORIGIN_A,
            )
        with store.lookup_secret(
            ref_v2,
            expected_instance_id=INSTANCE_A,
            expected_account_id=ACCOUNT_1,
            expected_origin=ORIGIN_A,
        ) as lease_v2_again:
            self.assertEqual(lease_v2_again.reveal(), CANARY_SECRET_2)

    def test_binding_mismatch_rejects_wrong_instance_account_origin_version_or_service(self):
        backend, runner = _make_fake_backend()
        store = SecretStore(backend=backend, service_name="ankare.test.api_provider")
        ref = store.create_secret(
            instance_id=INSTANCE_A,
            account_id=ACCOUNT_1,
            bound_origin=ORIGIN_A,
            raw_secret=CANARY_SECRET_1,
        )
        calls_before = len(runner.calls)

        # Wrong instance
        with self.assertRaises(SecretBindingMismatchError) as c1:
            store.lookup_secret(ref, expected_instance_id=INSTANCE_B, expected_account_id=ACCOUNT_1, expected_origin=ORIGIN_A)
        self.assertEqual(c1.exception.code, "secret_instance_mismatch")

        # Wrong account
        with self.assertRaises(SecretBindingMismatchError) as c2:
            store.lookup_secret(ref, expected_instance_id=INSTANCE_A, expected_account_id=ACCOUNT_2, expected_origin=ORIGIN_A)
        self.assertEqual(c2.exception.code, "secret_account_mismatch")

        # Wrong origin
        with self.assertRaises(SecretBindingMismatchError) as c3:
            store.lookup_secret(ref, expected_instance_id=INSTANCE_A, expected_account_id=ACCOUNT_1, expected_origin=ORIGIN_B)
        self.assertEqual(c3.exception.code, "secret_origin_mismatch")

        # Wrong version
        with self.assertRaises(SecretBindingMismatchError) as c4:
            store.lookup_secret(
                ref,
                expected_instance_id=INSTANCE_A,
                expected_account_id=ACCOUNT_1,
                expected_origin=ORIGIN_A,
                expected_version=2,
            )
        self.assertEqual(c4.exception.code, "secret_version_mismatch")

        # Wrong service channel
        other_store = SecretStore(backend=backend, service_name="ankare.other.channel")
        with self.assertRaises(SecretBindingMismatchError) as c5:
            other_store.lookup_secret(ref, expected_instance_id=INSTANCE_A, expected_account_id=ACCOUNT_1, expected_origin=ORIGIN_A)
        self.assertEqual(c5.exception.code, "secret_service_mismatch")

        # None of those mismatched lookups even invoked the backend!
        self.assertEqual(len(runner.calls), calls_before)

        # Rotate across different origin without explicit allow_origin_rebind fails closed
        with self.assertRaises(SecretBindingMismatchError) as c6:
            store.rotate_secret(
                previous_ref=ref,
                expected_instance_id=INSTANCE_A,
                expected_account_id=ACCOUNT_1,
                bound_origin=ORIGIN_B,
                new_raw_secret=CANARY_SECRET_2,
                allow_origin_rebind=False,
            )
        self.assertEqual(c6.exception.code, "origin_rebind_not_authorized")

    def test_tampered_backend_payload_rejected_by_fingerprint_check(self):
        backend, runner = _make_fake_backend()
        store = SecretStore(backend=backend, service_name="ankare.test.api_provider")
        ref = store.create_secret(
            instance_id=INSTANCE_A,
            account_id=ACCOUNT_1,
            bound_origin=ORIGIN_A,
            raw_secret=CANARY_SECRET_1,
        )
        # Tamper stored bytes directly in fake backend
        for k in list(runner.items):
            runner.items[k] = CANARY_SECRET_2.encode("utf-8")
        with self.assertRaises(SecretBindingMismatchError) as ctx:
            store.lookup_secret(ref, expected_instance_id=INSTANCE_A, expected_account_id=ACCOUNT_1, expected_origin=ORIGIN_A)
        self.assertEqual(ctx.exception.code, "secret_fingerprint_mismatch")

    def test_secret_value_validation_and_masked_hint_safety(self):
        for bad in ("", "   ", " leadingspace", "trailingspace ", "has\nnewline", "has\rcr", "has\x00nul", "has\ttab", "x" * 4097, 12345):
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(SecretValidationError) as ctx:
                    validate_secret_value(bad)
                if isinstance(bad, str) and len(bad) >= 5:
                    self.assertNotIn(bad, str(ctx.exception))

        # Short key (<16 chars) reveals ZERO characters
        self.assertEqual(build_masked_hint("short-key-123"), "****REDACTED")
        # Long key with unsafe tail characters reveals ZERO characters
        self.assertEqual(build_masked_hint("long-synthetic-key-with-tail!@#$"), "****REDACTED")
        # Long key with safe tail shows only last 4 chars
        self.assertEqual(build_masked_hint(CANARY_SECRET_1), "****ABCD")

    def test_backend_error_classification_and_malicious_stderr_redaction(self):
        backend, runner = _make_fake_backend()
        store = SecretStore(backend=backend, service_name="ankare.test.api_provider")

        cases = [
            (
                b"secret-tool: Cannot unlock default keyring while storing " + CANARY_SECRET_1.encode(),
                SecretBackendLockedError,
                "keyring_locked",
            ),
            (
                b"secret-tool: User dismissed prompt for key " + CANARY_SECRET_1.encode(),
                SecretBackendCancelledError,
                "keyring_cancelled",
            ),
            (
                b"secret-tool: Cannot autolaunch D-Bus without X11; secret=" + CANARY_SECRET_1.encode(),
                SecretBackendUnavailableError,
                "keyring_service_unavailable",
            ),
            (
                b"malicious backend echoed raw key: " + CANARY_SECRET_1.encode(),
                SecretBackendUnavailableError,
                "backend_command_failed",
            ),
        ]
        for stderr_payload, exc_type, expected_code in cases:
            with self.subTest(code=expected_code):
                runner.next_result = SubprocessResult(returncode=1, stdout=b"", stderr=stderr_payload)
                with self.assertRaises(exc_type) as ctx:
                    store.create_secret(
                        instance_id=INSTANCE_A,
                        account_id=ACCOUNT_1,
                        bound_origin=ORIGIN_A,
                        raw_secret=CANARY_SECRET_1,
                    )
                exc = ctx.exception
                self.assertEqual(exc.code, expected_code)
                self.assertIsNone(exc.__cause__)
                self.assertIsNone(exc.__context__)
                rendered = f"{exc}\n{repr(exc)}\n{traceback.format_exc()}"
                self.assertNotIn(CANARY_SECRET_1, rendered)

    def test_unavailable_dbus_and_unsafe_or_missing_executable_fail_closed(self):
        # Missing D-Bus session
        backend_no_dbus, _ = _make_fake_backend(env={})
        avail = backend_no_dbus.check_availability()
        self.assertFalse(avail.available)
        self.assertEqual(avail.status_code, "dbus_session_unavailable")
        store = SecretStore(backend=backend_no_dbus, service_name="ankare.test.api_provider")
        with self.assertRaises(SecretBackendUnavailableError) as ctx:
            store.create_secret(instance_id=INSTANCE_A, account_id=ACCOUNT_1, bound_origin=ORIGIN_A, raw_secret=CANARY_SECRET_1)
        self.assertEqual(ctx.exception.code, "dbus_session_unavailable")

        # Missing binary path
        with tempfile.TemporaryDirectory() as tmp:
            missing_exe = str(Path(tmp) / "no-such-secret-tool")
            b_missing = LinuxLibsecretBackend(executable_path=missing_exe, env_provider=lambda: {"DBUS_SESSION_BUS_ADDRESS": "unix:path=/tmp/x"})
            self.assertEqual(b_missing.check_availability().status_code, "backend_binary_missing")

            # World-writable executable refused
            unsafe_exe = Path(tmp) / "unsafe-tool"
            unsafe_exe.write_text("#!/bin/sh\nexit 0\n")
            unsafe_exe.chmod(0o777)
            b_unsafe = LinuxLibsecretBackend(executable_path=str(unsafe_exe), env_provider=lambda: {"DBUS_SESSION_BUS_ADDRESS": "unix:path=/tmp/x"})
            self.assertEqual(b_unsafe.check_availability().status_code, "backend_binary_unsafe")

    def test_windows_dpapi_seam_and_unsupported_platforms_fail_closed(self):
        win_backend = default_secret_backend(platform_name="win32")
        self.assertIsInstance(win_backend, WindowsDpapiSecretBackendSeam)
        self.assertFalse(win_backend.check_availability().available)
        win_store = SecretStore(backend=win_backend, service_name="ankare.test.api_provider")
        with self.assertRaises(SecretBackendUnavailableError) as ctx_w:
            win_store.create_secret(instance_id=INSTANCE_A, account_id=ACCOUNT_1, bound_origin=ORIGIN_A, raw_secret=CANARY_SECRET_1)
        self.assertEqual(ctx_w.exception.code, "windows_dpapi_not_implemented_in_phase1a")

        mac_backend = default_secret_backend(platform_name="darwin")
        self.assertIsInstance(mac_backend, UnsupportedPlatformSecretBackend)
        self.assertFalse(mac_backend.check_availability().available)

    def test_hardened_subprocess_runner_real_stdin_env_sanitization_timeout_and_cancel(self):
        """Non-vacuous test of HardenedSubprocessRunner using a temporary fake Python helper (NEVER real keyring)."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            helper = tmp_path / "fake_secret_helper.py"
            pid_file = tmp_path / "child.pid"
            env_dump = tmp_path / "env_keys.txt"
            stdin_echo = tmp_path / "stdin_seen.txt"

            helper.write_text(
                f"#!{sys.executable}\n"
                "import os, sys, time\n"
                "mode = sys.argv[1]\n"
                f"open({str(pid_file)!r}, 'w').write(str(os.getpid()))\n"
                f"open({str(env_dump)!r}, 'w').write('\\n'.join(sorted(os.environ.keys())))\n"
                "data = sys.stdin.read()\n"
                "if mode == 'store':\n"
                f"    open({str(stdin_echo)!r}, 'w').write(data)\n"
                "    sys.exit(0)\n"
                "if mode == 'hang':\n"
                "    time.sleep(30)\n"
                "if mode == 'echo_fail':\n"
                "    sys.stderr.write('secret-tool error echoing ' + data)\n"
                "    sys.exit(1)\n"
            )
            helper.chmod(0o700)

            runner = HardenedSubprocessRunner()

            # 1) Verify real stdin pipe + sanitized env (sensitive caller env var NOT leaked to child!)
            with patch.dict(
                os.environ,
                {
                    "DBUS_SESSION_BUS_ADDRESS": "unix:path=/tmp/fake-dbus",
                    "SUPER_SECRET_CALLER_TOKEN": "must-never-be-inherited",
                    "LD_PRELOAD": "/tmp/evil.so",
                },
                clear=False,
            ):
                backend = LinuxLibsecretBackend(
                    executable_path=str(helper),
                    runner=runner,
                    timeout_seconds=2.0,
                )
                store = SecretStore(backend=backend, service_name="ankare.test.api_provider")
                store.create_secret(
                    instance_id=INSTANCE_A,
                    account_id=ACCOUNT_1,
                    bound_origin=ORIGIN_A,
                    raw_secret=CANARY_SECRET_1,
                )
            self.assertEqual(stdin_echo.read_text(), CANARY_SECRET_1)
            seen_env_keys = set(env_dump.read_text().splitlines())
            self.assertNotIn("SUPER_SECRET_CALLER_TOKEN", seen_env_keys)
            self.assertNotIn("LD_PRELOAD", seen_env_keys)
            self.assertIn("DBUS_SESSION_BUS_ADDRESS", seen_env_keys)

            # 2) Verify timeout kills child process cleanly (no lingering process)
            t0 = time.monotonic()
            with self.assertRaises(SecretBackendTimeoutError) as ctx_to:
                runner.run(
                    [str(helper), "hang"],
                    stdin_bytes=b"",
                    env={"PATH": "/usr/bin"},
                    timeout_seconds=0.2,
                    max_output_bytes=4096,
                )
            elapsed = time.monotonic() - t0
            self.assertEqual(ctx_to.exception.code, "backend_timeout")
            self.assertLess(elapsed, 2.0)
            hung_pid = int(pid_file.read_text().strip())
            # Verify killed PID no longer exists
            with self.assertRaises(ProcessLookupError):
                os.kill(hung_pid, 0)

            # 3) Verify cancel_event kills child process cleanly
            cancel_ev = threading.Event()
            timer = threading.Timer(0.15, cancel_ev.set)
            timer.start()
            try:
                with self.assertRaises(SecretBackendCancelledError):
                    runner.run(
                        [str(helper), "hang"],
                        stdin_bytes=b"",
                        env={"PATH": "/usr/bin"},
                        timeout_seconds=5.0,
                        max_output_bytes=4096,
                        cancel_event=cancel_ev,
                    )
            finally:
                timer.cancel()

    def test_dynamic_service_name_dev_vs_stable_and_redaction(self):
        with patch.dict(os.environ, {"REHKC_CHANNEL": "dev"}, clear=False):
            self.assertEqual(default_service_name(), DEFAULT_DEV_SERVICE_NAME)
        with patch.dict(os.environ, {"REHKC_CHANNEL": "", "REHKC_CONFIG_DIR": "/home/u/.config/ankare-dev"}, clear=False):
            self.assertEqual(default_service_name(), DEFAULT_DEV_SERVICE_NAME)
        with patch.dict(os.environ, {"REHKC_CHANNEL": "", "REHKC_CONFIG_DIR": ""}, clear=False):
            self.assertEqual(default_service_name(), DEFAULT_STABLE_SERVICE_NAME)

        raw_log = f"Authorization: Bearer {CANARY_SECRET_1} x-api-key: {CANARY_SECRET_2}"
        scrubbed = redact_text(raw_log, known_secrets=(CANARY_SECRET_1, CANARY_SECRET_2))
        self.assertNotIn(CANARY_SECRET_1, scrubbed)
        self.assertNotIn(CANARY_SECRET_2, scrubbed)
        self.assertIn("[REDACTED]", scrubbed)


if __name__ == "__main__":
    unittest.main()
