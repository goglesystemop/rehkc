"""Phase 1C tests: GATE-1C-03 authoritative SQLite SecretReferenceGuard, crash recovery, and cross-process races.

Strictly offline using temporary directories, SQLite DBs, and persistent file-backed fake keyring under /tmp.
Zero real OS keyring calls, zero real API calls, zero user config touches.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

_APP_DIR = str(Path(__file__).resolve().parents[1] / "app")
if _APP_DIR not in sys.path:
    sys.path.insert(0, _APP_DIR)

from rea_api_provider_registry import (
    ApiProviderRegistry,
    ModelCapabilities,
    RegistryActiveReferenceError,
    RegistryCorruptError,
)
from rea_api_provider_runtime import (
    ApiProviderRuntimeContext,
    SqliteSecretReferenceGuard,
    api_provider_runtime_scope,
    build_api_provider_profile,
)
from rea_api_secrets import LinuxLibsecretBackend, SecretStore, SubprocessResult
from rea_api_url_policy import LOCAL_ACCESS_SCOPE_LOOPBACK, NetworkPolicy
from rea_durable_analysis import configuration_for, local_authority, registry_for
from rea_model_capabilities import LEGACY
from rea_operations import fingerprint
from rea_orchestrator import EvidenceStore
from rea_quality_routing import register_routing_operations
from rea_role_policy import AUTHORITY, ROLES, SCHEMA as ROLE_POLICY_SCHEMA, make_roles, reassign_role_model
from rea_run_coordinator import RunCoordinator

_CANARY_V1 = "sk-p1c-guard-v1-" + "1" * 20 + "AAAA"
_CANARY_V2 = "sk-p1c-guard-v2-" + "2" * 20 + "BBBB"
_CANARY_OTHER = "sk-p1c-guard-other-" + "3" * 18 + "CCCC"
_CANARY_ORPHAN = "sk-p1c-guard-orphan-" + "4" * 18 + "DDDD"


class PersistentFileFakeLibsecretRunner:
    """Disk-backed fake libsecret runner inside /tmp for cross-process crash and concurrency probes."""

    def __init__(self, state_file: Path):
        self.state_file = Path(state_file)
        self.calls: list[str] = []

    @staticmethod
    def _key(argv: list[str], start: int) -> str:
        pairs = []
        i = start
        while i + 1 < len(argv):
            pairs.append((argv[i], argv[i + 1]))
            i += 2
        return json.dumps(sorted(pairs), separators=(",", ":"))

    def _load(self) -> dict[str, str]:
        if not self.state_file.exists():
            return {}
        return json.loads(self.state_file.read_text(encoding="utf-8"))

    def _save(self, items: dict[str, str]) -> None:
        tmp = self.state_file.with_suffix(".tmp." + str(os.getpid()))
        tmp.write_text(json.dumps(items, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.state_file)

    @property
    def items(self) -> dict[str, str]:
        return self._load()

    def run(self, argv, *, stdin_bytes, env, timeout_seconds, max_output_bytes, cancel_event=None):
        argv_list = list(argv)
        cmd = argv_list[1]
        self.calls.append(cmd)
        items = self._load()
        if cmd == "store":
            items[self._key(argv_list, 3)] = stdin_bytes.decode("utf-8")
            self._save(items)
            return SubprocessResult(returncode=0, stdout=b"", stderr=b"")
        if cmd == "lookup":
            k = self._key(argv_list, 2)
            if k not in items:
                return SubprocessResult(returncode=1, stdout=b"", stderr=b"")
            return SubprocessResult(returncode=0, stdout=(items[k] + "\n").encode("utf-8"), stderr=b"")
        if cmd == "clear":
            items.pop(self._key(argv_list, 2), None)
            self._save(items)
            return SubprocessResult(returncode=0, stdout=b"", stderr=b"")
        return SubprocessResult(returncode=2, stdout=b"", stderr=b"unknown")


def _make_persistent_store(state_file: Path) -> tuple[SecretStore, PersistentFileFakeLibsecretRunner]:
    runner = PersistentFileFakeLibsecretRunner(state_file)
    backend = LinuxLibsecretBackend(
        executable_path="/usr/bin/secret-tool",
        runner=runner,
        timeout_seconds=2.0,
        env_provider=lambda: {"DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus"},
        skip_executable_stat_check=True,
    )
    return SecretStore(backend=backend, service_name="ankare.test1c.guard"), runner


def _make_role_policy(target_sha: str, prof: dict) -> dict:
    pid = fingerprint(prof)
    return {
        "schema": ROLE_POLICY_SCHEMA,
        "target_sha256": target_sha,
        "authority": copy.deepcopy(AUTHORITY),
        "transfer": {"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True},
        "profiles": {pid: prof},
        "roles": {
            r: {
                "profile": pid,
                "mode": "manual",
                "locked": True,
                "reasoning": copy.deepcopy(LEGACY),
                "calls": 2,
                "full_intervention": False,
                "rule": "manual-pinned",
            }
            for r in ROLES
        },
    }


def _create_dummy_target(root: Path) -> tuple[Path, str]:
    target = root / "dummy.bin"
    target.write_bytes(b"\x7fELF" + b"\x00" * 64)
    return target, hashlib.sha256(target.read_bytes()).hexdigest()


class TestGate1C03SqliteSecretReferenceGuard(unittest.TestCase):
    """Authoritative SQLite SecretReferenceGuard lifecycle, fail-closed integrity, crash & race probes."""

    def _bootstrap(self, root: Path):
        reg_dir = root / "reg"
        db_path = root / "state.sqlite"
        kr_path = root / "fake_keyring.json"
        target, sha = _create_dummy_target(root)

        # Initialize an empty valid SQLite EvidenceStore + TaskStore schema
        es = EvidenceStore(db_path)
        from rea_task_store import TaskStore
        TaskStore(es)
        es.close()

        store, runner = _make_persistent_store(kr_path)
        guard = SqliteSecretReferenceGuard([db_path], registry_dir=reg_dir)
        reg = ApiProviderRegistry(directory=reg_dir, secret_store=store, reference_guard=guard)
        pol = NetworkPolicy(require_https=True, local_http_opt_in=False, local_access_scope=LOCAL_ACCESS_SCOPE_LOOPBACK)
        inst, _ = reg.create_provider_instance(display_name="Guard Prov", base_url="https://127.0.0.1:19443/v1", network_policy=pol)
        acct1, _ = reg.create_account(instance_id=inst.instance_id, display_label="Acct 1", raw_secret=_CANARY_V1)
        acct2, _ = reg.create_account(instance_id=inst.instance_id, display_label="Acct 2", raw_secret=_CANARY_OTHER)
        caps = ModelCapabilities(
            context_window_tokens=16384,
            context_window_provenance="user_declared",
            max_output_tokens=1024,
            max_output_provenance="user_declared",
            structured_output_mode="json_schema_strict",
            structured_output_provenance="user_declared",
        )
        reg.add_manual_model(instance_id=inst.instance_id, account_id=acct1.account_id, raw_model_id="org/M1", enabled_for_roles=True, capabilities=caps)
        _, snap = reg.add_manual_model(instance_id=inst.instance_id, account_id=acct2.account_id, raw_model_id="org/M1", enabled_for_roles=True, capabilities=caps)
        return reg_dir, db_path, kr_path, target, sha, store, runner, guard, reg, snap, inst, acct1, acct2

    def _start_run(self, target: Path, sha: str, db_path: Path, reg_dir: Path, reg: ApiProviderRegistry, prof: dict):
        policy = _make_role_policy(sha, prof)
        rt_ctx = ApiProviderRuntimeContext(registries={reg_dir: reg})
        with api_provider_runtime_scope(rt_ctx):
            roles, _ = make_roles(policy, sha)
            op_reg = registry_for(model=roles)
            register_routing_operations(op_reg, receipt_version=2)
            cfg = dict(configuration_for(model=roles, goal="Guard test"), role_policy=policy, role_models=roles.pin)
            es = EvidenceStore(db_path)
            coord = RunCoordinator(target, es, op_reg, local_authority(op_reg), configuration=cfg, budgets={"model_calls": 12})
            return es, coord

    def test_active_rotated_completed_cancelled_and_override_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reg_dir, db_path, kr_path, target, sha, store, runner, guard, reg, snap, inst, acct1, acct2 = self._bootstrap(root)
            prof1 = build_api_provider_profile(
                snap, registry_dir=reg_dir, instance_id=inst.instance_id, account_id=acct1.account_id, raw_model_id="org/M1"
            )
            prof2 = build_api_provider_profile(
                snap, registry_dir=reg_dir, instance_id=inst.instance_id, account_id=acct2.account_id, raw_model_id="org/M1"
            )

            # 1) Active run pins acct1 v1 -> blocks delete_instance, delete_account, and purge of v1 after rotation!
            es, coord = self._start_run(target, sha, db_path, reg_dir, reg, prof1)
            run_id = coord.run_id
            try:
                chk_i = guard.is_instance_in_use(inst.instance_id)
                self.assertTrue(chk_i.verified and chk_i.in_use)
                self.assertEqual(chk_i.active_run_ids, (run_id,))

                chk_a = guard.is_account_in_use(inst.instance_id, acct1.account_id)
                self.assertTrue(chk_a.verified and chk_a.in_use)

                # Rotate acct1 v1 -> v2 while run is active
                acct1_rot, _ = reg.rotate_account_secret(acct1.account_id, new_raw_secret=_CANARY_V2)
                self.assertEqual(acct1_rot.secret_ref.version, 2)

                # Guard protects v1 (active run), v2 (active current registry), AND acct2's secret!
                self.assertTrue(guard.is_secret_version_in_use(acct1.secret_ref.secret_id, 1).in_use)
                self.assertTrue(guard.is_secret_version_in_use(acct1.secret_ref.secret_id, 2).in_use)
                self.assertTrue(guard.is_secret_version_in_use(acct2.secret_ref.secret_id, 1).in_use)

                with self.assertRaises(RegistryActiveReferenceError):
                    reg.delete_account(acct1.account_id, purge_secrets=True)
                with self.assertRaises(RegistryActiveReferenceError):
                    reg.delete_provider_instance(inst.instance_id, purge_secrets=True)
                with self.assertRaises(RegistryActiveReferenceError):
                    reg.purge_retained_secret_version(acct1.account_id, secret_id=acct1.secret_ref.secret_id, version=1)
            finally:
                # Close as paused (still active/resumable -> MUST STILL BLOCK!)
                coord.close(completed=False, reason="paused for reassignment")
                es.close()

            self.assertTrue(guard.is_secret_version_in_use(acct1.secret_ref.secret_id, 1).in_use)

            # 2) Operator reassigns critic role on paused run to acct2 -> now acct2 is ALSO protected via role-overrides checkpoint!
            reassign_role_model(db_path, run_id, "critic", prof2, reason="operator switch")
            chk_a2 = guard.is_account_in_use(inst.instance_id, acct2.account_id)
            self.assertTrue(chk_a2.verified and chk_a2.in_use)
            self.assertEqual(chk_a2.active_run_ids, (run_id,))
            with self.assertRaises(RegistryActiveReferenceError):
                reg.delete_account(acct2.account_id, purge_secrets=True)

            # 3) Mark run cancelled with a pending unknown task -> MUST STILL BLOCK!
            es2 = EvidenceStore(db_path)
            try:
                from rea_task_store import TaskStore
                ts = TaskStore(es2)
                ts.db.execute(
                    "INSERT INTO durable_tasks VALUES(?,?,?,?,?,?,1,NULL,'in-flight')",
                    (run_id, "routing-v2/" + "a" * 64, "{}", "0" * 64, "idem1", "unknown"),
                )
                ts.db.execute("UPDATE durable_runs SET state='cancelled', owner=NULL WHERE id=?", (run_id,))
                ts.db.commit()
            finally:
                es2.close()
            self.assertTrue(guard.is_secret_version_in_use(acct1.secret_ref.secret_id, 1).in_use)

            # 4) Settle cancelled run (no running/unknown/approval_required tasks) -> v1 retained can now be purged, v2 stays!
            es3 = EvidenceStore(db_path)
            try:
                from rea_task_store import TaskStore
                ts = TaskStore(es3)
                ts.db.execute("UPDATE durable_tasks SET state='completed' WHERE run=?", (run_id,))
                ts.db.commit()
            finally:
                es3.close()

            self.assertFalse(guard.is_secret_version_in_use(acct1.secret_ref.secret_id, 1).in_use)
            self.assertTrue(guard.is_secret_version_in_use(acct1.secret_ref.secret_id, 2).in_use)
            outcome, _ = reg.purge_retained_secret_version(
                acct1.account_id, secret_id=acct1.secret_ref.secret_id, version=1
            )
            self.assertEqual(outcome.status, "purged")
            # Active v2 secret and acct2 secret remain completely intact!
            self.assertIn(_CANARY_V2, runner.items.values())
            self.assertIn(_CANARY_OTHER, runner.items.values())
            self.assertNotIn(_CANARY_V1, runner.items.values())

            # 5) Cleanly completed run: retain_completed_runs=True blocks, retain_completed_runs=False permits!
            es4 = EvidenceStore(db_path)
            try:
                from rea_task_store import TaskStore
                ts = TaskStore(es4)
                ts.db.execute("UPDATE durable_runs SET state='completed', owner=NULL WHERE id=?", (run_id,))
                ts.db.commit()
            finally:
                es4.close()
            guard_retain = SqliteSecretReferenceGuard([db_path], registry_dir=reg_dir, retain_completed_runs=True)
            res_ret = guard_retain.is_account_in_use(inst.instance_id, acct1.account_id)
            self.assertTrue(res_ret.verified and res_ret.in_use)
            self.assertEqual(res_ret.retained_run_ids, (run_id,))
            self.assertFalse(guard.is_account_in_use(inst.instance_id, acct1.account_id).in_use)

    def test_fail_closed_on_incomplete_missing_corrupt_symlink_view_or_tampered_db(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reg_dir, db_path, kr_path, target, sha, store, runner, guard, reg, snap, inst, acct1, _ = self._bootstrap(root)

            # 1) scope_complete=False -> fail closed
            g_inc = SqliteSecretReferenceGuard([db_path], registry_dir=reg_dir, scope_complete=False)
            r = g_inc.is_secret_version_in_use(acct1.secret_ref.secret_id, 1)
            self.assertFalse(r.verified)
            self.assertTrue(r.in_use)
            self.assertEqual(r.reason, "incomplete_database_scope")

            # 2) empty DB list -> fail closed
            g_empty = SqliteSecretReferenceGuard([], registry_dir=reg_dir)
            r_emp = g_empty.is_instance_in_use(inst.instance_id)
            self.assertFalse(r_emp.verified)
            self.assertTrue(r_emp.in_use)

            # 3) missing DB -> fail closed
            g_miss = SqliteSecretReferenceGuard([root / "missing.sqlite"], registry_dir=reg_dir)
            r_miss = g_miss.is_instance_in_use(inst.instance_id)
            self.assertFalse(r_miss.verified)
            self.assertTrue(r_miss.in_use)
            self.assertEqual(r_miss.reason, "state_db_missing")

            # 4) symlink DB -> fail closed
            sym = root / "symlink.sqlite"
            sym.symlink_to(db_path)
            g_sym = SqliteSecretReferenceGuard([sym], registry_dir=reg_dir)
            r_sym = g_sym.is_instance_in_use(inst.instance_id)
            self.assertFalse(r_sym.verified)
            self.assertTrue(r_sym.in_use)
            self.assertEqual(r_sym.reason, "state_db_symlink_rejected")

            # 5) corrupt / garbage DB -> fail closed
            corrupt = root / "corrupt.sqlite"
            corrupt.write_bytes(b"NOT A VALID SQLITE DATABASE FILE")
            g_cor = SqliteSecretReferenceGuard([corrupt], registry_dir=reg_dir)
            r_cor = g_cor.is_instance_in_use(inst.instance_id)
            self.assertFalse(r_cor.verified)
            self.assertTrue(r_cor.in_use)

            # 6) unknown / missing schema DB -> fail closed
            empty_sql = root / "empty_schema.sqlite"
            c = sqlite3.connect(empty_sql)
            c.execute("CREATE TABLE unrelated (x INT)")
            c.commit()
            c.close()
            os.chmod(empty_sql, 0o600)
            g_unk = SqliteSecretReferenceGuard([empty_sql], registry_dir=reg_dir)
            r_unk = g_unk.is_instance_in_use(inst.instance_id)
            self.assertFalse(r_unk.verified)
            self.assertTrue(r_unk.in_use)
            self.assertEqual(r_unk.reason, "state_db_unknown_or_incomplete_schema")

            # 7) view spoofing durable_runs -> fail closed
            view_db = root / "view_spoof.sqlite"
            c2 = sqlite3.connect(view_db)
            c2.execute("CREATE VIEW durable_runs AS SELECT 1 AS id")
            c2.commit()
            c2.close()
            os.chmod(view_db, 0o600)
            g_view = SqliteSecretReferenceGuard([view_db], registry_dir=reg_dir)
            r_view = g_view.is_instance_in_use(inst.instance_id)
            self.assertFalse(r_view.verified)
            self.assertTrue(r_view.in_use)
            self.assertEqual(r_view.reason, "state_db_view_spoofing_detected")

            # 8) tampered durable_runs config digest -> fail closed
            prof1 = build_api_provider_profile(
                snap, registry_dir=reg_dir, instance_id=inst.instance_id, account_id=acct1.account_id, raw_model_id="org/M1"
            )
            es, coord = self._start_run(target, sha, db_path, reg_dir, reg, prof1)
            rid = coord.run_id
            coord.close(completed=False)
            es.close()
            c3 = sqlite3.connect(db_path)
            c3.execute("UPDATE durable_runs SET config=? WHERE id=?", ("f" * 64, rid))
            c3.commit()
            c3.close()
            r_tamp = guard.is_instance_in_use(inst.instance_id)
            self.assertFalse(r_tamp.verified)
            self.assertTrue(r_tamp.in_use)
            self.assertEqual(r_tamp.reason, "state_db_run_config_digest_mismatch")

            # Inspect report surfaces actionable safe diagnostics without secrets
            rep = guard.inspect_references()
            self.assertFalse(rep["verified"])
            self.assertEqual(rep["reason"], "state_db_run_config_digest_mismatch")
            self.assertNotIn(_CANARY_V1, json.dumps(rep))

    def test_subprocess_crash_orphan_reconcile_and_cross_process_run_vs_purge_race(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reg_dir, db_path, kr_path, target, sha, store, runner, guard, reg, snap, inst, acct1, _ = self._bootstrap(root)
            app_dir = str(Path(__file__).resolve().parent.parent / "app")
            tests_dir = str(Path(__file__).resolve().parent)

            # PART A: Real subprocess crash via os._exit(9) after secret write BEFORE registry commit
            crash_script = f"""
import os, sys
from pathlib import Path
sys.path[:0] = [{app_dir!r}, {tests_dir!r}]
from rea_api_provider_registry import ApiProviderRegistry
from test_api_provider_phase1c_reference_guard import _make_persistent_store

class CrashHook:
    def before_temp_replace(self, tmp_path, dst_path):
        os._exit(9)

store, _ = _make_persistent_store(Path({str(kr_path)!r}))
reg = ApiProviderRegistry(directory=Path({str(reg_dir)!r}), secret_store=store, commit_fault_hook=CrashHook())
reg.rotate_account_secret({acct1.account_id!r}, new_raw_secret={_CANARY_ORPHAN!r})
"""
            proc = subprocess.run([sys.executable, "-c", crash_script], capture_output=True, text=True, timeout=15)
            self.assertEqual(proc.returncode, 9)
            self.assertIn(_CANARY_ORPHAN, runner.items.values())
            self.assertIn(_CANARY_V1, runner.items.values())

            # Read-only inspection performs ZERO keyring calls & ZERO disk writes
            calls_before = len(runner.calls)
            j_path = reg_dir / "reconciliation_journal.json"
            j_bytes_before = j_path.read_bytes()
            report = reg.inspect_reconciliation_status()
            self.assertEqual(len(runner.calls), calls_before)
            self.assertEqual(j_path.read_bytes(), j_bytes_before)
            self.assertEqual(report.known_uncommitted_count, 1)
            self.assertEqual(report.uncertain_count, 0)

            # Explicit reconcile with authoritative SqliteSecretReferenceGuard purges ONLY the uncommitted orphan
            out1 = reg.reconcile_journal(purge_uncommitted_orphans=True)
            self.assertTrue(out1.recovery_complete)
            self.assertEqual(len(out1.purged_uncommitted_refs), 1)
            self.assertNotIn(_CANARY_ORPHAN, runner.items.values())
            self.assertIn(_CANARY_V1, runner.items.values(), "Active v1 key MUST remain intact!")

            # Idempotent second reconcile
            out2 = reg.reconcile_journal(purge_uncommitted_orphans=True)
            self.assertTrue(out2.recovery_complete)
            self.assertEqual(len(out2.purged_uncommitted_refs), 0)

            # PART B: Real cross-process concurrency probe:
            # Rotate v1 -> v2, then race Subprocess 1 (creating a new RunCoordinator pinning v1)
            # against Subprocess 2 (purging retained v1 with SqliteSecretReferenceGuard)!
            reg.rotate_account_secret(acct1.account_id, new_raw_secret=_CANARY_V2)
            prof_v1 = build_api_provider_profile(
                snap, registry_dir=reg_dir, instance_id=inst.instance_id, account_id=acct1.account_id, raw_model_id="org/M1"
            )
            prof_file = root / "prof_v1.json"
            prof_file.write_text(json.dumps(prof_v1), encoding="utf-8")
            barrier_file = root / "go.flag"

            worker_run_code = f"""
import json, sys, time
from pathlib import Path
sys.path[:0] = [{app_dir!r}, {tests_dir!r}]
from rea_api_provider_registry import ApiProviderRegistry
from rea_api_provider_runtime import ApiProviderRuntimeContext, api_provider_runtime_scope
from rea_durable_analysis import configuration_for, local_authority, registry_for
from rea_orchestrator import EvidenceStore
from rea_quality_routing import register_routing_operations
from rea_role_policy import make_roles
from rea_run_coordinator import RunCoordinator
from test_api_provider_phase1c_reference_guard import _make_persistent_store, _make_role_policy

prof = json.loads(Path({str(prof_file)!r}).read_text())
store, _ = _make_persistent_store(Path({str(kr_path)!r}))
reg = ApiProviderRegistry(directory=Path({str(reg_dir)!r}), secret_store=store)
policy = _make_role_policy({sha!r}, prof)
rt_ctx = ApiProviderRuntimeContext(registries={{Path({str(reg_dir)!r}): reg}})

while not Path({str(barrier_file)!r}).exists():
    time.sleep(0.005)

try:
    with api_provider_runtime_scope(rt_ctx):
        roles, _ = make_roles(policy, {sha!r})
        op_reg = registry_for(model=roles)
        register_routing_operations(op_reg, receipt_version=2)
        cfg = dict(configuration_for(model=roles, goal="race"), role_policy=policy, role_models=roles.pin)
        es = EvidenceStore(Path({str(db_path)!r}))
        coord = RunCoordinator(Path({str(target)!r}), es, op_reg, local_authority(op_reg), configuration=cfg)
        rid = coord.run_id
        coord.close(completed=False, reason="race_created")
        es.close()
    print(json.dumps({{"outcome": "run_created", "run_id": rid}}))
except Exception as exc:
    print(json.dumps({{"outcome": "run_rejected", "error": type(exc).__name__, "detail": str(exc)}}))
"""

            worker_purge_code = f"""
import json, sys, time
from pathlib import Path
sys.path[:0] = [{app_dir!r}, {tests_dir!r}]
from rea_api_provider_registry import ApiProviderRegistry
from rea_api_provider_runtime import SqliteSecretReferenceGuard
from test_api_provider_phase1c_reference_guard import _make_persistent_store

store, _ = _make_persistent_store(Path({str(kr_path)!r}))
guard = SqliteSecretReferenceGuard([Path({str(db_path)!r})], registry_dir=Path({str(reg_dir)!r}))
reg = ApiProviderRegistry(directory=Path({str(reg_dir)!r}), secret_store=store, reference_guard=guard)

while not Path({str(barrier_file)!r}).exists():
    time.sleep(0.005)

try:
    out, _ = reg.purge_retained_secret_version({acct1.account_id!r}, secret_id={acct1.secret_ref.secret_id!r}, version=1)
    print(json.dumps({{"outcome": "purged", "status": out.status}}))
except Exception as exc:
    print(json.dumps({{"outcome": "purge_blocked", "error": type(exc).__name__, "detail": str(exc)}}))
"""

            p_run = subprocess.Popen([sys.executable, "-c", worker_run_code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            p_purge = subprocess.Popen([sys.executable, "-c", worker_purge_code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            barrier_file.write_text("go", encoding="utf-8")
            out_run, err_run = p_run.communicate(timeout=20)
            out_purge, err_purge = p_purge.communicate(timeout=20)
            self.assertEqual(p_run.returncode, 0, f"run worker failed: {err_run}")
            self.assertEqual(p_purge.returncode, 0, f"purge worker failed: {err_purge}")

            res_run = json.loads(out_run.strip())
            res_purge = json.loads(out_purge.strip())

            # Mutual exclusion invariant: NEVER BOTH run_created AND purged!
            self.assertFalse(
                res_run["outcome"] == "run_created" and res_purge["outcome"] == "purged",
                f"RACE VIOLATION: both run_created and purged succeeded! run={res_run}, purge={res_purge}",
            )
            if res_run["outcome"] == "run_created":
                self.assertEqual(res_purge["outcome"], "purge_blocked")
                self.assertIn(_CANARY_V1, runner.items.values(), "Active run's pinned v1 key MUST still exist!")
            else:
                self.assertEqual(res_run["outcome"], "run_rejected")
                self.assertEqual(res_purge["outcome"], "purged")
                self.assertNotIn(_CANARY_V1, runner.items.values())
            # Active v2 key is ALWAYS preserved regardless of race order!
            self.assertIn(_CANARY_V2, runner.items.values())


if __name__ == "__main__":
    unittest.main()
