#!/usr/bin/env python3
"""Read-only SQLite post-run summary exporter for Windows LAB PE acceptance runs.

Addresses AUDIT-FINDING-02 without modifying any historical archive:
- Queries the authoritative AnkaRe SQLite schema (evidence.timestamp_ns,
  durable_events.event/payload/utc, durable_runs, durable_tasks,
  durable_attempts, durable_checkpoints).
- Opens SQLite strictly read-only (`file:...?mode=ro`, uri=True) and verifies
  input SHA-256 invariance before and after export.
- Enforces `PRAGMA integrity_check == ok`, schema table/column validation,
  per-row evidence/checkpoint SHA-256 integrity, and `rehkc_goal_state.read_state`.
- Fails closed (raises SqliteExportError / non-zero exit) on any DB integrity,
  schema, digest, or output write error; never reports a failed export as success.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "app") not in sys.path:
    sys.path.insert(0, str(ROOT / "app"))

from rea_task_store import journal_schema_ready
from rehkc_goal_state import read_state

EXPORT_SCHEMA = "ankare.winlab-sqlite-export/2"

REQUIRED_COLUMNS = {
    "durable_runs": (
        "id", "target", "config", "document", "state", "owner",
        "fence", "heartbeat", "created", "deadline", "budgets", "consumed",
    ),
    "durable_tasks": (
        "run", "id", "spec", "digest", "idem", "state", "attempts", "receipt", "error",
    ),
    "durable_attempts": (
        "run", "task", "attempt", "fence", "state", "started", "ended", "error",
    ),
    "durable_events": (
        "seq", "run", "task", "event", "payload", "utc",
    ),
    "durable_checkpoints": (
        "run", "key", "revision", "payload", "digest",
    ),
    "evidence": (
        "id", "run", "target", "agent", "kind", "payload", "parents",
        "digest", "timestamp_ns", "thread_id",
    ),
}


class SqliteExportError(RuntimeError):
    """Fail-closed error raised whenever SQLite export or verification fails."""


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _parse_json_strict(raw, context: str):
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise SqliteExportError(f"Expected JSON text for {context}")
    try:
        return json.loads(raw)
    except (ValueError, TypeError) as exc:
        raise SqliteExportError(f"Invalid JSON in {context}: {exc}") from exc


def _atomic_write_json(path: Path, data) -> None:
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    try:
        encoded = json.dumps(data, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
        with tmp.open("w", encoding="utf-8") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def export_run_sqlite(
    state_db,
    out_dir=None,
    *,
    expected_run_id: str | None = None,
    expected_target_sha256: str | None = None,
) -> dict:
    """Validate and export a durable AnkaRe state.sqlite strictly read-only."""
    db_path = Path(state_db).resolve()
    if not db_path.is_file():
        raise SqliteExportError(f"State SQLite file not found: {db_path}")

    sha_before = _sha256_file(db_path)
    conn = None
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        integrity_rows = conn.execute("PRAGMA integrity_check").fetchall()
        if not integrity_rows or [tuple(r) for r in integrity_rows] != [("ok",)]:
            raise SqliteExportError(f"SQLite integrity check failed: {[tuple(r) for r in integrity_rows]}")

        if not journal_schema_ready(conn):
            raise SqliteExportError("SQLite database does not match required AnkaRe journal schema")

        for table, required_cols in REQUIRED_COLUMNS.items():
            actual_cols = {r[1] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
            missing = [c for c in required_cols if c not in actual_cols]
            if missing:
                raise SqliteExportError(f"Table {table} missing required columns: {missing}")

        run_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT id, target, config, document, state, owner, fence, heartbeat, "
                "created, deadline, budgets, consumed FROM durable_runs ORDER BY created, id"
            ).fetchall()
        ]
        task_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT run, id, spec, digest, idem, state, attempts, receipt, error "
                "FROM durable_tasks ORDER BY run, id"
            ).fetchall()
        ]
        attempt_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT run, task, attempt, fence, state, started, ended, error "
                "FROM durable_attempts ORDER BY run, task, attempt"
            ).fetchall()
        ]
        ev_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT id, run, target, agent, kind, payload, parents, digest, timestamp_ns, thread_id "
                "FROM evidence ORDER BY id"
            ).fetchall()
        ]
        event_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT seq, run, task, event, payload, utc FROM durable_events ORDER BY seq"
            ).fetchall()
        ]
        checkpoint_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT run, key, revision, payload, digest FROM durable_checkpoints "
                "ORDER BY run, key, revision"
            ).fetchall()
        ]
    except SqliteExportError:
        raise
    except (sqlite3.Error, ValueError, OSError) as exc:
        raise SqliteExportError(f"Read-only SQLite export query failed: {exc}") from exc
    finally:
        if conn is not None:
            conn.close()

    # Parse & integrity-check every row before cross-checking production read_state().
    parsed_runs = []
    for r in run_rows:
        item = dict(r)
        for col in ("document", "owner", "budgets", "consumed"):
            item[col] = _parse_json_strict(item[col], f"durable_runs[{item['id']}].{col}")
        parsed_runs.append(item)

    parsed_tasks = []
    for r in task_rows:
        item = dict(r)
        item["spec"] = _parse_json_strict(item["spec"], f"durable_tasks[{item['id']}].spec")
        parsed_tasks.append(item)

    parsed_evidence = []
    for r in ev_rows:
        raw_payload = r["payload"]
        if not isinstance(raw_payload, str):
            raise SqliteExportError(f"evidence #{r['id']} payload is not text")
        if hashlib.sha256(raw_payload.encode("utf-8")).hexdigest() != r["digest"]:
            raise SqliteExportError(f"evidence #{r['id']} SHA-256 integrity mismatch")
        item = dict(r)
        item["payload"] = _parse_json_strict(raw_payload, f"evidence[{r['id']}].payload")
        item["parents"] = _parse_json_strict(r["parents"], f"evidence[{r['id']}].parents")
        parsed_evidence.append(item)

    parsed_events = []
    for r in event_rows:
        item = dict(r)
        item["payload"] = _parse_json_strict(r["payload"], f"durable_events[{r['seq']}].payload")
        parsed_events.append(item)

    parsed_checkpoints = []
    for r in checkpoint_rows:
        raw_payload = r["payload"]
        if not isinstance(raw_payload, str):
            raise SqliteExportError(f"durable_checkpoints[{r['key']}] payload is not text")
        if hashlib.sha256(raw_payload.encode("utf-8")).hexdigest() != r["digest"]:
            raise SqliteExportError(f"durable_checkpoints[{r['key']}:{r['revision']}] SHA-256 mismatch")
        item = dict(r)
        item["payload"] = _parse_json_strict(raw_payload, f"durable_checkpoints[{r['key']}].payload")
        parsed_checkpoints.append(item)

    # Cross-check with production read_state() when a goal-static workflow run exists.
    goal_state = None
    has_goal_workflow = any(
        isinstance(r.get("document"), dict)
        and isinstance((r["document"].get("configuration") or {}).get("configuration"), dict)
        and (r["document"]["configuration"]["configuration"].get("workflow") == "rea.goal-static/1")
        for r in parsed_runs
    )
    if has_goal_workflow:
        try:
            goal_state = read_state(db_path)
        except Exception as exc:
            raise SqliteExportError(f"Production read_state() verification failed: {exc}") from exc
        if not isinstance(goal_state, dict):
            raise SqliteExportError("Production read_state() returned empty state for goal-static run")

    if expected_run_id is not None:
        if not any(r["id"] == expected_run_id for r in parsed_runs):
            raise SqliteExportError(f"Expected run_id {expected_run_id!r} not found in durable_runs")
    if expected_target_sha256 is not None:
        if not any(r["target"] == expected_target_sha256 for r in parsed_runs):
            raise SqliteExportError(f"Expected target_sha256 {expected_target_sha256!r} not found in durable_runs")

    sha_after = _sha256_file(db_path)
    if sha_before != sha_after:
        raise SqliteExportError(f"Read-only violation: state.sqlite hash changed ({sha_before} != {sha_after})")

    summary = {
        "schema": EXPORT_SCHEMA,
        "export_status": "ok",
        "read_only_verified": True,
        "state_sqlite_path": str(db_path),
        "state_sqlite_sha256": sha_after,
        "sqlite_integrity": "ok",
        "table_counts": {
            "durable_runs": len(parsed_runs),
            "durable_tasks": len(parsed_tasks),
            "durable_attempts": len(attempt_rows),
            "durable_events": len(parsed_events),
            "durable_checkpoints": len(parsed_checkpoints),
            "evidence": len(parsed_evidence),
        },
        "durable_runs": parsed_runs,
        "durable_tasks": parsed_tasks,
        "goal_state_summary": {
            "run_id": goal_state.get("run_id"),
            "state": goal_state.get("state"),
            "target_sha256": goal_state.get("target_sha256"),
        } if goal_state else None,
    }

    if out_dir is not None:
        dest = Path(out_dir)
        try:
            dest.mkdir(parents=True, exist_ok=True)
            _atomic_write_json(dest / "summary.json", summary)
            _atomic_write_json(dest / "sqlite-evidence-chain.json", parsed_evidence)
            _atomic_write_json(dest / "sqlite-durable-events.json", parsed_events)
        except OSError as exc:
            raise SqliteExportError(f"Failed writing export artifacts to {dest}: {exc}") from exc

    return {
        "summary": summary,
        "evidence": parsed_evidence,
        "durable_events": parsed_events,
        "durable_attempts": attempt_rows,
        "durable_checkpoints": parsed_checkpoints,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-db", type=Path, required=True, help="Path to existing state.sqlite")
    parser.add_argument("--out-dir", type=Path, help="Optional output directory for exported JSON files")
    parser.add_argument("--expected-run-id", help="Optional expected run_id to verify")
    parser.add_argument("--expected-target-sha256", help="Optional expected target SHA-256 to verify")
    args = parser.parse_args(argv)
    try:
        exported = export_run_sqlite(
            args.state_db,
            args.out_dir,
            expected_run_id=args.expected_run_id,
            expected_target_sha256=args.expected_target_sha256,
        )
    except SqliteExportError as exc:
        print(f"EXPORT_FAILED: {exc}", file=sys.stderr)
        return 2
    s = exported["summary"]
    print(
        f"EXPORT_OK integrity={s['sqlite_integrity']} sha256={s['state_sqlite_sha256']} "
        f"counts={json.dumps(s['table_counts'], sort_keys=True)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
