"""Opt-in reference CLI acceptance against one sealed Windows test Worker."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import time
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'app'), str(ROOT / 'tests')]

from hybrid_resume_proof import snapshot
from rea_durable_analysis import local_authority, registry_for
from rea_lab_client import LabTools
from rea_lab_registry import load_json, validate_profile
from rea_operations import fingerprint
from rea_orchestrator import EvidenceStore
from rea_reference_analysis import configuration_for_reference, main as reference_cli, select_tools
from rea_run_coordinator import RunCoordinator
from rea_task_store import RecoveryRequired
from rea_x64dbg import FIXTURE_SHA256 as BRANCH_SHA256, OPERATION as BRANCH_DEBUG
from rea_x64dbg_advanced import SHA256 as BEHAVIOR_SHA256, OPERATION as BEHAVIOR_DEBUG
from windows_worker_live import ssh
from windows_x64dbg_recovery_live import WATCHER


GHIDRA, FRIDA, DEBUG = 'reference/ghidra', 'reference/frida', 'reference/x64dbg'
CORRELATION = 'debug/correlation'
# Evaluated from the known-source assembly independently of the result validator.
BRANCH_CASES = [((1, 4), -1), ((7, 3), 24)]
EXPECTED_CASES = {
    BRANCH_SHA256: BRANCH_CASES,
    BEHAVIOR_SHA256: [*BRANCH_CASES, ((11, 2), 35)],
}


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def save(path, value):
    temporary = path.with_suffix('.pending')
    with temporary.open('x', encoding='utf-8') as output:
        json.dump(value, output, ensure_ascii=False, indent=2)
        output.write('\n')
    temporary.replace(path)


def cut_child(work, arguments):
    """Let the actual CLI submit once, then suspend local receipt polling."""
    original_call = LabTools._call

    def intercept(client, method, **parameters):
        document = parameters.get('document', {})
        if method != 'submit' or document.get('task_id') != DEBUG:
            return original_call(client, method, **parameters)
        save(work / 'intent.json', dict(document=document, scope=client.bound))
        until = time.monotonic() + 30
        while not (work / 'armed').exists():
            if time.monotonic() >= until:
                raise TimeoutError('Native cut observer did not arm')
            time.sleep(.05)
        try:
            original_call(client, method, **parameters)
            acknowledgement = {'received': True}
        except RecoveryRequired as exc:
            acknowledgement = {'received': False, 'error': str(exc)}
        save(work / 'submission.json', acknowledgement)
        while True:
            time.sleep(.1)

    with patch.object(LabTools, '_call', intercept):
        return reference_cli(arguments)


def cli_arguments(args, state, run_id=None):
    result = [str(args.target), '--state', str(state), '--lab-config', str(args.profile),
              '--engine', str(args.engine), '--timeout', str(args.timeout)]
    if run_id:
        result += ['--resume', run_id]
    return result


def run_cli(args, work, label, run_id=None):
    state = work / 'proof.sqlite'
    command = [sys.executable, '-B', str(ROOT / 'app' / 'rea_reference_analysis.py'),
               *cli_arguments(args, state, run_id)]
    stdout, stderr = work / (label + '.json'), work / (label + '.stderr.log')
    with stdout.open('xb') as output, stderr.open('xb') as errors:
        result = subprocess.run(command, stdout=output, stderr=errors, timeout=args.timeout + 40)
    require(result.returncode == 0, f'Reference CLI {label} exited {result.returncode}. See {stdout} and {stderr}')
    report = json.loads(stdout.read_text(encoding='utf-8'))
    require(report['status'] == 'verified' and report['durable_state'] == 'completed',
            f'Reference CLI {label} did not verify a completed bounded fixture')
    require({'correlation', 'negative_control', 'frida_receipt', 'x64dbg_receipt'} <= report['evidence_refs'].keys(),
            'Reference report is missing its evidence or native receipt references')
    return report


def observe_cut(args, work):
    profile = load_json(args.profile, private=True)
    registry = validate_profile(load_json(Path(profile['registry_profile']), private=True))
    state = work / 'proof.sqlite'
    command = [sys.executable, '-B', str(Path(__file__).resolve()), '--cut-child', str(work),
               *cli_arguments(args, state)]
    with (work / 'cut-child.stdout.log').open('xb') as output, (work / 'cut-child.stderr.log').open('xb') as errors:
        child = subprocess.Popen(command, stdout=output, stderr=errors)
        try:
            until = time.monotonic() + args.timeout
            while not (work / 'intent.json').exists():
                if child.poll() is not None or time.monotonic() >= until:
                    raise RuntimeError('Reference CLI did not reach its native debug intent. See cut-child logs')
                time.sleep(.1)
            intent = json.loads((work / 'intent.json').read_text(encoding='utf-8'))
            document = intent['document']
            cut_event = {'analysis.' + BRANCH_DEBUG: 'x64dbg_breakpoint',
                         'analysis.' + BEHAVIOR_DEBUG: 'x64dbg_read_hit_ready'}[document['operation']]
            payload = dict(profile=profile, scope=intent['scope'], scenario='control',
                           operation=document['operation_id'], cut_event=cut_event)
            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(ssh, registry, args.python, WATCHER, payload, 75)
                (work / 'armed').touch(exist_ok=False)
                rc, raw, stderr = future.result()
            (work / 'cut-observer.stdout.json').write_bytes(raw)
            (work / 'cut-observer.stderr.log').write_bytes(stderr)
            require(rc == 0, f'Pinned Control cut observer failed ({rc}). See cut-observer logs')
            cut = json.loads(raw.decode('utf-8-sig'))
            running = cut['at_cut']['status']
            require(running['id'] == document['operation_id'] and running['state'] == 'running'
                    and running['receipt_sha'] is None, 'Control cut did not occur during the intended live operation')
            require(cut_event in {event['event'] for event in cut['at_cut']['events']},
                    'Expected native breakpoint or hardware read hit is absent')
            require(len(cut['processes_after']) == 2 and all(row['exited'] for row in cut['processes_after'].values()),
                    'Native target and debugger exits could not both be confirmed')
            require(child.poll() is None, 'Controller exited before the deliberate local crash')
            child.kill()
            require(child.wait(timeout=15) == -signal.SIGKILL, 'Expected SIGKILL of the isolated Linux controller')
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=15)

    # Open our test database normally so SQLite can roll back any hot journal
    # left by the killed process before we read the committed task states.
    with closing(sqlite3.connect(state)) as connection:
        task_state = {task: [status, attempts, receipt] for task, status, attempts, receipt in connection.execute(
            'SELECT id,state,attempts,receipt FROM durable_tasks WHERE run=?', (document['run_id'],))}
        imports = [row[0] for row in connection.execute(
            'SELECT task FROM durable_imports WHERE run=? ORDER BY task', (document['run_id'],))]
    for task in (GHIDRA, FRIDA):
        require(task_state[task][:2] == ['completed', 1] and task_state[task][2] is not None,
                f'Completed {task} receipt was not durable before the cut')
    require(task_state[DEBUG] == ['running', 1, None] and imports == [FRIDA],
            'The controller must die before importing the active x64dbg operation')
    return dict(document=document, cut_event=cut_event, observer=cut,
                controller_signal='SIGKILL', tasks_at_crash=task_state, imports_at_crash=imports)


def completed_proof(args, state, report):
    run_id = report['run_id']
    lab = LabTools.from_config(args.profile)
    tools = store = None
    try:
        tools = select_tools(report['target_sha256'], args.engine, lab)
        store = EvidenceStore(state)
        registry = registry_for(tools)
        with RunCoordinator(args.target, store, registry, local_authority(registry), run_id=run_id,
                            configuration=configuration_for_reference(tools)) as coordinator:
            require(coordinator.was_completed, 'Cannot attest an incomplete run')
            tasks = coordinator.journal.tasks(run_id)
            for task in (GHIDRA, FRIDA, DEBUG, CORRELATION):
                row = tasks[task]
                require(row['state'] == 'completed' and row['attempts'] == 1,
                        f'{task} completion was repeated or missing')
            task_receipts = {task: tasks[task]['receipt'] for task in (GHIDRA, FRIDA, DEBUG, CORRELATION)}
            receipts = {event['id']: event['payload'] for event in
                        store.read(run_id, report['target_sha256'], 'lab_completion_receipt')}
            lab.bind(coordinator.master)
            diagnostics = lab._call('diagnostics')
            require(not diagnostics['truncated'], 'Native diagnostics were truncated')
            rows = {row['status']['task']: row for row in diagnostics['operations']}
            require(set(rows) == {FRIDA, DEBUG} and len(diagnostics['operations']) == 2,
                    'Expected exactly two Windows operations for this run')
            native = {}
            for task, generation_events in ((FRIDA, ('frida_attached',)),
                                             (DEBUG, ('x64dbg_debugger_started', 'x64dbg_target_started'))):
                row = rows[task]
                status = row['status']
                events = [item['event'] for item in row['events']]
                counters = {event: events.count(event) for event in ('native_dispatch', *generation_events)}
                require(set(counters.values()) == {1} and status['state'] == 'completed'
                        and status['receipt_sha'], f'{task} native dispatch/generation/receipt invariant failed')
                ref = report['evidence_refs'][task.split('/')[1] + '_receipt']
                require(receipts[ref]['receipt']['operation_id'] == status['id']
                        and receipts[ref]['receipt_sha256'] == status['receipt_sha'],
                        f'{task} report did not cite the authenticated native receipt')
                native[task] = dict(operation_id=status['id'], session=status['session'],
                                    receipt_sha256=status['receipt_sha'], counters=counters, row_sha256=fingerprint(row))
            cases = [(tuple(row['input']), row['result']) for row in report['scope']['cases']]
            require(cases == EXPECTED_CASES[report['target_sha256']],
                    'Reported fixture values differ from the independent source oracle')
            require(report['scope']['general_behavior_verified'] is False,
                    'Bounded observations were promoted to general behavior verification')
    finally:
        (tools or lab).close()
        if store is not None:
            store.close()
    return dict(sqlite=snapshot(state, run_id), native=native, task_receipts=task_receipts)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', type=Path, required=True, help='Pinned client.json for an isolated SCM profile')
    parser.add_argument('--target', type=Path, required=True)
    parser.add_argument('--engine', type=Path, required=True)
    parser.add_argument('--python', required=True, help='Approved Windows operator Python for the cut observer')
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--timeout', type=float, default=240)
    parser.add_argument('--skip-fresh', action='store_true', help='Run only the interrupted reference and repeats')
    args = parser.parse_args()
    args.work.mkdir(mode=0o700, parents=True, exist_ok=False)
    proof = {'schema': 'rea.reference-live-proof/1', 'status': 'incomplete'}
    try:
        if not args.skip_fresh:
            fresh = args.work / 'fresh'
            fresh.mkdir(mode=0o700)
            report = run_cli(args, fresh, 'fresh')
            proof['fresh'] = completed_proof(args, fresh / 'proof.sqlite', report)
        interrupted = args.work / 'interrupted'
        interrupted.mkdir(mode=0o700)
        proof['cut'] = observe_cut(args, interrupted)
        run_id = proof['cut']['document']['run_id']
        report = run_cli(args, interrupted, 'resume', run_id)
        require(report['run_id'] == run_id, 'Resume changed the durable run identity')
        state = interrupted / 'proof.sqlite'
        initial = completed_proof(args, state, report)
        debug = initial['native'][DEBUG]
        require(debug['operation_id'] == proof['cut']['document']['operation_id']
                and debug['session'] == proof['cut']['observer']['at_cut']['status']['session'],
                'Resume did not import the active operation from the same Executor session')
        for task in (GHIDRA, FRIDA):
            require(initial['task_receipts'][task] == proof['cut']['tasks_at_crash'][task][2],
                    f'Resume did not reuse the original {task} task receipt')
        proof['resumed'] = initial
        proof['repeats'] = []
        for index in (1, 2):
            repeated = run_cli(args, interrupted, f'repeat-{index}', run_id)
            current = completed_proof(args, state, repeated)
            require(repeated == report and current == initial,
                    'Completed resume changed the report, SQLite state, or native diagnostics')
            proof['repeats'].append(current)
        proof['status'] = 'passed'
        print(json.dumps(dict(status=proof['status'], run_id=run_id, repeat_resumes=2)))
    finally:
        save(args.work / 'proof.json', proof)


if __name__ == '__main__':
    if sys.argv[1:2] == ['--cut-child']:
        raise SystemExit(cut_child(Path(sys.argv[2]), sys.argv[3:]))
    main()
