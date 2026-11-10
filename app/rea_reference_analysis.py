"""Run or resume the three-engine reference analysis on an enrolled fixture."""
import argparse
import json
from pathlib import Path
from types import SimpleNamespace

from rea_debug_analysis import CORRELATION, DebugTools, collect as collect_branch
from rea_debug_behavior import BehaviorTools, collect as collect_behavior
from rea_durable_analysis import configuration_for, local_authority, registry_for
from rea_lab_client import LabTools
from rea_lab_frida import KIND as FRIDA_KIND, OPERATION as FRIDA
from rea_operations import Invocation
from rea_orchestrator import Context, EvidenceStore
from rea_run_coordinator import RunCoordinator
from rea_semantic import STATIC
from rea_task_store import RecoveryRequired
from rea_x64dbg import FIXTURE_SHA256 as BRANCH_SHA256, KIND as BRANCH_KIND, OPERATION as BRANCH_DEBUG
from rea_x64dbg_advanced import SHA256 as BEHAVIOR_SHA256, KIND as BEHAVIOR_KIND, OPERATION as BEHAVIOR_DEBUG


SCHEMA = 'rea.reference-analysis/1'
REPORT = 'reference/report'


def _case(target_sha256):
    if target_sha256 == BRANCH_SHA256:
        return 'branch', BRANCH_DEBUG, BRANCH_KIND, DebugTools, collect_branch
    if target_sha256 == BEHAVIOR_SHA256:
        return 'behavior', BEHAVIOR_DEBUG, BEHAVIOR_KIND, BehaviorTools, collect_behavior
    raise ValueError('Reference analysis requires an approved known-source PE fixture')


def select_tools(target_sha256, engine, lab):
    _, _, _, factory, _ = _case(target_sha256)
    if lab.capabilities.get('providers', {}).get('target_sha256') != target_sha256:
        raise ValueError('Lab Worker is enrolled for a different target SHA256')
    return factory(engine, lab)


def configuration_for_reference(tools):
    return dict(configuration_for(tools), workflow=SCHEMA)


def _summary(ctx, name, debug_operation, debug_kind, correlation_ref):
    rows = ctx.evidence()
    by_id = {row['id']: row for row in rows}
    correlation = by_id.get(correlation_ref)
    if correlation_ref is not None and (correlation is None or correlation['kind'] != CORRELATION):
        raise RecoveryRequired('Reference correlation evidence is unavailable')
    negative = next((row for row in rows if row['kind'] == 'debug_counterexample'
                     and correlation_ref in row['parents']), None)
    refs = {}
    conflicts = []
    reasons = []
    coverage = None
    cases = []
    if correlation is not None:
        refs['correlation'] = correlation_ref
        value = correlation['payload']
        conflicts = value['conflicts']
        coverage = value['coverage']
    else:
        reasons.append('Three-engine correlation requires verified observations from all engines')
    for parent in correlation['parents'] if correlation is not None else by_id:
        row = by_id[parent]
        kind = row['kind']
        if kind == 'tool_result' and row['payload']['action']['operation'] == STATIC:
            refs['ghidra'] = parent
        elif kind == FRIDA_KIND:
            refs['frida'] = parent
        elif kind == debug_kind:
            refs['x64dbg'] = parent
            fields = ('input', 'result', 'branch_taken', 'rvas')
            cases = [{key: case[key] for key in fields if key in case}
                     for case in row['payload']['result']['cases']]
        elif kind == 'lab_completion_receipt' and row['payload']['receipt']['state'] == 'completed':
            operation = row['payload']['receipt']['operation']
            if operation == 'analysis.' + FRIDA:
                refs['frida_receipt'] = parent
            elif operation == 'analysis.' + debug_operation:
                refs['x64dbg_receipt'] = parent
    failures = [dict(evidence_ref=row['id'], operation=row['payload']['action']['operation'],
                     reason=str(row['payload']['reason'])[:500])
                for row in rows if row['kind'] == 'tool_failure']
    if negative is not None:
        refs['negative_control'] = negative['id']
    if correlation is not None and (negative is None or negative['payload']['status'] != 'conflict'):
        reasons.append('The counterexample did not reject the intentionally wrong claim')
    required = {'ghidra', 'frida', 'x64dbg', 'frida_receipt', 'x64dbg_receipt'}
    if correlation is not None and not required <= refs.keys():
        reasons.append('Correlation is missing engine evidence or native receipts')
    status = 'partial'
    if correlation is not None and correlation['payload']['status'] == 'conflict':
        status = 'conflict'
    elif correlation is not None and correlation['payload']['status'] == 'consistent' and not (reasons or failures):
        status = 'verified'
    report = dict(schema=SCHEMA, run_id=ctx.master.run_id, target_sha256=ctx.master.digest,
                  status=status, scope=dict(fixture=name, coverage=coverage, cases=cases,
                                            general_behavior_verified=False),
                  evidence_refs=refs, conflicts=conflicts, reasons=reasons, failures=failures,
                  model_required=False)
    report['report_evidence'] = ctx.publish('reference_report', report, _report_parents(report))
    return report


def _report_parents(report):
    return [*report['evidence_refs'].values(), *(row['evidence_ref'] for row in report['failures'])]


def _replay_report(ctx, report):
    visible = {row['id']: row for row in ctx.evidence()}
    row = visible.get(report['report_evidence'])
    parents = _report_parents(report)
    if (row is None or row['kind'] != 'reference_report'
            or row['payload'] != {key: value for key, value in report.items() if key != 'report_evidence'}
            or set(row['parents']) != set(parents) or not set(parents) <= visible.keys()):
        raise RecoveryRequired('Reference report or linked evidence is missing or inconsistent')
    return report


def run_reference(coordinator, tools):
    """Acquire evidence in a stable order and resume through existing receipts."""
    ctx = Context(coordinator.master, 'reference')
    ctx.check()
    name, debug_operation, debug_kind, _, collect = _case(coordinator.master.digest)
    stored = coordinator.journal.run(coordinator.run_id)['document']['configuration']['configuration']
    if stored != configuration_for_reference(tools):
        raise RecoveryRequired('Reference Worker or Ghidra configuration differs from the pinned run')
    saved = coordinator.journal.load_checkpoint(coordinator.run_id, REPORT)
    if saved is not None:
        return _replay_report(ctx, saved['result'])
    if coordinator.was_completed:
        raise RecoveryRequired('Completed reference run is missing its report checkpoint')

    parent = coordinator.once('reference/request', lambda: ctx.publish('reference_request',
        dict(schema=SCHEMA, fixture=name, target_sha256=coordinator.master.digest,
             operations=[STATIC, FRIDA, debug_operation])))

    def execute(task, operation, dependencies=()):
        action = dict(operation=operation)

        def acquire(context, _):
            result = tools.execute(context, action)
            return tools.record_result(context, action, result, parent, ())

        coordinator.execute(task, Invocation('analysis.' + operation, evidence_refs=(parent,)),
                            dependencies=dependencies, handler=acquire)

    execute('reference/ghidra', STATIC)
    # A provider may complete with a failure receipt. Admit execution only after
    # this run actually recorded the verified static observation.
    static_ready = any(row['payload']['action']['operation'] == STATIC
                       for row in ctx.evidence('tool_result'))
    correlation_ref = None
    if static_ready:
        execute('reference/frida', FRIDA, ('reference/ghidra',))
        execute('reference/x64dbg', debug_operation, ('reference/ghidra',))
        # The existing correlators join current-run evidence and validate the
        # native receipt parents. Recovered operations can return None here.
        correlation_ref = collect(SimpleNamespace(master=coordinator.master, coordinator=coordinator))
    return coordinator.once(REPORT, lambda: _summary(ctx, name, debug_operation,
                                                      debug_kind, correlation_ref))


def main(argv=None):
    from rea_analysis import digest_file

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target', type=Path)
    parser.add_argument('--state', type=Path, required=True)
    parser.add_argument('--lab-config', type=Path, required=True)
    parser.add_argument('--engine', type=Path, required=True)
    parser.add_argument('--resume', help='Resume the same reference run and pinned configuration')
    parser.add_argument('--timeout', type=float, default=240)
    args = parser.parse_args(argv)

    inputs = {path.resolve(strict=True) for path in (args.target, args.lab_config, args.engine)}
    for suffix in ('', '-journal', '-wal', '-shm'):
        path = Path(str(args.state) + suffix).resolve()
        if path in inputs or path.exists() and any(path.samefile(item) for item in inputs):
            parser.error('State path collides with an input')
    if not args.target.is_file() or args.target.stat().st_size > 65536:
        parser.error('Reference target must be a regular PE fixture of at most 64 KiB')
    digest = digest_file(args.target)
    _case(digest)
    lab = LabTools.from_config(args.lab_config)
    tools = store = coordinator = None
    try:
        tools = select_tools(digest, args.engine, lab)
        store = EvidenceStore(args.state)
        registry = registry_for(tools)
        coordinator = RunCoordinator(args.target, store, registry, local_authority(registry),
                                     run_id=args.resume, window_seconds=args.timeout,
                                     configuration=configuration_for_reference(tools))
        if coordinator.master.digest != digest:
            raise RecoveryRequired('Target changed between fixture admission and run creation')
        try:
            report = run_reference(coordinator, tools)
        except (RecoveryRequired, KeyboardInterrupt) as exc:
            report = dict(schema=SCHEMA, run_id=coordinator.run_id,
                          target_sha256=coordinator.master.digest, status='paused',
                          reason=str(exc) or 'Local controller paused; native receipts require reconciliation')
        coordinator.close(completed=report['status'] != 'paused')
        report['durable_state'] = coordinator.journal.run(coordinator.run_id)['state']
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report['status'] == 'verified' else 2
    finally:
        if coordinator is not None:
            coordinator.close()
        (tools or lab).close()
        if store is not None:
            store.close()


if __name__ == '__main__':
    import signal
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    raise SystemExit(main())
