"""Run or resume one approved Windows TShark analysis without a model."""
import argparse
import json
from pathlib import Path

from rea_durable_analysis import configuration_for, local_authority, registry_for
from rea_lab_client import LabTools
from rea_lab_tshark import FILTERS, OPERATION, SCOPE
from rea_operations import Invocation
from rea_orchestrator import Context, EvidenceStore
from rea_run_coordinator import RunCoordinator
from rea_task_store import RecoveryRequired


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target', type=Path)
    parser.add_argument('--state', type=Path, required=True)
    parser.add_argument('--lab-config', type=Path, required=True)
    parser.add_argument('--filter', choices=FILTERS, default='all')
    parser.add_argument('--resume')
    args = parser.parse_args(argv)
    inputs = {args.target.resolve(strict=True), args.lab_config.resolve(strict=True)}
    for suffix in ('', '-journal', '-wal', '-shm'):
        path = Path(str(args.state) + suffix).resolve()
        if path in inputs or path.exists() and any(path.samefile(item) for item in inputs):
            raise ValueError('State/input collision')

    tools = LabTools.from_config(args.lab_config)
    store = coordinator = None
    try:
        if tools.input_scope != SCOPE or 'analysis.' + OPERATION not in tools.capabilities['operations']:
            raise ValueError('Enrolled offline TShark Worker required')
        store = EvidenceStore(args.state)
        registry = registry_for(tools)
        action = dict(operation=OPERATION, filter=args.filter)
        configuration = configuration_for(tools, goal='Deterministic offline packet analysis')
        configuration['action'] = action
        coordinator = RunCoordinator(args.target, store, registry, local_authority(registry),
                                     configuration=configuration, run_id=args.resume, window_seconds=180)
        ctx = Context(coordinator.master, 'operator')
        previous = ctx.evidence('lab_analysis_request')
        parent = previous[0]['id'] if previous else ctx.publish('lab_analysis_request',
            dict(action=action, worker=tools.worker_identity, input_scope=SCOPE))
        invocation = Invocation('analysis.' + OPERATION, {'filter': args.filter}, evidence_refs=(parent,))
        report = dict(run_id=coordinator.run_id, input_scope=SCOPE, worker=tools.worker_identity,
                      operation=tools.document(coordinator.master, 'native/tshark-packets', invocation))

        def analyze(task_ctx, parameters):
            return tools.record_result(task_ctx, action, tools.execute(task_ctx, action), parent, ())

        try:
            coordinator.execute('native/tshark-packets', invocation, handler=analyze)
            report['status'] = 'completed' if ctx.evidence('tool_result') else 'failed'
            coordinator.close(completed=True)
        except RecoveryRequired as exc:
            report.update(status='paused', reason=str(exc))
        report['evidence'] = store.read(coordinator.run_id, coordinator.master.digest)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report['status'] == 'completed' else 2
    finally:
        if coordinator is not None:
            coordinator.close()
        if store is not None:
            store.close()
        tools.close()


if __name__ == '__main__':
    raise SystemExit(main())
