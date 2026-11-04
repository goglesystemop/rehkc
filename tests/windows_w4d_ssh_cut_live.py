"""Opt-in SSH loss proof for an enrolled W4-D SCM fixture."""
import argparse
import base64
from contextlib import closing
import json
from pathlib import Path
import select
import signal
import subprocess
import sys
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'app'))
import rea_lab_ssh_transport
from rea_lab_client import LabTools
from rea_lab_management_manager import ManagementWorkflow
from rea_lab_management_policy import PROVISIONER
from rea_lab_registry import immutable_request, load_json
from rea_lab_remote_management import RemoteProvisioner, document
from rea_lab_service_broker_policy import CREATE, DELETE, INSPECT, parameters
from rea_operations import Invocation, fingerprint
from rea_orchestrator import EvidenceStore
from rea_run_coordinator import RunCoordinator
from rea_task_store import RecoveryRequired

# This fixed addition runs after the pinned relay admits the exact native
# submit. It keeps the actual SSH reply in the guest until the fault is injected.
REPLY = 'print(json.dumps(relay_request(root,m,p),ensure_ascii=True))'
OBSERVE = r'''
import time
from rea_lab_scm import SCM
assert m['test_profile'] and m['analysis_profile']=='service-provisioner-v1'
submit=p['request']
args=submit['arguments'];doc=args['document']
assert submit['method']=='submit' and doc['operation']=='lab.service.create_scoped'
reply=relay_request(root,m,p)
assert reply['ok'] and reply['result']['id']==doc['operation_id']
scope={k:args[k] for k in ('run','holder','fence')}
diag=dict(p,request=dict(method='diagnostics',arguments=scope))
deadline=time.monotonic()+35
while time.monotonic()<deadline:
 result=relay_request(root,m,diag)
 assert result['ok'],result.get('error')
 row=next((x for x in result['result']['operations'] if x['status']['id']==doc['operation_id']),None)
 if row and row['status']['state'] not in ('accepted','running'):
  raise RuntimeError('Native create finished before the SSH cut witness')
 if row:
  witnesses=[e for e in row['observations'] if e['payload']['state']=='ownership_established']
  if witnesses:
   assert row['status']['state']=='running' and len(witnesses)==1
   witness=witnesses[0]
   with SCM() as scm:
    fixture=scm.status(witness['payload']['service_name'])
    broker=scm.status(m['roles']['executor']['name'])
   assert fixture['state']==1 and fixture['pid']==0 and broker['state']==4 and broker['pid']>0
   print(json.dumps(dict(status=row['status'], witness=witness['id'], scm_call=witness['payload']['scm_call'],
                         fixture=fixture,broker=broker,scope_sha=doc['operation_id'])),flush=True)
   time.sleep(12)
   print(json.dumps(reply,ensure_ascii=True),flush=True)
   raise SystemExit()
 time.sleep(.08)
raise TimeoutError('No live ownership witness')
'''


def cut_submit(lab, native, proof):
    submit = dict(method='submit', arguments=dict(lab.bound, document=native))
    original = rea_lab_ssh_transport.bounded_process
    bootstrap = rea_lab_ssh_transport.BOOTSTRAP
    assert bootstrap.count(REPLY) == 1

    def inject(command, data, stdout_limit, stderr_limit, timeout):
        if json.loads(data)['request'] != submit:
            return original(command, data, stdout_limit, stderr_limit, timeout)
        encoded = base64.b64encode(bootstrap.encode()).decode()
        modified = base64.b64encode(bootstrap.replace(REPLY, OBSERVE).encode()).decode()
        assert command[-1].count(encoded) == 1
        command = [*command[:-1], command[-1].replace(encoded, modified)]
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as ssh:
            try:
                ssh.stdin.write(data)
                ssh.stdin.flush()
                if not select.select([ssh.stdout], [], [], 50)[0]:
                    raise TimeoutError('SSH did not return its live SCM witness')
                marker = ssh.stdout.readline(16384)
                if not marker:
                    raise RecoveryRequired(ssh.stderr.read(16384).decode(errors='replace'))
                observed = json.loads(marker)
                assert observed['scope_sha'] == native['operation_id']
                assert observed['status']['state'] == 'running' and observed['scm_call'] == 'CreateServiceW'
                assert ssh.poll() is None
                ssh.kill()
                ssh.wait(timeout=5)
                assert ssh.returncode == -signal.SIGKILL
                proof.update(witness=observed, local_ssh_exit=ssh.returncode, local_ssh_pid=ssh.pid,
                             reply_received=False)
                return ssh.returncode, b'', b''
            finally:
                if ssh.poll() is None:
                    ssh.kill()
                    ssh.wait(timeout=5)

    with patch.object(rea_lab_ssh_transport, 'bounded_process', inject):
        lab._call('submit', document=native)
    raise AssertionError('Interrupted SSH submit was unexpectedly acknowledged')


def sqlite_state(coordinator, task):
    journal = coordinator.journal
    run = coordinator.run_id
    with journal.lock:
        entries = journal.db.execute(
            'SELECT source, receipt_sha FROM durable_imports WHERE run=? AND task=?', (run, task)
        ).fetchall()
        row = journal.tasks(run)[task]
        return dict(state=row['state'], attempts=row['attempts'], receipt=row['receipt'],
                    imports=[dict(source=source, sha256=sha) for source, sha in entries])


def deny(call):
    try:
        call()
    except RecoveryRequired as exc:
        return str(exc)
    raise AssertionError('Unexpectedly accepted a replay')


def reject_create(*_):
    raise AssertionError('Resume attempted a native create')


def assert_closed(client, activation):
    closed = client.activation('inspect', activation)
    assert closed['phase'] == 'closed' and closed['stopped']
    assert all(x['state'] == 1 and x['pid'] == 0 for x in closed['scm'].values())
    return closed


def prove(high, low, pin, state, report):
    provisioner = RemoteProvisioner(high)
    client = provisioner.transport
    delegate = LabTools(low)
    evidence = EvidenceStore(state)
    try:
        workflow = ManagementWorkflow(delegate, provisioner, dict(worker_id=high['expected_worker_id'],
            manifest_sha256=high['manifest_sha256'], configuration_sha256=pin))
        request = workflow.request
        target = immutable_request(request, state)
        params = parameters(request)
        inv = Invocation(CREATE, params, machine=workflow.machine)
        cfg = dict(proof='w4d-ssh-cut', worker=high['expected_worker_id'], grant=fingerprint(request['grant']))

        def coordinator(run=None):
            return RunCoordinator(target, evidence, workflow.registry, workflow.authority,
                                  configuration=cfg, run_id=run, window_seconds=240)

        initial = coordinator()
        run = initial.run_id
        activation = document(high, run, CREATE, CREATE, fingerprint(request), params)
        report.update(run_id=run, operation_id=activation['operation_id'], activation_id=fingerprint(activation),
                      target_sha256=activation['target_sha256'])
        try:
            report['before'] = client.activation('inspect', activation)
            assert report['before']['stopped']
            report['opened'] = client.activation('activate', activation)
            with closing(LabTools(high)) as lab:
                workflow.check_client(lab, PROVISIONER)
                workflow.clients[PROVISIONER] = lab
                native = lab.document(initial.master, CREATE, inv)
                assert native['operation_id'] == activation['operation_id']

                def send(ctx, _):
                    lab.bind(ctx.master)
                    cut_submit(lab, native, report)

                error = deny(lambda: initial.execute(CREATE, inv, handler=send))
                assert report.get('local_ssh_exit') == -signal.SIGKILL, error
                report['transport_error'] = error
                report['post_cut_native'] = lab._call('status', operation_id=native['operation_id'])
                assert report['post_cut_native']['state'] == 'running'
                report['sqlite_after_cut'] = sqlite_state(initial, CREATE)
                assert report['sqlite_after_cut'] == dict(state='unknown', attempts=1, receipt=None, imports=[])
        finally:
            initial.close()

        resumed = coordinator(run)
        try:
            report['inspected_after_cut'] = client.activation('inspect', activation)
            report['repeat_active'] = client.activation('activate', activation)
            assert report['repeat_active'] == report['inspected_after_cut']
            assert report['repeat_active']['scm'] == report['opened']['scm']
            assert report['opened']['scm']['executor']['pid'] == report['witness']['broker']['pid']
            with closing(LabTools(high)) as lab:
                workflow.check_client(lab, PROVISIONER)
                workflow.clients[PROVISIONER] = lab
                try:
                    result = resumed.execute(CREATE, inv, handler=reject_create)
                except RecoveryRequired as exc:
                    report['resume_error'] = str(exc)
                report['native_after_resume'] = lab._call('status', operation_id=native['operation_id'])
                report['sqlite_after_resume'] = sqlite_state(resumed, CREATE)
                report['outcome'] = report['native_after_resume']['state']
                if report['outcome'] == 'completed':
                    assert 'resume_error' not in report and result['state'] == 'created'
                    packet = lab._call('fetch', operation_id=native['operation_id'])
                    lab.validate_packet(native, packet)
                    sha = packet['receipt_sha256']
                    imported = report['sqlite_after_resume']
                    assert imported['state'] == 'completed' and imported['attempts'] == 1
                    assert [i['sha256'] for i in imported['imports']] == [sha]
                    assert report['native_after_resume']['receipt_sha'] == sha
                    assert lab._call('submit', document=native) == report['native_after_resume']
                    assert lab._call('fetch', operation_id=native['operation_id']) == packet
                    assert resumed.execute(CREATE, inv) == result
                    assert sqlite_state(resumed, CREATE) == imported
                    report['receipt_sha256'] = sha
                else:
                    assert report['outcome'] == 'unknown' and 'resume_error' in report
                    assert report['native_after_resume']['receipt_sha'] is None
                    assert report['sqlite_after_resume']['imports'] == []
                rows = lab._call('diagnostics')['operations']
                assert len(rows) == 1 and rows[0]['status']['id'] == native['operation_id']
                events = [x for x in rows[0]['events'] if x['event'] == 'native_dispatch']
                assert len(events) == 1
                assert rows[0]['status']['session'] == report['witness']['status']['session']
                report['dispatch'] = events[0]
        finally:
            resumed.close(completed=False)
    finally:
        delegate.close()
        evidence.close()


def cleanup(high, low, pin, state, report):
    """Separate typed inspect and rollback on the same fixture and run."""
    if 'opened' not in report:
        return
    provisioner = RemoteProvisioner(high)
    client = provisioner.transport
    with closing(LabTools(low)) as delegate:
        request = delegate.capabilities['providers']['request']
        run = report['run_id']
        params = parameters(request)
        target = report['target_sha256']
        activation = document(high, run, CREATE, CREATE, target, params)
        provisioner.reconcile(activation)
        report['closed'] = assert_closed(client, activation)
        assert client.activation('deactivate', activation) == report['closed']
        report['repeat_closed_denied'] = deny(lambda: client.activation('activate', activation))
        workflow = ManagementWorkflow(delegate, provisioner, dict(worker_id=high['expected_worker_id'],
            manifest_sha256=high['manifest_sha256'], configuration_sha256=pin))
        evidence = EvidenceStore(state)
        try:
            coord = RunCoordinator(immutable_request(request,state), evidence, workflow.registry, workflow.authority,
                configuration=dict(proof='w4d-ssh-cut', worker=high['expected_worker_id'],
                                   grant=fingerprint(request['grant'])), run_id=run, window_seconds=240)
            done = False
            try:
                parent = None
                report['rollback'] = {}
                for op, expected in ((INSPECT, 'inspected'), (DELETE, 'deleted')):
                    inv = Invocation(op, params, machine=workflow.machine,
                                     evidence_refs=() if parent is None else (parent,))
                    with workflow.client(PROVISIONER, coord.master, op, inv, False) as lab:
                        result = coord.execute(op, inv, dependencies=() if parent is None else (INSPECT,),
                                               handler=lambda ctx, _: lab.execute_management(ctx, inv))
                    assert result['state'] == expected, result.get('state')
                    parent = result['evidence_ref']
                    report['rollback'][op] = dict(state=result['state'], evidence_id=parent,
                                                  receipt=result['lab_completion'])
                    doc = document(high, run, op, op, target, params)
                    report['rollback'][op]['closure'] = assert_closed(client, doc)
                done = report.get('outcome') == 'completed'
            finally:
                coord.close(completed=done)
            report['sqlite'] = dict(quick_check=evidence.db.execute('PRAGMA quick_check').fetchone()[0],
                run_state=coord.journal.run(run)['state'],
                evidence_ids=[row['id'] for row in evidence.read(run,target)],
                create=sqlite_state(coord, CREATE))
        finally:
            evidence.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--enrollment', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    high, low = (load_json(args.enrollment/(role+'.json'), True) for role in ('provisioner','delegate'))
    pin = (args.enrollment/'provisioner.sha256').read_text().strip()
    state = args.work/'proof.sqlite'
    if state.exists():
        parser.error('Use a fresh enrollment and evidence database')
    report = dict(schema='rea.w4d-ssh-cut-proof/1', status='failed')
    try:
        try:
            prove(high, low, pin, state, report)
        finally:
            cleanup(high, low, pin, state, report)
        report['status'] = 'passed'
    finally:
        (args.work/'proof.json').write_text(json.dumps(report, ensure_ascii=False, indent=2)+'\n')
    print(json.dumps({k: report[k] for k in ('status','run_id','operation_id','outcome')}, indent=2))


if __name__ == '__main__':
    main()
