"""Real SCM, Windows ACL and durable receipt proof for isolated W4-C enrollments."""
import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import subprocess
import sys
import time
import traceback
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'app'), str(ROOT/'tests')]
from rea_lab_client import LabTools
from rea_lab_management_manager import ManagementWorkflow, native_workflow
from rea_lab_management_policy import DELEGATED, PROVISIONER, QUERY, SUPPORTED, parameters
from rea_lab_platform import get_platform
from rea_lab_scm import SCM, STOPPED
from rea_lab_service_broker_policy import CREATE, DELETE, INSPECT, START, STOP, FIXTURE_EXE
from rea_lab_windows_security import privilege
from rea_lab_windows_service_install import (
    OwnedServices, enroll_management, management_runtime_pin,
)
from rea_operations import fingerprint
from rea_orchestrator import EvidenceStore
from rea_task_store import RecoveryRequired
from rea_win32 import Close, CreateFile, handle
from windows_ida_service_live import permanent_status
from windows_services_live import Client, wait, write


def scm_baseline():
    return dict(services=permanent_status(), acl={name: subprocess.check_output(
        ['sc.exe','sdshow',name], timeout=10).decode('oem').strip()
        for name in ('scmanager','REA-Lab-Control','REA-Lab-Executor')})


def denied(call):
    try:
        call()
    except (OSError, ValueError, RecoveryRequired, EOFError) as exc:
        return type(exc).__name__+': '+str(exc)
    raise AssertionError('Unauthorized request was accepted')


class RenewingClient(Client):
    """The raw probe needs the same active lease behavior as LabTools."""
    def claim(self):
        super().claim()
        self.renewed = time.monotonic()

    def call(self, method, **args):
        if method != 'release' and time.monotonic() - self.renewed >= 2:
            super().call('renew')
            self.renewed = time.monotonic()
        return super().call(method, **args)


def open_client(installed, run=None):
    client = RenewingClient(installed)
    if run:
        client.run = run
    wait(client.ready, timeout=25)
    client.claim()
    return client


def step(client, operation, state, task=None):
    return finish(client, client.submit(task or operation,operation,parameters(client.identity['providers']['request'])), state)


def finish(client, document, state):
    packet = client.finish(document)
    verifier = LabTools.__new__(LabTools)
    verifier.capabilities = client.identity
    verifier.validate_packet(document, packet)
    assert packet['body']['result']['state'] == state, packet['body']['result']
    return packet


def in_flight(client, doc, state):
    def check():
        value = client.diagnostics(doc)
        assert value['status']['state'] in ('accepted','running'), value
        return value if any(x['payload']['state']==state for x in value['observations']) else None
    return wait(check, timeout=60)


def dispatches(client, doc):
    return sum(x['event']=='native_dispatch' for x in client.diagnostics(doc)['events'])


class Enrollment:
    def __init__(self, work, machine, grant, recipe, mode):
        self.work = work
        self.run = None
        target = work/'enrollment.dat'
        write(target,b'REA W4-C enrollment placeholder')
        self.high, self.low = enroll_management(ROOT, Path(sys.executable).parent, target, machine, grant, recipe, test=mode)
        self.broker = OwnedServices(self.high['root'])
        self.delegate = OwnedServices(self.low['root'])
        self.request = self.high['delegate_enrollment']['request']
        self.name = self.request['catalog']['service_name']
        write(work/'enrollments.json', json.dumps(dict(high=self.high,low=self.low)).encode())

    def start_delegate(self):
        self.delegate.start('executor')
        self.delegate.start('control')

    def activate(self):
        self.broker.start('executor')
        self.broker.start('control')

    def deactivate(self):
        self.broker.stop('control')
        self.broker.stop('executor')

    def start_broker(self):
        self.activate()
        client = open_client(self.high, self.run)
        self.run = client.run
        return client

    def assert_broker_stopped(self):
        with SCM() as scm:
            state = {role: scm.status(name) for role,name in self.broker.names.items()}
        assert all(row['state']==STOPPED and not row['pid'] for row in state.values()),state
        return state

    def clean(self):
        with SCM() as scm:
            try:
                scm.status(self.name)
            except FileNotFoundError:
                pass
            else:
                raise RuntimeError('Enrolled fixture is still registered; verify the retained recovery evidence')
        removed = self.delegate.uninstall()['removed'] + self.broker.uninstall()['removed']
        assert len(removed) == 4
        def absent():
            with SCM() as scm:
                for name in removed:
                    try:
                        scm.status(name)
                    except FileNotFoundError:
                        continue
                    except OSError as exc:
                        if getattr(exc,'winerror',None) != 1072:
                            raise
                    return False
            return True
        wait(absent,timeout=20)
        return dict(removed=removed, fixture_absent=True, retained_roots=[str(self.delegate.root),str(self.broker.root)])


def dispatch_map(diagnostics):
    return {row['status']['task']:sum(event['event']=='native_dispatch' for event in row['events'])
            for row in diagnostics['operations']}


def workflow(env):
    delegate, activate, pin = native_workflow(env.broker.root, env.delegate.root)
    activations = []
    provision_dispatches = []

    @contextmanager
    def activation():
        with activate() as lab:
            activations.append(lab.capabilities['execution']['process'])
            yield lab
            provision_dispatches.append(dispatch_map(lab._call('diagnostics')))

    state = env.work/'controller.sqlite'
    store = EvidenceStore(state)
    try:
        with delegate as lab:
            result = ManagementWorkflow(lab, activation, pin).run(env.request['recipe']['id'], state, store)
        env.run = result['run_id']
        write(env.work/'first-workflow.json', json.dumps(result).encode())
        assert result['status']=='ready',(result['reason'], {k:v.get('state') for k,v in result['results'].items()})
        assert len(activations)==1
        idle = env.assert_broker_stopped()
        ready = result['results'][START]
        assert ready['evidence_level']=='operation_verified' and ready['tool_version']==env.request['recipe']['version']
        assert result['results'][QUERY]['scm']['winerror']==1060
        assert result['results'][QUERY+'/1']['evidence_level']=='metadata_observed'
        reports=[]
        delegated_dispatches = []
        for _ in range(3):
            with native_workflow(env.broker.root, env.delegate.root)[0] as lab:
                reports.append(ManagementWorkflow(lab, activation, pin).run(env.request['recipe']['id'],
                    state, store, resume=env.run, cleanup=True))
            client = open_client(env.low, env.run)
            try:
                delegated_dispatches.append(dispatch_map(client.call('diagnostics')))
            finally:
                client.call('release')
        assert reports[0]['status']=='completed',reports[0]['reason']
        assert all(row['status']=='completed' and row['evidence']==reports[0]['evidence'] for row in reports)
        assert len(activations)==2,activations
        assert delegated_dispatches == [{QUERY:1, QUERY+'/1':1, START:1, QUERY+'/2':1, STOP:1}]*3
        assert provision_dispatches == [{CREATE:1}, {CREATE:1, DELETE:1}]
        assert len(store.db.execute('SELECT * FROM durable_imports').fetchall())==7
        return dict(status='passed',run=env.run,first=result,completed=reports[0],repeated_resume=2,
                    imports=7,activations=activations,idle_after_create=idle,idle_after_cleanup=env.assert_broker_stopped(),
                    delegated_dispatches=delegated_dispatches, provision_dispatches=provision_dispatches)
    finally:
        store.close()


def delegation(env):
    high = env.start_broker()
    create = high.submit(CREATE, CREATE, parameters(env.request))
    created = finish(high, create, 'created')
    high.call('submit', document=create)
    assert finish(high, create, 'created') == created and dispatches(high,create) == 1
    high.call('release')
    env.deactivate()
    low = open_client(env.low, env.run)
    idle = env.assert_broker_stopped()
    observed = step(low, QUERY, 'inspected')
    assert observed['body']['result']['ownership']['operation_identity']['operation_id']==create['operation_id']
    params = parameters(env.request)
    negatives = {
        'create_as_delegate': denied(lambda:low.submit(CREATE,CREATE,params)),
        'delete_as_delegate': denied(lambda:low.submit(DELETE,DELETE,params)),
        'stale_grant': denied(lambda:low.submit(START,START,dict(params,grant_sha256='0'*64))),
        'wrong_generation': denied(lambda:low.submit(START,START,dict(params,generation='0'*32))),
        'foreign_service': denied(lambda:low.submit(START,START,dict(params,service_name='REA-Lab-Executor'))),
        'arbitrary_command': denied(lambda:low.submit(START,START,dict(params,command='ver'))),
    }
    from rea_lab_worker import operation_id
    doc = dict(operation_id=operation_id(low.identity['worker_id'],low.run,QUERY,QUERY,low.sha,params),
        run_id=low.run,task_id=QUERY,target_sha256=low.sha,operation=QUERY,parameters=params,
        manifest_sha256=low.identity['manifest_sha256'],machine_id='0'*32)
    negatives['wrong_machine'] = denied(lambda:low.call('submit',document=doc))
    doc['machine_id'] = low.identity['machine_id']
    negatives['stale_fence'] = denied(lambda:low.transport.call('submit',dict(run=low.run,
        holder=low.holder,fence=low.fence-1,document=doc)))
    start = low.submit(START,START,params)
    at_cut = in_flight(low,start,'start_applied')
    executor = low.identity['execution']['process']
    cut = env.delegate.crash_for_test('control')
    cut_utc = time.time()
    env.delegate.start('control')
    wait(low.ready,timeout=25)
    low.claim()
    ready = finish(low,start,'ready')
    assert ready['receipt']['completed_utc']>=cut_utc and low.identity['execution']['process']==executor
    assert dispatches(low,start)==1
    stopped = step(low,STOP,'stopped')
    low.call('release')
    high = env.start_broker()
    with SCM() as scm, scm.service(env.name,4):
        marked = step(high,DELETE,'marked_for_delete')
    deleted = step(high,INSPECT,'deleted',INSPECT+'/2')
    high.call('release')
    env.deactivate()
    return dict(status='passed',run=env.run,negative=negatives,created=created,observed=observed,ready=ready,stopped=stopped,
                pending=marked,deleted=deleted,cut=cut,at_cut=at_cut,same_executor=True,start_dispatches=1,create_dispatches=1,
                broker_stopped_during_routine=idle,low_rights=low.identity['providers']['rights'])


def interrupted(env, partial):
    high = env.start_broker()
    params = parameters(env.request)
    create = high.submit(CREATE,CREATE,params)
    at_cut = in_flight(high,create,'registration_created' if partial else 'ownership_established')
    previous = high.identity['execution']['process']
    with privilege('SeDebugPrivilege'):
        cut = env.broker.crash_for_test('executor')
    env.broker.start('executor')
    wait(high.ready, timeout=30)
    high.claim()
    assert high.identity['execution']['process']!=previous
    duplicate = high.call('submit',document=create)
    assert duplicate['state']=='unknown' and duplicate['receipt_sha'] is None and dispatches(high,create)==1
    missing = denied(lambda:high.call('fetch',operation_id=create['operation_id']))
    observed = step(high,INSPECT,'reconciliation_required' if partial else 'inspected')
    if partial:
        rejected = step(high,DELETE,'reconciliation_required')
        low = open_client(env.low,env.run)
        ordinary = step(low,QUERY,'reconciliation_required')
        low.call('release')
        # Manual test cleanup only after the native create event and exact current
        # configuration match. The production recovery path refuses to own it.
        registered = [x['payload']['scm'] for x in at_cut['observations'] if x['payload']['state']=='registration_created'][0]
        with SCM() as scm:
            assert scm.configuration(env.name,extended=True)==registered['config']
            assert scm.status(env.name)['state']==STOPPED
            scm.delete(env.name)
        cleanup = dict(mode='manual exact test registration',rollback_rejected=rejected,delegate_rejected=ordinary)
    else:
        witness = [x['payload']['scm']['fingerprint'] for x in at_cut['observations']
                   if x['payload']['state']=='ownership_established'][0]
        assert observed['body']['result']['scm']['fingerprint']==witness
        cleanup = step(high,DELETE,'deleted')
    high.call('release')
    env.deactivate()
    return dict(status='passed',run=env.run,at_cut=at_cut,cut=cut,duplicate=duplicate,no_receipt=missing,
                native_dispatches=1,reconciled=observed,cleanup=cleanup)


def rollback(env):
    high = env.start_broker()
    created = step(high,CREATE,'created')
    env.deactivate()
    low = open_client(env.low,env.run)
    executable = env.broker.root/'runtime'/FIXTURE_EXE
    raw = executable.read_bytes()
    try:
        executable.write_bytes(raw+b'changed')
        tampered = step(low,START,'reconciliation_required')
        assert 'SHA256' in tampered['body']['result']['reason']
        with SCM() as scm:
            assert scm.status(env.name)['state']==STOPPED
    finally:
        executable.write_bytes(raw)
    low.call('release')
    high = env.start_broker()
    # READ_CONTROL by itself is a metadata-only open and did not conflict
    # with DELETE on the live VM. Request actual directory read access.
    with privilege('SeBackupPrivilege'):
        directory = handle(CreateFile(str(env.broker.root/'active'), 0x80020000, 3, None, 3, 0x02200000, None))
    try:
        blocked = step(high,DELETE,'reconciliation_required')
        assert blocked['body']['result']['winerror'] in (5,32),blocked
        with SCM() as scm:
            assert scm.status(env.name)['state']==STOPPED
    finally:
        Close(directory)
    inspected = step(high,INSPECT,'inspected')
    deleted = step(high,DELETE,'deleted',DELETE+'/1')
    high.call('release')
    env.deactivate()
    return dict(status='passed',run=env.run,created=created,tamper=tampered,blocked_rollback=blocked,
                inspected=inspected,explicit_rollback=deleted)


def collision(env):
    # Use a newly owned conflicting registration; no existing host service is modified.
    with SCM(install=True) as scm:
        foreign_image = subprocess.list2cmdline([str(env.broker.root/'runtime/python.exe'), '-V'])
        scm.create(env.name, foreign_image)
        expected = scm.configuration(env.name,extended=True)
        assert expected['binary'] == foreign_image
    try:
        high = env.start_broker()
        refused = step(high,CREATE,'reconciliation_required')
        assert 'no takeover' in refused['body']['result']['reason']
        rolled_back = step(high,DELETE,'reconciliation_required')
        with SCM() as scm:
            assert scm.configuration(env.name,extended=True) == expected
        high.call('release')
        env.deactivate()
    finally:
        with SCM() as scm:
            assert scm.configuration(env.name,extended=True) == expected
            assert scm.status(env.name)['state'] == STOPPED
            scm.delete(env.name)
    return dict(status='passed',run=env.run,conflicting_configuration_unchanged=True,
                refused_create=refused,refused_rollback=rolled_back)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work',type=Path,required=True)
    parser.add_argument('--config',type=Path,required=True)
    args=parser.parse_args()
    storage=get_platform().storage
    storage.private_directory(args.work)
    config=json.loads(args.config.read_text())
    machine=config['machine_id']
    now=int(time.time())
    runtime=management_runtime_pin(ROOT,Path(sys.executable).parent)
    recipes={case:dict(schema='rea.lab-management-package/1',id='benign-'+case.replace('_','-'),
        version='1.0.'+str(index),source='operator-reviewed-local-runtime',backend='reviewed-python-service/1',
        runtime_sha256=runtime,rollback='owned_service_quarantine')
        for index,case in enumerate(('workflow','delegation','cut_create','cut_partial','rollback','collision'))}
    grant=dict(schema='rea.lab-management-grant/1',id=uuid.uuid4().hex,version=1,principal='operator',
        machines={machine:dict(categories=list(SUPPORTED),service_prefix='REA-Test-'+uuid.uuid4().hex[:8],
                              catalog={r['id']:fingerprint(r) for r in recipes.values()})},
        isolation='research_lab',rollback='owned_reversible',not_before=now-5,expires=now+1800,
        budget=dict(max_staged_bytes=128*1024**2,min_free_bytes=256*1024**2,max_seconds=90))
    before=scm_baseline()
    cases={}
    for case in config['cases']:
        work=storage.private_directory(args.work/case)
        env=None
        try:
            mode = 'control_cut' if case=='delegation' else case if case.startswith('cut_') else 'normal'
            env=Enrollment(work,machine,grant,recipes[case],mode)
            env.start_delegate()
            if case.startswith('cut_'):
                result=interrupted(env,partial=case=='cut_partial')
            else:
                result=globals()[case](env)
            result['cleanup']=env.clean() if 'cleanup' not in result else dict(scm=env.clean(),recovery=result['cleanup'])
        except Exception as exc:
            result=dict(status='blocked',error=type(exc).__name__+': '+str(exc),traceback=traceback.format_exc(),
                        run=env.run if env else None)
            if env:
                try:
                    env.deactivate()
                    result['cleanup']=env.clean()
                except Exception as cleanup:
                    result['cleanup_error']=str(cleanup)
        cases[case]=result
        write(work/'case.json',json.dumps(result).encode())
    after=scm_baseline()
    status='passed' if all(row['status']=='passed' for row in cases.values()) and before==after else 'blocked'
    report=dict(schema='rea.windows-management-proof/1',status=status,cases=cases,baseline_unchanged=before==after,
                baseline_before=before,baseline_after=after,grant_sha256=fingerprint(grant),catalog=recipes)
    write(args.work/'report.json',json.dumps(report).encode())
    return 0 if status=='passed' else 2


if __name__=='__main__':
    raise SystemExit(main())
