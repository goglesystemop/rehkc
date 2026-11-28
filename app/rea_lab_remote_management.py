"""One pinned Windows provisioner activation for one durable operation."""
from contextlib import contextmanager

from rea_lab_management_policy import PROVISIONER, admit
from rea_lab_worker import operation_id
from rea_operations import fingerprint
from rea_task_store import RecoveryRequired


def document(profile, run, task, operation, target, params, *, recovery=False):
    return dict(schema='rea.provisioner-activation/1', run_id=run, task_id=task, operation=operation,
        target_sha256=target, parameters=params, machine_id=profile['expected_machine_id'],
        worker_id=profile['expected_worker_id'], worker_manifest=profile['expected_worker_manifest'],
        operation_id=operation_id(profile['expected_worker_id'], run, task, operation, target, params),
        mode='recover' if recovery else 'submit')


def verify_document(value, request, worker):
    import re
    if (not isinstance(value, dict) or value.get('mode') not in ('submit', 'recover')
            or not isinstance(value.get('run_id'), str) or not re.fullmatch('[a-f0-9]{32}', value['run_id'])
            or not isinstance(value.get('worker_manifest'), str) or not re.fullmatch('[a-f0-9]{64}', value['worker_manifest'])):
        raise ValueError('Invalid provisioner activation document')
    expected = document(dict(expected_machine_id=request['machine_id'], expected_worker_id=worker,
                             expected_worker_manifest=value['worker_manifest']),
        value['run_id'], value['task_id'], value['operation'], fingerprint(request), value['parameters'],
        recovery=value['mode']=='recover')
    if value != expected:
        raise PermissionError('Provisioner activation identity does not match enrolled operation')


def permits_call(activation, call):
    method, args = call['method'], call['arguments']
    if method == 'capabilities':
        return
    if not activation or activation['phase'] != 'active':
        raise PermissionError('No active provisioner operation scope')
    doc = activation['document']
    if args['run'] != doc['run_id']:
        raise PermissionError('RPC run differs from activation')
    if method in ('status', 'fetch', 'cancel') and args['operation_id'] != doc['operation_id']:
        raise PermissionError('RPC operation differs from activation')
    if method == 'claim' and args['target'] != doc['target_sha256']:
        raise PermissionError('RPC target differs from activation')
    if method == 'submit':
        value = {key: doc[key] for key in ('run_id','task_id','operation','operation_id','target_sha256','parameters','machine_id')}
        if doc['mode'] != 'submit' or args['document'] != dict(value, manifest_sha256=doc['worker_manifest']):
            raise PermissionError('Submit differs from activated operation or recovery scope')


def journal(root):
    from rea_lab_registry import load_json
    try:
        return load_json(root/'client/activation.json', private=True)
    except FileNotFoundError:
        return None


def windows_activation(root, manifest, profile, action, doc):
    from rea_lab_platform import get_platform
    from rea_lab_registry import load_json
    from rea_lab_scm import SCM, RUNNING, STOPPED
    from rea_lab_windows_service_install import OwnedServices, service_binary, write_private
    from rea_operations import canonical

    if action not in ('inspect', 'activate', 'deactivate') or manifest['analysis_profile'] != PROVISIONER:
        raise PermissionError('Activation applies only to an enrolled W4-C provisioner')
    storage = get_platform().storage
    owned = OwnedServices(root)
    request = load_json(root/'client/input.dat', private=True)
    pin = load_json(root/'client/remote-provisioner.json', private=True)
    if pin != dict(machine_id=request['machine_id'],worker_id=profile['expected_worker_id'],
                   worker_manifest=doc.get('worker_manifest'),request_sha256=fingerprint(request)):
        raise PermissionError('Remote provisioner operator enrollment differs from activation')
    verify_document(doc, request, profile['expected_worker_id'])
    ident = fingerprint(doc)
    client_dir = root/'client'
    current_path = client_dir/'activation.json'
    history_path = client_dir/('activation-'+ident+'.json')

    def write(state):
        path, stream = storage.temporary_file(client_dir, prefix='activation-')
        try:
            with stream:
                stream.write(canonical(state).encode())
                storage.flush_file(stream)
            storage.atomic_replace(path, current_path)
        finally:
            path.unlink(missing_ok=True)

    def snapshot():
        with SCM() as scm:
            for role in owned.names:
                config = owned.verify(role)
                expected=service_binary(root,owned.names[role],role,owned.state['manifest_sha256'])
                if config['start']!=3 or config['binary']!=expected:
                    raise PermissionError('Provisioner demand-start or sealed SCM image differs')
            return {role: scm.status(name) for role,name in owned.names.items()}

    def stopped(status):
        return all(value['state'] == STOPPED and value['pid'] == 0 for value in status.values())

    with storage.lock(client_dir/'remote-activation.lock'):
        current = journal(root)
        actual = snapshot()
        match = current is not None and current['document'] == doc
        if action == 'activate':
            if match and current['phase'] == 'active' and all(x['state']==RUNNING for x in actual.values()):
                pass
            elif history_path.exists() or not stopped(actual) or (current and current['phase'] != 'closed'):
                raise RecoveryRequired('Prior activation needs reconciliation; automatic restart refused')
            else:
                admit(request, PROVISIONER, doc['operation'], doc['task_id'], doc['parameters'])
                current = dict(document=doc, activation_id=ident, phase='intent')
                write_private(history_path,canonical(current).encode())
                write(current)
                try:
                    owned.start('executor')
                    owned.start('control')
                    actual = snapshot()
                    if not all(x['state']==RUNNING and x['pid'] for x in actual.values()):
                        raise RecoveryRequired('Provisioner SCM readiness unconfirmed')
                except Exception:
                    # Intent survives caller loss and any failed stop or postcondition.
                    for role in ('control','executor'):
                        owned.stop(role)
                    if stopped(snapshot()):
                        write(dict(current,phase='closed'))
                    raise
                current = dict(current, phase='active')
                write(current)
        elif action == 'deactivate':
            if not match:
                raise RecoveryRequired('Closure requires the matching activation intent')
            for role in ('control','executor'):
                owned.stop(role)
            actual = snapshot()
            if not stopped(actual):
                raise RecoveryRequired('Provisioner closure unconfirmed')
            current = dict(current,phase='closed')
            write(current)
        return dict(activation_id=ident, operation_id=doc['operation_id'], machine_id=doc['machine_id'],
                    phase=current['phase'] if current and current['document']==doc else 'unrecorded',
                    scm=actual, stopped=stopped(actual))


class RemoteProvisioner:
    def __init__(self, profile):
        from rea_lab_ssh_transport import SshLabTransport
        self.profile = profile
        self.transport = SshLabTransport(profile)
        if self.transport.registry['machine_id'] != profile['expected_machine_id']:
            raise PermissionError('Remote activation machine differs from pinned Lab Registry')
        self.events = []

    def reconcile(self, doc):
        status = self.transport.activation('inspect', doc)
        if status['phase'] in ('intent','active','closed'):
            status = self.transport.activation('deactivate', doc)
        if status['stopped'] is not True:
            raise RecoveryRequired('Provisioner closure unconfirmed; inspect/reconcile required')
        return status

    @contextmanager
    def for_operation(self, master, task, invocation, recovery):
        from rea_lab_client import LabTools
        doc = document(self.profile, master.run_id, task, invocation.operation, master.digest,
                       invocation.parameters, recovery=recovery)
        master.record('controller','provisioner_activation_intent',doc,invocation.evidence_refs)
        lab = None
        try:
            opened = self.transport.activation('activate', doc)
            if opened['phase'] != 'active':
                raise RecoveryRequired('Provisioner activation unconfirmed')
            lab = LabTools(self.profile)
            yield lab
        finally:
            if lab is not None:
                lab.close()
            try:
                closed = self.reconcile(doc)
            except (OSError, TimeoutError, RecoveryRequired) as exc:
                master.record('controller','provisioner_closure',dict(document=doc,state='unknown',reason=str(exc)))
                raise RecoveryRequired('Provisioner closure unconfirmed; reconcile the same activation') from exc
            master.record('controller','provisioner_closure',dict(document=doc,state='stopped',observation=closed))
            self.events.append(closed)
