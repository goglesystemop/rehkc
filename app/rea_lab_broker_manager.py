"""Operator-only broker lifecycle over the existing coordinator and evidence import."""
from rea_lab_registry import immutable_request
from rea_lab_service_broker_policy import (
    CREATE, DELETE, INSPECT, OPERATIONS, PRIVILEGE, SCOPE, START, STOP, parameters, request_for,
)
from rea_operations import Authority, Invocation, OperationRegistry, fingerprint
from rea_run_coordinator import RunCoordinator
from rea_task_store import RecoveryRequired


def assess_service_preparation(capabilities, *, authorized, package_verified):
    provider=capabilities.get('providers',{})
    request=provider.get('request',{})
    try:
        valid=(provider.get('input_scope')==SCOPE and set(capabilities['operations'])==set(OPERATIONS)
            and request==request_for(capabilities['machine_id'],request['pair'],request['root'],
                                    request['catalog']['files'],request['grant']['expires_utc'])
            and provider.get('request_sha256')==fingerprint(request))
    except (KeyError,TypeError,ValueError):
        valid=False
    if not valid:
        state='blocked'
    elif authorized is not True:
        state='authorization_required'
    elif package_verified is not True:
        state='package_verification_required'
    else:
        state='scoped_service_available'
    return dict(state=state,runtime_verified=False,input_scope=SCOPE)


class BrokerManager:
    def __init__(self, lab):
        self.lab=lab
        self.machine=lab.capabilities['machine_id']
        self.request=lab.capabilities['providers']['request']
        if assess_service_preparation(lab.capabilities,authorized=True,package_verified=True)['state']!='scoped_service_available':
            raise ValueError('Sealed broker enrollment required')
        self.registry=OperationRegistry()
        lab.register_durable_operations(self.registry,prefix='lab.service.')
        self.authority=Authority('operator',{self.machine:dict(operations=list(OPERATIONS),privileges=[PRIVILEGE])})

    def run(self, state, store, *, resume=None, reconcile=False):
        if reconcile and resume is None:
            raise ValueError('Explicit resume ID required for reconciliation')
        target=immutable_request(self.request,state)
        execution=self.lab.capabilities['execution']
        configuration=dict(scope=SCOPE,request=self.request,worker=self.lab.worker_identity,
            configuration_sha256=execution['configuration_sha256'],service=execution['service'])
        coordinator=RunCoordinator(target,store,self.registry,self.authority,run_id=resume,configuration=configuration,
                                   window_seconds=180,wall_seconds=1800)
        results={};status='blocked';reason=None
        def step(op, expected=None, task=None):
            task=task or op
            inv=Invocation(op,parameters(self.request),machine=self.machine)
            result=coordinator.execute(task,inv,handler=lambda ctx,_:self.lab.execute_management(ctx,inv))
            results[task]=result
            if expected and result.get('state')!=expected:
                raise RecoveryRequired('Broker postcondition needs review: '+task)
            return result
        try:
            if reconcile:
                observed=step(INSPECT,task=INSPECT+'/1')
                if observed['state']!='deleted':
                    if observed['state']!='inspected':
                        raise RecoveryRequired('No independently verified owned service to reconcile')
                    if observed['scm']['status']['state']==4:
                        step(STOP,'stopped')
                    step(DELETE,'deleted')
                status='reconciled'
            else:
                step(CREATE,'created')
                step(INSPECT,'inspected')
                step(START,'ready')
                step(STOP,'stopped')
                step(DELETE,'deleted')
                status='completed'
        except RecoveryRequired as exc:
            reason=str(exc)
        finally:
            coordinator.close(completed=status in ('completed','reconciled'),reason=reason or status)
        return dict(schema='rea.windows-broker-report/1',status=status,reason=reason,run_id=coordinator.run_id,
            results=results,evidence=store.read(coordinator.run_id,coordinator.master.digest),
            durable_state=coordinator.journal.run(coordinator.run_id)['state'])
