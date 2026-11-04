"""Deterministic requirement, catalog selection and preparation on RunCoordinator."""
import time
from urllib.request import urlopen

from rea_lab_portable_policy import (
    ANALYSIS, ACTION, CHUNK, HEALTH, INSPECT, INSTALL, OPERATIONS, PRIVILEGE,
    ROLLBACK, SCOPE, STAGE, VERIFY, request_for, parameters, verified_archive,
)
from rea_operations import Authority, Invocation, Operation, OperationRegistry, fingerprint
from rea_model_adapter import object_schema
from rea_run_coordinator import RunCoordinator
from rea_task_store import RecoveryRequired

PLAN = 'lab.portable.plan'


def download(catalog):
    with urlopen(catalog['source'],timeout=25) as response:
        if not response.geturl().startswith(('https://github.com/','https://release-assets.githubusercontent.com/')):
            raise ValueError('Unexpected portable asset redirect')
        data=response.read(catalog['bytes']+1)
    with verified_archive(catalog,data):
        return data


def plan(request, requirement, observation, now=None):
    now=time.time() if now is None else now
    items=observation.get('data',{}).get('items',[])
    matches=[item for item in items if item.get('id')==requirement]
    if (requirement!=request['catalog']['id'] or observation.get('section')!='tools'
            or observation.get('machine_id')!=request['machine_id']
            or not 0<=now-observation.get('received_utc',float('inf'))<900
            or len(matches)!=1 or matches[0].get('state')!='unavailable'):
        raise RecoveryRequired('Current approved W1 inventory must establish the missing tool')
    if not request['grant']['not_before'] <= now < request['grant']['expires']:
        raise RecoveryRequired('Portable management grant expired')
    return dict(requirement=requirement,state='approved', inventory_sha256=fingerprint(observation),
                request_sha256=fingerprint(request), steps=[STAGE,VERIFY,INSTALL,HEALTH,ANALYSIS])


class PortableWorkflow:
    def __init__(self, lab):
        self.lab=lab
        self.machine=lab.capabilities['machine_id']
        provider=lab.capabilities['providers']
        self.request=provider['request']
        if (provider['input_scope']!=SCOPE or provider['request_sha256']!=fingerprint(self.request)
                or request_for(self.machine,self.request['grant'],self.request['catalog']['id'],
                               self.request['target_sha256'])!=self.request
                or set(lab.capabilities['operations'])!=set((*OPERATIONS,ANALYSIS))):
            raise RecoveryRequired('Pinned portable catalog capabilities required')
        self.registry=OperationRegistry()
        lab.register_durable_operations(self.registry,prefix='lab.portable.')
        lab.register_durable_operations(self.registry)
        self.registry.register(Operation(PLAN,'1',object_schema({}),None,effect='compute',
            discover=lambda master,invocation:dict(ready=master.digest==self.request['target_sha256'])))
        self.authority=Authority('operator',{self.machine:dict(operations=list(self.registry.operations),
                                                                privileges=['user',PRIVILEGE])})

    def run(self, target, evidence, inventory=None, artifact=None, *, resume=None, rollback=False):
        cfg=dict(request=self.request,worker=self.lab.worker_identity,inventory=inventory,rollback=rollback)
        c=RunCoordinator(target,evidence,self.registry,self.authority,configuration=cfg,run_id=resume,
                         window_seconds=420,wall_seconds=3600)
        results={};status='blocked';reason=None

        def execute(operation, expected, task=None, params=None, parent=None):
            task=task or operation
            inv=Invocation(operation,params if params is not None else parameters(self.request),machine=self.machine,
                           evidence_refs=() if not parent else (results[parent]['evidence_ref'],))
            if operation==ANALYSIS:
                def handler(ctx, _):
                    packet=self.lab.execute(ctx,dict(operation=ACTION))
                    with c.journal.transaction():
                        return self.lab._import(ctx,dict(operation=ACTION),packet,inv.evidence_refs)['result']
            else:
                def handler(ctx, _):
                    return self.lab.execute_management(ctx,inv)
            result=c.execute(task,inv,dependencies=() if not parent else (parent,),handler=handler)
            results[task]=result
            if result.get('state') not in ((expected,) if isinstance(expected,str) else expected):
                raise RecoveryRequired(str(result.get('reason',result.get('state'))))
        try:
            if c.master.digest!=self.request['target_sha256']:
                raise RecoveryRequired('Portable workflow PE target mismatch')
            if c.was_completed:
                status='completed'
            elif rollback:
                execute(INSPECT,('installation_verified','blocked','rolled_back'))
                if not results[INSPECT].get('install_operation_id'):
                    raise RecoveryRequired('Portable rollback has no independently observed ownership')
                execute(ROLLBACK,'rolled_back',parent=INSPECT)
                status='completed'
            else:
                catalog=self.request['catalog']
                def approve(ctx,_):
                    value=plan(self.request,catalog['id'],inventory)
                    source=ctx.publish('lab_inventory_snapshot',inventory)
                    return dict(value,evidence_ref=ctx.publish('lab_preparation_plan',value,[source]))
                results[PLAN]=c.execute(PLAN,Invocation(PLAN,machine=self.machine),handler=approve)
                raw=artifact if artifact is not None else download(catalog)
                with verified_archive(catalog,raw):
                    pass
                previous=PLAN
                for i,offset in enumerate(range(0,len(raw),CHUNK)):
                    task=f'{STAGE}/{i}'
                    execute(STAGE,'staged',task,parameters(self.request,i,raw[offset:offset+CHUNK]),previous)
                    previous=task
                execute(VERIFY,'archive_verified',parent=previous)
                execute(INSTALL,'installation_verified',parent=VERIFY)
                execute(HEALTH,'operation_verified',parent=INSTALL)
                execute(ANALYSIS,'operation_verified',params={},parent=HEALTH)
                status='completed'
        except (OSError,ValueError,RecoveryRequired) as exc:
            reason=str(exc)
        finally:
            c.close(completed=status=='completed',reason=reason or status)
        return dict(schema='rea.portable-report/1',status=status,reason=reason,run_id=c.run_id,results=results,
                    evidence=evidence.read(c.run_id,c.master.digest),tasks=c.journal.tasks(c.run_id))
