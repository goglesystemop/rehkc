"""W1 metadata tasks on the existing scheduler, evidence and durable coordinator."""
import json
import time
from rea_operations import OperationRegistry,Operation,Invocation,Authority,fingerprint
from rea_model_adapter import object_schema
from rea_orchestrator import Task
from rea_run_coordinator import RunCoordinator
from rea_task_store import RecoveryRequired
from rea_lab_registry import SECTIONS,OPERATIONS,assess,immutable_request,validate_profile,validate_request
from rea_lab_ssh import SSHObserver,AccessBlocked,InvalidObservation

class LabManager:
    def __init__(self,profile,request,observer=None):
        self.profile=validate_profile(profile);self.request=validate_request(request,profile)
        self.observer=observer or SSHObserver(profile);self.registry=OperationRegistry();self.machine=profile['machine_id']
        self.authority=Authority(profile['authority']['principal'],{self.machine:profile['authority']})
        for section,name in zip(SECTIONS,OPERATIONS):
            ids=[t['id'] for t in profile['catalog']['tools']] if section=='tools' else profile['catalog'].get(section,[])
            schema=object_schema({}) if section=='host' else object_schema({'ids':{'type':'array','items':{'type':'string','enum':ids},'maxItems':64}})
            def observe(ctx,parameters,section=section):return self.observe(ctx,section,parameters)
            self.registry.register(Operation(name,'1',schema,observe,resource='ssh-inventory',effect='read',
                discover=self.discover,recover=self.recover,max_attempts=profile['budgets']['attempts'],
                verification='fixed metadata template, pinned SSH identity, strict JSON; no native tool/runtime verification'))
        self.registry.register(Operation(OPERATIONS[-1],'1',object_schema({}),self.evaluate,effect='compute',discover=self.discover,recover=self.recover))
    def assess_preparation(self, tool, observation, *, package_worker=None, authorized=False, now=None):
        from rea_lab_registry import assess_tool_preparation
        if tool not in {entry['id'] for entry in self.profile['catalog']['tools']}:
            raise ValueError('Tool outside this Lab Registry catalog')
        return assess_tool_preparation(tool,observation,ttl=self.profile['budgets']['ttl_seconds'],
            package_worker=package_worker,authorized=authorized,now=now)
    def assess_service_preparation(self, broker_worker, *, authorized=False, package_verified=False):
        from rea_lab_broker_manager import assess_service_preparation
        return assess_service_preparation(broker_worker,authorized=authorized,package_verified=package_verified)
    def discover(self,master,invocation):
        master.check()
        return dict(ready=invocation.machine==self.machine,machine=self.machine,scope='metadata_only',profile_sha256=fingerprint(self.profile))
    def recover(self,master,invocation,row):
        master.check()
        if row['state']=='failed':
            try:kind=json.loads(row['error'])['type']
            except (ValueError,TypeError,KeyError):kind='unknown'
            if kind not in ('TimeoutError','AccessBlocked','ConnectionError','AnalysisStopped'):return dict(state='wait',reason='Invalid/deterministic response; unchanged retry refused')
        return dict(state='retry',reason='Explicit bounded read-only observation; old observation retained, remote cancellation NOT inferred; host key rechecked on next attempt')
    def observe(self,ctx,section,parameters):
        catalog={k:[] for k in ('roots','tools','services','processes')};catalog['roots']=self.profile['catalog']['roots']
        if section!='host':
            selected=parameters['ids']
            if len(set(selected))!=len(selected):raise ValueError('Duplicate requested IDs')
            catalog[section]=[t for t in self.profile['catalog']['tools'] if t['id'] in selected] if section=='tools' else selected
        try:snapshot=self.observer.observe(section,catalog,ctx.check)
        except (AccessBlocked,TimeoutError,InvalidObservation) as exc:
            ctx.publish('lab_observation_incomplete',dict(input_scope='lab_request',section=section,state='blocked',
                reason=str(exc)[:1000],remote_cancellation_confirmed=False))
            raise
        snapshot=dict(snapshot,input_scope='lab_request',request_sha256=ctx.master.digest,lab_id=self.profile['lab_id'],
            machine_id=self.machine,profile_sha256=fingerprint(self.profile),ttl_seconds=self.profile['budgets']['ttl_seconds'])
        parents=[e['id'] for e in ctx.evidence('lab_inventory_snapshot') if e['payload']['section']=='host'] if section!='host' else []
        return ctx.publish('lab_inventory_snapshot',snapshot,parents)
    def evaluate(self,ctx,parameters):
        rows=ctx.evidence('lab_inventory_snapshot');snapshots=[e['payload'] for e in rows]
        result=assess(self.request,snapshots,self.profile)
        return ctx.publish('lab_suitability',dict(result,assessed_utc=time.time(),snapshot_refs=[e['id'] for e in rows]),[e['id'] for e in rows])
    def tasks(self):
        tasks=[]
        for section,name in zip(SECTIONS,OPERATIONS):
            if section not in self.request['requested_sections']:continue
            params={} if section=='host' else {'ids':[t['id'] for t in self.profile['catalog']['tools']] if section=='tools' else self.profile['catalog'][section]}
            op=self.registry.operations[name]
            tasks.append(Task(section,lambda ctx,op=op,params=params:op.handler(ctx,params),
                dependencies=() if section=='host' else ('host',),resource='ssh-inventory',invocation=Invocation(name,params,machine=self.machine)))
        tasks.append(Task('evaluate',lambda ctx:self.evaluate(ctx,{}),dependencies=tuple(t.name for t in tasks),
            invocation=Invocation(OPERATIONS[-1],{},machine=self.machine)))
        return tasks
    def run(self,state,evidence,resume=None):
        request_path=immutable_request(self.request,state)
        configuration=dict(input_scope='lab_request',profile_sha256=fingerprint(self.profile),template_sha256=self.observer.template_sha256,
            request=self.request,metadata_only=True)
        c=RunCoordinator(request_path,evidence,self.registry,self.authority,run_id=resume,configuration=configuration,
            window_seconds=240,wall_seconds=86400,budgets={'active_ms':3600000})
        status='completed';reason=None
        try:
            if not c.was_completed:c.master.run(self.tasks())
        except RecoveryRequired as exc:status='blocked';reason=str(exc)
        finally:
            run_id=c.run_id;target=c.master.digest;c.close(completed=status=='completed',reason=reason or 'W1 metadata workflow completed')
        rows=evidence.read(run_id,target);snapshots=[e for e in rows if e['kind']=='lab_inventory_snapshot']
        failures=[e for e in rows if e['kind']=='lab_observation_incomplete']
        if failures and status=='blocked':reason=failures[-1]['payload']['reason']
        stored=[e for e in rows if e['kind']=='lab_suitability']
        current=assess(self.request,[e['payload'] for e in snapshots],self.profile)
        if status!='completed':
            current['status']='indeterminate';current['blockers'].append('Workflow incomplete; observation task receipts not all committed')
        return dict(schema='rea.lab-report/1',run_id=run_id,input_scope='lab_request',request_sha256=target,
            workflow_status=status,reason=reason,metadata_only=True,runtime_verified=False,native_analysis_started=False,
            current_assessment=current,
            stored_assessment=stored[-1]['payload'] if stored else None,snapshot_refs=[e['id'] for e in snapshots],
            evidence=rows,tasks=c.journal.tasks(run_id),durable_state=c.journal.run(run_id)['state'])
