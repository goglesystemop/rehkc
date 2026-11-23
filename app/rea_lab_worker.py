"""Independent, authenticated native Lab Worker; explicit opt-in, no installation.

Generic trusted operation registry; bundled backend exposes existing static adapters
only. VM control, installation, arbitrary commands and GUI automation are not exposed.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hashlib
import hmac
import json
import os
import platform
from pathlib import Path
import re
import secrets
import socket
import signal
import socketserver
import ssl
import stat
import threading
import time
from types import SimpleNamespace
import uuid

from rea_lab_store import LabStore
from rea_lab_platform import get_platform
from rea_lab_protocol import MAX_MESSAGE,decode,private_secret,sign
from rea_operations import Authority,Invocation,OperationRegistry,canonical,fingerprint
from rea_analysis import signature,digest_file
from rea_task_store import RecoveryRequired,OwnershipLost


class NativeOperationFailed(RuntimeError):
    """Trusted adapter attests a FINAL ordinary error, not lost/uncertain completion."""


def operation_id(worker_id, run, task, operation, target, parameters):
    return fingerprint(dict(worker=worker_id,run=run,task=task,operation=operation,target=target,parameters=parameters))


def _manifest_backend_identity(backend_identity):
    """Strip volatile guest-privilege receipt/expiry/probe fields from the static `LabService.manifest` preimage."""
    if not isinstance(backend_identity, dict) or not backend_identity:
        return {}
    from rea_lab_guest_privilege import GUEST_PRIVILEGE_PROFILE_SCHEMA, static_guest_privilege_identity
    cleaned = {}
    for k, v in backend_identity.items():
        if k == 'guest_privilege' and isinstance(v, dict):
            cleaned[k] = static_guest_privilege_identity(v)
        elif k == 'native_backend' and isinstance(v, dict) and v.get('schema') == GUEST_PRIVILEGE_PROFILE_SCHEMA:
            cleaned[k] = static_guest_privilege_identity(v)
        else:
            cleaned[k] = v
    return cleaned


class LabService:
    def __init__(self, store, registry, targets, clients, *, workers=2,backend_identity=None,execution_identity=None,start_dispatcher=True,ready=True):
        if not 1<=workers<=4:raise ValueError('Lab Worker concurrency must be 1–4')
        self.store,self.registry=store,registry
        self.targets={k:Path(v).resolve(strict=True) for k,v in targets.items()}
        for sha,path in self.targets.items():
            if digest_file(path)!=sha:raise ValueError('Worker target catalog SHA256 mismatch')
        self.clients=clients;self.keys={name:private_secret(v['token_file']) for name,v in clients.items()}
        self.backend_identity=backend_identity or {}
        if execution_identity is not None:
            self.execution=execution_identity;store.execution_identity=execution_identity
        public_grants={name:{k:v for k,v in grant.items() if k!='token_file'} for name,grant in clients.items()}
        manifest_backend=_manifest_backend_identity(self.backend_identity)
        self.manifest=fingerprint(dict(registry=registry.manifest,targets={k:str(v) for k,v in self.targets.items()},
                                       authorities=public_grants,backend=manifest_backend))
        self._guest_privilege_backend=getattr(registry,'guest_privilege_backend',None)
        if getattr(self._guest_privilege_backend,'production_backend',False):
            if getattr(self._guest_privilege_backend,'authority_mode','advanced_attested_lab')!='disposable_lab_full_guest':
                from rea_lab_isolation_verifier import DurableReceiptLedger
                ledger_path=Path(store.root)/'isolation-receipt-ledger.sqlite'
                try:
                    self._guest_privilege_backend.bind_receipt_ledger(DurableReceiptLedger(ledger_path))
                except Exception as exc:
                    raise RecoveryRequired(f'Corrupted/unreadable isolation receipt ledger; refusing unsafe startup: {exc}') from exc
            self._guest_privilege_backend.bind_worker_manifest(self.manifest)
            if isinstance(self.backend_identity.get('guest_privilege'),dict):
                self.backend_identity=dict(self.backend_identity,guest_privilege=dict(self._guest_privilege_backend.native_identity))
        self.stop=threading.Event();self.wake=threading.Event();self.active={};self.nonces={};self.mutex=threading.RLock()
        self._revoked_grants=set();self._min_epoch_by_run={};self._active_cancel_events={};self._op_grant_meta={}
        with store.lock:
            for (seq, ev_name, raw_rev) in store.db.execute(
                "SELECT seq, event, payload FROM lab_events WHERE operation IS NULL "
                "AND event IN ('privilege_revoked','privilege_epoch_ratchet') ORDER BY seq"
            ).fetchall():
                try:
                    rev_doc=json.loads(raw_rev)
                except Exception as exc:
                    raise RecoveryRequired(f'Corrupted {ev_name} JSON at seq={seq}; refusing unsafe startup') from exc
                if not isinstance(rev_doc,dict):
                    raise RecoveryRequired(f'Malformed {ev_name} payload at seq={seq}; refusing unsafe startup')
                rrun=rev_doc.get('run')
                repoch=rev_doc.get('min_epoch')
                if not isinstance(rrun,str) or not re.fullmatch('[a-f0-9]{32}',rrun):
                    raise RecoveryRequired(f'Malformed {ev_name} run_id at seq={seq}; refusing unsafe startup')
                if type(repoch) is not int or repoch<1:
                    raise RecoveryRequired(f'Malformed {ev_name} min_epoch at seq={seq}; refusing unsafe startup')
                if ev_name=='privilege_revoked':
                    rgid=rev_doc.get('grant_id')
                    if not isinstance(rgid,str) or not re.fullmatch('[a-f0-9]{32}',rgid):
                        raise RecoveryRequired(f'Malformed privilege_revoked grant_id at seq={seq}; refusing unsafe startup')
                    self._revoked_grants.add(rgid)
                self._min_epoch_by_run[rrun]=max(self._min_epoch_by_run.get(rrun,0),repoch)
        self.ready=threading.Event()
        if ready:self.ready.set()
        self.pool=ThreadPoolExecutor(max_workers=workers,thread_name_prefix='rea-lab-native');self.workers=workers
        with store.transaction():
            stale=[r[0] for r in store.db.execute("SELECT id FROM lab_operations WHERE state='accepted'")
                   if store.operation(r[0])['input']['manifest_sha256']!=self.manifest]
            for ident in stale:
                store.db.execute("UPDATE lab_operations SET state='reconciliation_required',error='Worker manifest changed' WHERE id=?",(ident,))
                store._event(ident,'reconciliation_required',dict(reason='Worker manifest changed; queue not replayed'))
        self.dispatcher=threading.Thread(target=self._dispatch,name='rea-lab-dispatch',daemon=True)
        if start_dispatcher:self.start_dispatcher()

    def start_dispatcher(self):self.dispatcher.start()
    def mark_ready(self):self.ready.set();self.wake.set()
    def mark_unready(self):self.ready.clear();self.wake.set()

    def _guest_privilege_meta(self):
        be = getattr(self, '_guest_privilege_backend', None)
        if getattr(be, 'production_backend', False) and isinstance(getattr(be, 'native_identity', None), dict):
            return dict(be.native_identity)
        gp = self.backend_identity.get('guest_privilege')
        if isinstance(gp, dict):
            return gp
        reg_gp = getattr(self.registry, 'guest_privilege_identity', None)
        return reg_gp if isinstance(reg_gp, dict) else None

    @property
    def identity(self):
        from rea_lab_os_context import collect_local_os_details
        identity=dict(protocol='rea.lab/1',worker_id=self.store.worker_id,machine_id=self.store.machine_id,
                    manifest_sha256=self.manifest,operations=self.registry.manifest,
                    runtime=dict(session=self.store.session,pid=os.getpid()),
                    readiness=dict(ready=self.ready.is_set(),draining=self.stop.is_set()),
                    inventory=dict(os=platform.system(),architecture=platform.machine(),cpu_count=os.cpu_count(),
                        os_details=collect_local_os_details(),
                        owner_scope='trusted registered handlers only',analysis_toolchain_identity=self.backend_identity.get('analysis_toolchain_identity')))
        if hasattr(self,'execution'):identity['execution']=self.execution
        if self.backend_identity.get('native_backend'):identity['providers']=self.backend_identity['native_backend']
        gp_meta=self._guest_privilege_meta()
        if gp_meta is not None:identity['guest_privilege']=gp_meta
        return identity

    def _authorized(self, client, target, operation=None, parameters=None):
        grant=self.clients[client]
        if target not in grant['targets'] or target not in self.targets:raise PermissionError('Target outside Worker grant')
        if operation:
            if operation not in self.registry.operations:raise PermissionError('Operation is not registered')
            invocation=Invocation(operation,parameters or {},machine=self.store.machine_id)
            op=self.registry.resolve(invocation)
            authority=Authority(client,{self.store.machine_id:dict(operations=grant['operations'],privileges=grant.get('privileges',['user']),
                parameter_schemas=grant.get('parameter_schemas',{}))})
            if not authority.permits(invocation,op):raise PermissionError('Operation outside Worker grant')
            # Destructive handlers need a future concrete server-side approval receipt.
            if op.effect in ('destructive','sandbox'):raise PermissionError('This Worker profile does not authorize destructive/sandbox execution')

    def rpc(self, request):
        content=request['content'];client=content.get('client');key=self.keys.get(client)
        if key is None or not hmac.compare_digest(request.get('mac',''),sign(key,content)):raise PermissionError('Lab authentication failed')
        with self.mutex:
            nonce=content.get('nonce')
            if (content.get('protocol')!='rea.lab/1' or content.get('worker_id')!=self.store.worker_id
                    or not isinstance(nonce,str) or not re.fullmatch('[a-f0-9]{32}',nonce)
                    or type(content.get('utc')) not in (int,float) or abs(time.time()-content['utc'])>30):
                raise PermissionError('Lab request identity/freshness mismatch')
            self.nonces={n:stamp for n,stamp in self.nonces.items() if stamp>time.time()-60}
            if nonce in self.nonces or len(self.nonces)>=4096:raise PermissionError('Lab request replay/nonce quota')
            self.nonces[nonce]=time.time()
        self.store.accept_nonce(client,nonce)
        try:result=self.command(client,content['method'],content['arguments']);reply=dict(ok=True,result=result)
        except Exception as exc:reply=dict(ok=False,error=type(exc).__name__+': '+str(exc)[:2000])
        value=dict(reply,nonce=nonce,worker_id=self.store.worker_id)
        return dict(content=value,mac=sign(key,value))

    def command(self, client, method, args):
        grant=self.clients[client];realm=grant.get('realm',client)
        if method=='capabilities':return self.identity
        if method=='control_audit':
            if grant.get('control_audit') is not True or set(args)!={'phase'} or args['phase'] not in ('ready','draining','stopped'):
                raise PermissionError('Control audit outside sealed service grant')
            self.store.event(None,'control_service_lifecycle',dict(client=client,phase=args['phase']));return {'recorded':True}
        if not self.ready.is_set():raise RecoveryRequired('Executor not ready; no operation admitted')
        if method=='claim':
            if not re.fullmatch('[a-f0-9]{32}',args['run']) or not re.fullmatch('[a-f0-9]{64}',args['holder']):raise ValueError('Invalid run/holder identity')
            self._authorized(client,args['target'])
            return dict(fence=self.store.claim_run(args['run'],args['target'],realm,args['holder']))
        if method in ('resource_inspect','resource_reconcile','resource_release'):
            from rea_lab_reconciliation import command
            return command(self,realm,client,method,args)
        if method not in ('renew','release','submit','status','fetch','cancel','diagnostics','revoke_privilege'):raise PermissionError('Unknown Lab RPC method')
        run,holder,fence=args['run'],args['holder'],args['fence']
        with self.store.lock:self.store._fenced(run,realm,holder,fence)
        if method=='revoke_privilege':
            gid=args.get('grant_id')
            min_epoch=args.get('min_epoch',1)
            if not isinstance(gid,str) or not re.fullmatch('[a-f0-9]{32}',gid) or type(min_epoch) is not int or min_epoch<1:
                raise ValueError('Invalid privilege revocation arguments')
            queued_cancelled=[];inflight_signalled=[]
            with self.mutex:
                new_min_epoch=max(self._min_epoch_by_run.get(run,0),min_epoch)
                # Atomically persist revocation + cancel matching queued ops in ONE SQLite transaction
                # BEFORE mutating in-memory state, signalling in-flight work, or acknowledging RPC.
                with self.store.transaction():
                    self.store._fenced(run,realm,holder,fence)
                    qrows=self.store.db.execute(
                        "SELECT id FROM lab_operations WHERE run=? AND realm=? AND state='accepted'",
                        (run,realm),
                    ).fetchall()
                    now_ts=time.time()
                    for (qop,) in qrows:
                        qrow=self.store.operation(qop)
                        qdoc=qrow['input']
                        if not qdoc['operation'].startswith('lab.guest.'):continue
                        qtok=qdoc.get('parameters',{}).get('grant_token',{})
                        qclaims=qtok.get('claims',{}) if isinstance(qtok,dict) else {}
                        qepoch_raw=qclaims.get('approval_epoch')
                        qepoch=qepoch_raw if type(qepoch_raw) is int else 0
                        if qclaims.get('grant_id')==gid or qepoch<new_min_epoch:
                            self.store.db.execute(
                                "UPDATE lab_operations SET state='cancelled',ended=? WHERE id=? AND state='accepted'",
                                (now_ts,qop),
                            )
                            self.store._event(qop,'cancelled',dict(
                                reason='privilege revoked before dispatch',
                                grant_id=gid,min_epoch=new_min_epoch,
                            ))
                            queued_cancelled.append(qop)
                    self.store._event(None,'privilege_revoked',dict(
                        run=run,grant_id=gid,min_epoch=new_min_epoch,
                        queued_cancelled=queued_cancelled,
                        rollback_guaranteed=False,
                    ))
                # Durable commit succeeded; now update in-memory gates & signal active in-flight work.
                self._revoked_grants.add(gid)
                self._min_epoch_by_run[run]=new_min_epoch
                for active_op,ev in list(self._active_cancel_events.items()):
                    meta=self._op_grant_meta.get(active_op)
                    if meta and meta[0]==run and (meta[1]==gid or meta[2]<new_min_epoch):
                        ev.set()
                        inflight_signalled.append(active_op)
            return dict(
                revoked=True,remote_confirmed=True,grant_id=gid,min_epoch=new_min_epoch,
                queued_cancelled=queued_cancelled,in_flight_signalled=inflight_signalled,
                new_work_blocked=True,rollback_guaranteed=False,
                cancellation_semantics='best_effort_local_signal_only_remote_rollback_not_guaranteed',
            )
        if method=='diagnostics':
            if grant.get('diagnostics') is not True:raise PermissionError('Diagnostics not granted')
            with self.store.lock:
                rows=self.store.db.execute('SELECT id FROM lab_operations WHERE run=? AND realm=? ORDER BY rowid LIMIT 65',(run,realm)).fetchall()
                ids=[r[0] for r in rows[:64]];operations=[]
                for ident in ids:
                    row=self.store.operation(ident);self._authorized(client,row['input']['target_sha256'])
                    events=[dict(seq=r[0],event=r[1],payload=json.loads(r[2])) for r in self.store.db.execute('SELECT seq,event,payload FROM lab_events WHERE operation=? ORDER BY seq LIMIT 128',(ident,))]
                    observations=[json.loads(r[0]) for r in self.store.db.execute('SELECT event FROM lab_observations WHERE operation=? ORDER BY id',(ident,))]
                    operations.append(dict(status=self._status(row),events=events,observations=observations))
                # Never expose other runs' lease holders through service health.
                audit=[dict(seq=r[0],event=r[1],payload=json.loads(r[2])) for r in self.store.db.execute("SELECT seq,event,payload FROM lab_events WHERE operation IS NULL AND event IN ('worker_started','service_ready','service_draining','control_service_lifecycle') ORDER BY seq DESC LIMIT 64")]
                return dict(operations=operations,truncated=len(rows)>64,lifecycle_audit=audit,
                    synchronous=self.store.db.execute('PRAGMA synchronous').fetchone()[0],
                    journal_mode=self.store.db.execute('PRAGMA journal_mode').fetchone()[0])
        if method=='renew':self.store.renew(run,realm,holder,fence);return {'renewed':True}
        if method=='release':self.store.release(run,realm,holder,fence);return {'released':True}
        if method=='submit':
            doc=args['document']
            expected={'operation_id','run_id','task_id','target_sha256','operation','parameters','manifest_sha256','machine_id'}
            if set(doc)!=expected or doc['run_id']!=run or doc['manifest_sha256']!=self.manifest or doc['machine_id']!=self.store.machine_id:
                raise ValueError('Worker input identity/manifest mismatch')
            if not isinstance(doc['task_id'],str) or len(doc['task_id'])>160:raise ValueError('Invalid task ID')
            self._authorized(client,doc['target_sha256'],doc['operation'],doc['parameters'])
            if doc['operation'].startswith('lab.package.'):
                from rea_lab_windows_admin import validate_submission
                if doc['task_id']!=doc['operation']:
                    raise ValueError('Package task identity must match its operation')
                validate_submission(doc['operation'],doc['parameters'])
            if doc['operation'].startswith('lab.portable.'):
                from rea_lab_portable_policy import admit
                admit(self.backend_identity['native_backend']['request'],doc['operation'],doc['task_id'],doc['parameters'])
            if doc['operation'].startswith('lab.service.'):
                from rea_lab_management_policy import SCOPE, admit as admit_management
                from rea_lab_service_broker_policy import admit
                provider = self.backend_identity['native_backend']
                if provider['input_scope'] == SCOPE:
                    admit_management(provider['request'], provider['management']['profile'],
                                     doc['operation'], doc['task_id'], doc['parameters'])
                else:
                    admit(provider['request'],doc['operation'],doc['task_id'],doc['parameters'])
            if doc['operation'].startswith('lab.guest.'):
                from rea_lab_guest_privilege import (
                    check_no_hypervisor_or_host_escape,
                    guest_op_requires_network_isolation,
                    validate_guest_operation_parameters,
                    verify_worker_guest_grant,
                )
                with self.mutex:
                    revoked_snap=frozenset(self._revoked_grants)
                    epoch_snap=dict(self._min_epoch_by_run)
                gp_meta=self._guest_privilege_meta()
                is_prod_guest=bool(gp_meta and gp_meta.get('production_backend'))
                authority_mode=(gp_meta.get('authority_mode') or 'advanced_attested_lab') if isinstance(gp_meta,dict) else None
                is_disposable_full=bool(is_prod_guest and authority_mode=='disposable_lab_full_guest')
                if is_prod_guest and gp_meta.get('pinned_machine_id')!=self.store.machine_id:
                    raise PermissionError('Guest privilege profile pinned_machine_id mismatch')
                if is_disposable_full and gp_meta.get('disposable_guest_confirmed') is not True:
                    raise PermissionError('Disposable LAB guest confirmation missing on Worker profile')
                need_net_iso=bool(
                    is_prod_guest and not is_disposable_full and guest_op_requires_network_isolation(doc['operation'], doc['parameters'])
                )
                if need_net_iso and gp_meta.get('network_isolation_verified') is not True:
                    raise PermissionError('Guest network isolation not cryptographically verified on Worker profile')
                check_no_hypervisor_or_host_escape(doc['operation'], doc['parameters'])
                if is_prod_guest:
                    validate_guest_operation_parameters(
                        doc['operation'], doc['parameters'],
                        guest_os_family=gp_meta.get('guest_os_family'),
                    )
                verified_claims = verify_worker_guest_grant(
                    doc['parameters'].get('grant_token'),
                    self.keys[client],
                    expected_worker_id=self.store.worker_id,
                    expected_machine_id=self.store.machine_id,
                    expected_manifest_sha256=self.manifest,
                    expected_worker_session=self.store.session,
                    run_id=run,
                    target_sha256=doc['target_sha256'],
                    revoked_grants=revoked_snap,
                    min_epoch_by_run=epoch_snap,
                    require_network_isolation=need_net_iso,
                    expected_authority_mode=(authority_mode if is_prod_guest else None),
                )
                if is_disposable_full and getattr(self._guest_privilege_backend, 'production_backend', False):
                    self._guest_privilege_backend._require_verified_network_isolation(doc['operation'], verified_claims)
                elif need_net_iso:
                    if getattr(self._guest_privilege_backend, 'production_backend', False):
                        self._guest_privilege_backend._require_verified_network_isolation(doc['operation'], verified_claims)
                    elif (verified_claims.get('network_isolation_receipt_sha256') != gp_meta.get('network_isolation_receipt_sha256')
                            or time.time() >= int(gp_meta.get('network_isolation_expires_utc') or 0)):
                        raise PermissionError('Worker network-isolation receipt mismatch or expired')
                # Durable monotonic per-run epoch ratchet: admitting epoch E durably blocks older epochs < E.
                claim_epoch = verified_claims['approval_epoch']
                with self.mutex:
                    if claim_epoch > self._min_epoch_by_run.get(run, 0):
                        self.store.event(None, 'privilege_epoch_ratchet', dict(
                            run=run, min_epoch=claim_epoch, grant_id=verified_claims['grant_id'],
                        ))
                        self._min_epoch_by_run[run] = claim_epoch
            if doc['operation_id']!=operation_id(self.store.worker_id,run,doc['task_id'],doc['operation'],doc['target_sha256'],doc['parameters']):
                raise ValueError('Invalid operation ID')
            resource=self.registry.operations[doc['operation']].resource
            row=self.store.submit(doc,realm,holder,fence,principal=client,
                                  blocked_resource=self.store.machine_id+'/'+resource if resource else None);self.wake.set();return self._status(row)
        row=self.store.operation(args['operation_id'])
        if row['run']!=run or row['realm']!=realm:raise PermissionError('Operation belongs to another run/realm')
        self._authorized(client,row['input']['target_sha256'],row['input']['operation'],row['input']['parameters'])
        if method=='status':return self._status(row)
        if method=='fetch':return self.store.fetch(row['id'])
        self.store.cancel_queued(row['id'],run,realm,holder,fence);return self._status(self.store.operation(row['id']))

    @staticmethod
    def _status(row):return {k:row[k] for k in ('id','run','task','input_sha','state','session','started','ended','receipt_sha','error')}

    def _dispatch(self):
        while not self.stop.is_set():
            if not self.ready.is_set():self.wake.wait(.05);self.wake.clear();continue
            with self.mutex:
                self.active={op:f for op,f in self.active.items() if not f.done()}
                with self.store.lock:rows=self.store.db.execute("SELECT id FROM lab_operations WHERE state='accepted' ORDER BY rowid").fetchall()
                for (ident,) in rows:
                    if len(self.active)>=self.workers:break
                    row=self.store.operation(ident);doc=row['input']
                    if doc['manifest_sha256']!=self.manifest:continue
                    if doc['operation'].startswith('lab.guest.'):
                        qtok=doc.get('parameters',{}).get('grant_token',{})
                        qclaims=qtok.get('claims',{}) if isinstance(qtok,dict) else {}
                        qgid=qclaims.get('grant_id')
                        qepoch_raw=qclaims.get('approval_epoch')
                        qepoch=qepoch_raw if type(qepoch_raw) is int else 0
                        qws=qclaims.get('worker_session')
                        if (qgid in self._revoked_grants
                                or qepoch<self._min_epoch_by_run.get(doc['run_id'],0)
                                or qws!=self.store.session):
                            try:
                                self.store.cancel_queued(ident)
                            except Exception:
                                pass
                            continue
                    op=self.registry.operations[doc['operation']]
                    resources=[self.store.machine_id+'/'+op.resource] if op.resource else []
                    # W4-A scratch names are scoped to the immutable run. An unknown
                    # install reserves only that run, with a distinct reconciliation lane.
                    if op.id.startswith('lab.package.'):
                        resources=[resource+'/'+doc['run_id'] for resource in resources]
                    if self.store.start(ident,resources):self.active[ident]=self.pool.submit(self._execute,ident,op)
            self.wake.wait(.05);self.wake.clear()

    def _execute(self, ident, op):
        row=self.store.operation(ident);doc=row['input'];path=self.targets[doc['target_sha256']]
        stamp=signature(path);deadline=time.monotonic()+1800;cancel=threading.Event()
        def check():
            if time.monotonic()>=deadline:raise TimeoutError('Lab native deadline expired')
            if signature(path)!=stamp:raise RecoveryRequired('Worker target changed')
        master=SimpleNamespace(path=path,digest=doc['target_sha256'],before=stamp,deadline=deadline,stop=cancel,check=check)
        ctx=SimpleNamespace(path=path,master=master,check=check,agent='lab-native',decision_evidence=None,
            cancel_event=cancel,
            operation_identity=dict(run=row['run'],task=row['task'],operation_id=ident,worker_session=self.store.session),
            publish=lambda kind,payload,parents=():self.store.observe(ident,kind,payload,parents))
        try:
            if op.id.startswith('lab.guest.'):
                from rea_lab_guest_privilege import (
                    check_no_hypervisor_or_host_escape,
                    guest_op_requires_network_isolation,
                    verify_worker_guest_grant,
                )
                with self.store.lock:
                    admitted_row=self.store.db.execute("SELECT payload FROM lab_events WHERE operation=? AND event='accepted' ORDER BY seq LIMIT 1",(ident,)).fetchone()
                principal=json.loads(admitted_row[0]).get('principal') if admitted_row else None
                key=self.keys.get(principal)
                if key is None:
                    raise PermissionError('Guest privileged operation missing authenticated client key')
                with self.mutex:
                    revoked_snap=frozenset(self._revoked_grants)
                    epoch_snap=dict(self._min_epoch_by_run)
                gp_meta=self._guest_privilege_meta()
                is_prod_guest=bool(gp_meta and gp_meta.get('production_backend'))
                authority_mode=(gp_meta.get('authority_mode') or 'advanced_attested_lab') if isinstance(gp_meta,dict) else None
                is_disposable_full=bool(is_prod_guest and authority_mode=='disposable_lab_full_guest')
                need_net_iso=bool(
                    is_prod_guest and not is_disposable_full and guest_op_requires_network_isolation(op.id, doc['parameters'])
                )
                check_no_hypervisor_or_host_escape(op.id, doc['parameters'])
                claims=verify_worker_guest_grant(
                    doc['parameters'].get('grant_token'),
                    key,
                    expected_worker_id=self.store.worker_id,
                    expected_machine_id=self.store.machine_id,
                    expected_manifest_sha256=self.manifest,
                    expected_worker_session=self.store.session,
                    run_id=doc['run_id'],
                    target_sha256=doc['target_sha256'],
                    revoked_grants=revoked_snap,
                    min_epoch_by_run=epoch_snap,
                    require_network_isolation=need_net_iso,
                    expected_authority_mode=(authority_mode if is_prod_guest else None),
                )
                if is_disposable_full and getattr(self._guest_privilege_backend, 'production_backend', False):
                    self._guest_privilege_backend._require_verified_network_isolation(op.id, claims)
                elif need_net_iso:
                    if getattr(self._guest_privilege_backend, 'production_backend', False):
                        self._guest_privilege_backend._require_verified_network_isolation(op.id, claims)
                    elif (claims.get('network_isolation_receipt_sha256') != gp_meta.get('network_isolation_receipt_sha256')
                            or time.time() >= int(gp_meta.get('network_isolation_expires_utc') or 0)):
                        raise PermissionError('Worker network-isolation receipt mismatch or expired')
                ctx.verified_lab_full_grant=claims
                with self.mutex:
                    self._active_cancel_events[ident]=cancel
                    self._op_grant_meta[ident]=(doc['run_id'],claims['grant_id'],claims['approval_epoch'])
            if digest_file(path,check)!=doc['target_sha256']:raise RecoveryRequired('Native target SHA256 changed')
            ready=op.discover(master,Invocation(op.id,doc['parameters'],machine=self.store.machine_id))
            if not isinstance(ready,dict) or ready.get('ready') is not True:raise RecoveryRequired('Native discovery refused')
            self.store.event(ident,'native_dispatch',dict(operation=op.id,session=self.store.session))
            result=op.handler(ctx,doc['parameters']);check();self.store.complete(ident,result)
        except NativeOperationFailed as exc:
            self.store.complete(ident,None,failure=str(exc)[:2000])
        except Exception as exc:
            # Never infer external completion from an exception or process disappearance.
            self.store.unknown(ident,type(exc).__name__+': '+str(exc))
        finally:
            with self.mutex:
                self._active_cancel_events.pop(ident,None)
                self._op_grant_meta.pop(ident,None)
            self.wake.set()

    def close(self):
        self.stop.set();self.wake.set()
        if self.dispatcher.ident is not None:self.dispatcher.join(timeout=2)
        self.pool.shutdown(wait=True)
        if getattr(self._guest_privilege_backend,'production_backend',False):
            try:self._guest_privilege_backend.close()
            except Exception:pass


def serve(service, endpoint, *, cert=None, key=None):
    class BoundedThreads:
        admission=threading.BoundedSemaphore(32)
        daemon_threads=False
        def process_request(self,request,address):
            if not self.admission.acquire(blocking=False):self.shutdown_request(request);return
            request.settimeout(5)
            try:super().process_request(request,address)
            except BaseException:self.admission.release();raise
        def process_request_thread(self,request,address):
            try:super().process_request_thread(request,address)
            finally:self.admission.release()
    if endpoint.startswith(('unix:','pipe:')):
        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                try:result=service.rpc(decode(self.rfile.readline(MAX_MESSAGE+1)))
                except Exception:return
                try:self.wfile.write(canonical(result).encode()+b'\n')
                except (BrokenPipeError,ConnectionResetError):pass
        server,cleanup=get_platform().channel.listen(endpoint,Handler,BoundedThreads)
    else:
        from urllib.parse import urlsplit
        from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
        url=urlsplit(endpoint)
        if url.scheme!='https' or not cert or not key or url.path not in ('','/rpc') or url.username or url.password or url.query or url.fragment:
            raise ValueError('Worker network listener requires explicit HTTPS certificate/key')
        fd=get_platform().storage.open_file(key,os.O_RDONLY);os.close(fd)
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                try:
                    length=int(self.headers.get('Content-Length','0'))
                    if self.path!='/rpc' or not 0<length<=MAX_MESSAGE:raise ValueError('Invalid RPC request')
                    result=canonical(service.rpc(decode(self.rfile.read(length)))).encode()
                    self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(result)));self.end_headers();self.wfile.write(result)
                except Exception:self.send_error(403)
            def log_message(self,*args):pass
        class Server(BoundedThreads,ThreadingHTTPServer):pass
        server=Server((url.hostname,url.port if url.port is not None else 443),Handler)
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.minimum_version=ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert,key);server.socket=context.wrap_socket(server.socket,server_side=True);cleanup=lambda:None
    return server,cleanup


def linux_static_backend(config=None):
    """Minimal production Linux POSIX static-only backend (optional explicit opt-in trusted guest privilege)."""
    get_platform().require('native_process')
    if get_platform().name != 'linux-posix':
        raise PermissionError('Linux POSIX static backend refused on non-Linux platform')
    from rea_lab_linux_tools import register_linux_static_operations
    from rea_lab_guest_privilege import maybe_register_production_guest_privilege
    registry = OperationRegistry()
    pinned = (config or {}).get('pinned_tool_hashes') if isinstance(config, dict) else None
    register_linux_static_operations(registry, pinned_tool_hashes=pinned)
    guest_backend = maybe_register_production_guest_privilege(registry, config, guest_os_family='linux')
    return guest_backend, registry


def native_backend(config):
    get_platform().require('native_process')
    if get_platform().name.startswith('windows-native'):
        from rea_lab_windows_backend import windows_backend
        return windows_backend(config)
    if config.get('linux_static_only'):
        return linux_static_backend(config)
    get_platform().require('static_native_tools')
    # Read-only managed environment discovery; never invokes installer/update commands.
    from rehkc_boot import tool_environment
    tool_environment()
    from rea_agent_tools import AgentTools
    from rea_ida import IdaProvider
    from rea_durable_analysis import registry_for
    ida=IdaProvider.from_config(config['ida_config']) if config.get('ida_config') else None
    tools=AgentTools(config['engine'],ida_provider=ida)
    tools.pool.idle_seconds=7200
    original=registry_for(tools);registry=OperationRegistry()
    def discover(master, invocation):
        master.check()
        if invocation.operation.startswith('analysis.ida_') and (tools.ida.dirty.exists() or master.digest not in tools.ida.targets):return {'ready':False}
        return dict(ready=True,target_sha256=master.digest,validation='native adapters retain hash/session/lease checks')
    for op in original.operations.values():
        if op.id.startswith('analysis.') and not op.id.startswith('analysis.sandbox_'):
            native=op.handler
            def execute(ctx,parameters,native=native,name=op.id):
                from rea_mcp_http import McpToolError
                try:return native(ctx,parameters)
                except McpToolError as exc:
                    if name.startswith('analysis.ida_') and not tools.ida.dirty.exists():
                        raise NativeOperationFailed(str(exc)) from exc
                    raise
                except ValueError as exc:
                    # The existing adapter builds this prefix only after a FINAL error
                    # response, then synchronously releases/cleans its owned native lease.
                    if (name=='analysis.ghidra_decompile' and str(exc).startswith('Ghidra returned failure:')
                            and not tools.pool.active and all(c.process.poll() is not None for c in tools.clients)):
                        raise NativeOperationFailed(str(exc)) from exc
                    raise
            registry.register(replace(op,handler=execute,discover=discover,implementation=''))
    from rea_lab_guest_privilege import maybe_register_production_guest_privilege
    maybe_register_production_guest_privilege(registry, config, guest_os_family='linux')
    return tools,registry


def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='command',required=True)
    init=sub.add_parser('init');init.add_argument('--root',type=Path,required=True);init.add_argument('--engine')
    init.add_argument('--target',type=Path,required=True);init.add_argument('--ida-config',type=Path)
    run=sub.add_parser('serve');run.add_argument('--config',type=Path,required=True)
    executor=sub.add_parser('executor');executor.add_argument('--config',type=Path,required=True)
    stop=sub.add_parser('stop-executor');stop.add_argument('--config',type=Path,required=True)
    a=p.parse_args()
    if a.command=='init':
        if a.engine is None and get_platform().name!='windows-native-foreground':raise ValueError('--engine is required for the POSIX analysis backend')
        root=get_platform().storage.private_directory(a.root.resolve())
        if (root/'server.json').exists():raise ValueError('Existing Worker configuration refused')
        secret=root/'client.key';fd=get_platform().storage.open_file(secret,os.O_CREAT|os.O_EXCL|os.O_WRONLY)
        with os.fdopen(fd,'w') as f:f.write(secrets.token_hex(32)+'\n')
        store=LabStore(root/'state');worker_id=store.worker_id;store.close()
        sha=digest_file(a.target);endpoint=get_platform().channel.control_endpoint(root,worker_id)
        config=dict(root=str(root/'state'),endpoint=endpoint,engine=str(Path(a.engine).resolve()) if a.engine else None,
            targets={sha:str(a.target.resolve())},ida_config=str(a.ida_config.resolve()) if a.ida_config else None,
            clients={'operator':dict(token_file=str(secret),realm='operator',targets=[sha],operations=[])})
        # Discover trusted adapter contracts without launching any native analysis.
        tools,registry=native_backend(config);config['clients']['operator']['operations']=list(registry.operations)
        # No tools.close(): no clients were started, and IDA sessions must not be touched by init.
        profile=dict(endpoint=endpoint,client_id='operator',token_file=str(secret),expected_worker_id=worker_id)
        for name,value in [('server.json',config),('client.json',profile)]:
            fd=get_platform().storage.open_file(root/name,os.O_CREAT|os.O_EXCL|os.O_WRONLY)
            with os.fdopen(fd,'w') as f:f.write(json.dumps(value,indent=2))
        print(json.dumps(dict(server=str(root/'server.json'),client=str(root/'client.json'),worker_id=worker_id)))
        return
    # Script entry has __main__ classes; executor imports canonical module to retain
    # identical trusted exception/registry types across the ownership boundary.
    from rea_lab_execution import run_gateway,run_executor,execution_host
    if a.command=='serve':return run_gateway(a.config)
    if a.command=='stop-executor':return execution_host(a.config).stop_owned()
    from rea_lab_worker import native_backend as backend
    return run_executor(a.config,backend)


if __name__=='__main__':main()
