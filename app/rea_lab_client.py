"""Durable Lab client and atomic receipt-to-evidence bridge; no native execution here."""
from dataclasses import replace
import json
import hashlib
from pathlib import Path
import threading
import time
from types import SimpleNamespace
from rea_lab_protocol import LabTransport
from rea_lab_relay_policy import HASH_OPERATION,PERMANENT_SCHEMA
from rea_lab_worker import operation_id
from rea_operations import Operation,fingerprint,canonical
from rea_task_store import RecoveryRequired
from rea_orchestrator import Context


class LabTools:
    def __init__(self, profile):
        from rea_lab_trusted_worker_readiness import (
            DISPOSABLE_LAB_ENROLLMENT_SCHEMA,
            TRUSTED_WORKER_ENROLLMENT_SCHEMA,
            build_lab_transport_profile_from_trusted_enrollment,
        )
        if not isinstance(profile, dict):
            raise ValueError('Invalid Lab client configuration')
        schema = profile.get('schema')
        if schema in ('rea.lab-ssh-client/1',PERMANENT_SCHEMA):
            from rea_lab_ssh_transport import SshLabTransport
            self.transport=SshLabTransport(profile)
            expected_wid=profile['expected_worker_id']
        else:
            if schema in (DISPOSABLE_LAB_ENROLLMENT_SCHEMA, TRUSTED_WORKER_ENROLLMENT_SCHEMA):
                transport_profile=build_lab_transport_profile_from_trusted_enrollment(profile)
            else:
                if set(profile)-{'endpoint','client_id','token_file','expected_worker_id','ca_file','expected_server_sid','expected_ca_cert_sha256','expected_server_cert_sha256','min_tls_version'}:raise ValueError('Unknown Lab client configuration')
                transport_profile=profile
            self.transport=LabTransport(**transport_profile)
            expected_wid=transport_profile['expected_worker_id']
        self.capabilities=self.transport.call('capabilities',{})
        if self.capabilities['worker_id']!=expected_wid:raise RecoveryRequired('Wrong Lab Worker')
        self.worker_identity={k:self.capabilities[k] for k in ('protocol','worker_id','machine_id','manifest_sha256')}
        self.worker_identity['endpoint']=self.transport.endpoint;self.worker_identity['client_id']=self.transport.client_id
        if hasattr(self.transport,'registry'):
            p=self.transport.registry
            self.worker_identity['registry']=dict(lab_id=p['lab_id'],machine_id=p['machine_id'],isolation_class=p['isolation_class'])
            self.worker_identity['route']='pinned-ssh -> Windows enrolled HMAC client -> SCM Control -> SCM Executor'
        self.engine='lab-worker:'+self.capabilities['worker_id'];self.sandbox=None
        self.ida=object() if 'analysis.ida_pseudocode' in self.capabilities['operations'] else None
        self.input_scope = self.capabilities.get('providers', {}).get('input_scope')
        if self.input_scope:
            self.worker_identity['input_scope'] = self.input_scope
        self.lock=threading.RLock();self.closed=threading.Event();self.lost=threading.Event()
        self.bound=None;self.heartbeat_thread=None

    @classmethod
    def from_config(cls, path):
        from rea_lab_trusted_worker_readiness import (
            DISPOSABLE_LAB_ENROLLMENT_SCHEMA,
            TRUSTED_WORKER_ENROLLMENT_SCHEMA,
        )
        profile=json.loads(Path(path).read_text())
        if isinstance(profile, dict) and profile.get('schema') in (
            'rea.lab-ssh-client/1',
            PERMANENT_SCHEMA,
            DISPOSABLE_LAB_ENROLLMENT_SCHEMA,
            TRUSTED_WORKER_ENROLLMENT_SCHEMA,
        ):
            from rea_lab_registry import load_json
            profile=load_json(path,True)
        return cls(profile)

    def bind(self, master):
        c=getattr(master,'coordinator',None)
        if c is None:raise RecoveryRequired('Lab Worker requires durable orchestration')
        holder=fingerprint(dict(owner=c.owner,fence=c.fence))
        with self.lock:
            if self.bound is not None:
                if self.bound['run']!=master.run_id or self.bound['holder']!=holder:raise RecoveryRequired('Lab client already bound to another coordinator')
                if self.lost.is_set():raise RecoveryRequired('Lab lease/transport lost; explicit resume required')
                return
            deadline=time.monotonic()+12
            while True:
                master.check()
                try:lease=self.transport.call('claim',dict(run=master.run_id,target=master.digest,holder=holder));break
                except RecoveryRequired:
                    if time.monotonic()>deadline:raise
                    time.sleep(.1)
            self.bound=dict(run=master.run_id,holder=holder,fence=lease['fence'])
            self.heartbeat_thread=threading.Thread(target=self._heartbeat,name='rea-lab-client-lease',daemon=True);self.heartbeat_thread.start()

    def _heartbeat(self):
        while not self.closed.wait(2):
            try:self.transport.call('renew',self.bound,timeout=3)
            except Exception:self.lost.set();return

    def _call(self, method, **args):
        if self.lost.is_set():raise RecoveryRequired('Lab lease/connection is no longer trusted')
        try:return self.transport.call(method,dict(self.bound,**args))
        except RecoveryRequired:raise
        except Exception as exc:raise RecoveryRequired('Lab connection interrupted: '+type(exc).__name__) from exc

    def document(self, master, task, invocation):
        operation=invocation.operation
        return dict(operation_id=operation_id(self.capabilities['worker_id'],master.run_id,task,operation,master.digest,invocation.parameters),
            run_id=master.run_id,task_id=task,target_sha256=master.digest,operation=operation,parameters=invocation.parameters,
            manifest_sha256=self.capabilities['manifest_sha256'],machine_id=self.capabilities['machine_id'])

    def wait(self, master, document):
        while True:
            master.check()
            status=self._call('status',operation_id=document['operation_id'])
            if status['input_sha']!=fingerprint(document):raise RecoveryRequired('Worker operation input mismatch')
            if status['state'] in ('completed','failed'):
                packet=self._call('fetch',operation_id=document['operation_id']);self.validate_packet(document,packet);return packet
            if status['state'] not in ('accepted','running'):
                raise RecoveryRequired('Worker requires reconciliation: '+status['state']+' '+str(status.get('error')))
            time.sleep(.1)

    def execute(self, ctx, action):
        from rea_agent_tools import validate_action
        from rea_operations import Invocation
        validate_action(action)
        operation='analysis.'+action['operation']
        allowlist=getattr(self,'analysis_allowlist',None)
        if operation not in self.capabilities['operations'] or (allowlist is not None and operation not in allowlist):
            raise RecoveryRequired('Action is not admitted on the selected LAB')
        self.bind(ctx.master)
        identity=getattr(ctx,'operation_identity',None)
        if not identity or not identity.get('task'):raise RecoveryRequired('Missing durable operation identity')
        invocation=Invocation(operation,{k:v for k,v in action.items() if k!='operation'})
        document=self.document(ctx.master,identity['task'],invocation)
        self._call('submit',document=document)
        return self.wait(ctx.master,document)

    def validate_packet(self, document, packet):
        r=packet['receipt'];body=packet['body'];raw=canonical(body).encode()
        if (r.get('version')!='rea.lab-receipt/1' or r.get('worker_id')!=self.capabilities['worker_id']
                or r.get('machine_id')!=document['machine_id'] or r.get('run_id')!=document['run_id']
                or r.get('task_id')!=document['task_id'] or r.get('operation_id')!=document['operation_id']
                or r.get('operation')!=document['operation'] or r.get('target_sha256')!=document['target_sha256']
                or r.get('manifest_sha256')!=document['manifest_sha256'] or r.get('parameters_sha256')!=fingerprint(document['parameters'])
                or r.get('input_sha256')!=fingerprint(document) or fingerprint(r)!=packet.get('receipt_sha256')
                or r.get('state') not in ('completed','failed')
                or r['artifact'].get('store')!='lab-artifacts/1'
                or r['artifact']['sha256']!=hashlib.sha256(raw).hexdigest() or r['artifact']['bytes']!=len(raw)):
            raise RecoveryRequired('Lab completion receipt/input/result integrity mismatch')
        events=body.get('observations')
        if not isinstance(events,list) or len(events)>32:raise RecoveryRequired('Invalid Worker observations')
        from rea_lab_tshark import OPERATION as TSHARK_OPERATION
        tshark = document['operation'] == 'analysis.' + TSHARK_OPERATION
        from rea_lab_frida import OPERATION as FRIDA_OPERATION, KIND as FRIDA_KIND
        from rea_x64dbg import OPERATION as DEBUG_OPERATION, KIND as DEBUG_KIND
        from rea_x64dbg_advanced import OPERATION as EXTENDED_OPERATION, KIND as EXTENDED_KIND
        extended = document['operation']=='analysis.'+EXTENDED_OPERATION
        debugger = document['operation'] == 'analysis.' + DEBUG_OPERATION
        from rea_semantic_fixture import HOLDOUT, HOLDOUT_KIND
        holdout = document['operation'] == 'analysis.' + HOLDOUT
        frida = document['operation'] == 'analysis.' + FRIDA_OPERATION
        from rea_lab_portable_policy import ANALYSIS as PORTABLE_ANALYSIS, KIND as PORTABLE_KIND, PACKAGE_KIND as PORTABLE_PACKAGE_KIND
        portable = document['operation'].startswith('lab.portable.') or document['operation']==PORTABLE_ANALYSIS
        management = document['operation'].startswith('lab.package.')
        broker = document['operation'].startswith('lab.service.')
        guest_priv = document['operation'].startswith('lab.guest.')
        if broker:
            from rea_lab_service_broker_policy import KIND as SERVICE_KIND
        if guest_priv:
            from rea_lab_guest_privilege import GUEST_OBSERVATION_KIND
        if management:
            from rea_lab_windows_admin import KIND as PACKAGE_KIND
        file_hash=document['operation']==HASH_OPERATION
        expected_kind = ('windows_input_hash' if file_hash else GUEST_OBSERVATION_KIND if guest_priv else (PORTABLE_KIND if document['operation']==PORTABLE_ANALYSIS else PORTABLE_PACKAGE_KIND) if portable else SERVICE_KIND if broker else PACKAGE_KIND if management else HOLDOUT_KIND if holdout else FRIDA_KIND if frida else EXTENDED_KIND if extended else DEBUG_KIND if debugger else 'packet_capture_observation' if tshark else
                         'static_provider_observation')
        known=set()
        for event in events:
            if (set(event)!={'id','kind','payload','parents'} or type(event['id']) is not int or not 1<=event['id']<=32 or event['id'] in known
                    or not isinstance(event['payload'],dict) or not set(event['parents'])<=known
                    or not isinstance(event['parents'],list) or any(type(p) is not int for p in event['parents'])
                    or event['kind'] != expected_kind):
                raise RecoveryRequired('Invalid native evidence envelope')
            known.add(event['id'])
            if not file_hash and event['payload'].get('provenance',{}).get('target_sha256')!=document['target_sha256']:
                raise RecoveryRequired('Native provider target mismatch')
        if r['state']=='completed' and body.get('error') is not None:raise RecoveryRequired('Contradictory completion receipt')
        if file_hash and r['state']=='completed':self._validate_hash(document,r,body,events)
        providers=self.capabilities.get('providers',{})
        if broker and r['state']=='completed':
            from rea_lab_management_policy import SCOPE
            if providers.get('input_scope') == SCOPE:
                from rea_lab_management_policy import validate_receipt
            else:
                from rea_lab_service_broker_policy import validate_receipt
            validate_receipt(self.capabilities,document,r,body)
        if portable and r['state']=='completed':
            from rea_lab_portable_policy import validate_receipt
            validate_receipt(self.capabilities,document,r,body)
        if management and r['state']=='completed':
            from rea_lab_windows_admin import validate_receipt
            validate_receipt(self.capabilities,document,r,body)
        if (frida or holdout) and r['state']=='completed':
            from rea_lab_frida import validate_receipt
            validate_receipt(self.capabilities,document,r,body)
        if extended and r['state']=='completed':
            from rea_x64dbg_advanced import validate_receipt
            validate_receipt(self.capabilities,document,r,body)
        if debugger and r['state']=='completed':
            from rea_x64dbg import validate_receipt
            validate_receipt(self.capabilities,document,r,body)
        if tshark and r['state'] == 'completed':
            from rea_lab_tshark import validate_receipt
            validate_receipt(self.capabilities, document, r, body)
        if providers.get('provider')=='windows-native-ida-mcp' and document['operation'].startswith('analysis.ida_') and r['state']=='completed':
            from rea_ida import analysis_code
            op=document['operation'].removeprefix('analysis.');procedure=document['parameters']['procedure']
            expected=hashlib.sha256(analysis_code(op,procedure,document['target_sha256']).encode()).hexdigest()
            execution=r.get('execution',{});service=execution.get('service',{});pinned=self.capabilities['execution']
            if (execution.get('code_identity')!=pinned['code_identity'] or execution.get('configuration_sha256')!=pinned['configuration_sha256']
                    or service.get('sid')!=pinned['service']['sid'] or service.get('role')!='executor' or service.get('session_id')!=0
                    or len(events)!=1 or body.get('result',{}).get('evidence_ref')!=events[0]['id']):
                raise RecoveryRequired('Windows native receipt/service chain mismatch')
            result=events[0]['payload'];prov=result.get('provenance',{});database=result.get('database',{})
            identity=dict(run=document['run_id'],task=document['task_id'],operation_id=document['operation_id'],worker_session=r['worker_session'])
            if (database.get('instance_id')!=providers['instances'].get(document['target_sha256'])
                    or database.get('path')!=providers['targets'].get(document['target_sha256']) or database.get('opened_by_rea') is not False
                    or result.get('operation')!=op or prov.get('template_sha256')!=expected or prov.get('template_version')!='rea.ida-read/1'
                    or prov.get('execution_host')!='windows-native-worker' or prov.get('service')!=service
                    or prov.get('operation_identity')!=identity or body.get('result')!=dict(result,evidence_ref=events[0]['id'])):
                raise RecoveryRequired('Windows provider/template/database provenance mismatch')

    def _validate_hash(self,document,receipt,body,events):
        result=body.get('result') or {}
        value=result.get('result') or {}
        event=events[0]['payload'] if len(events)==1 else {}
        process=result.get('process') or {}
        identity=process.get('process_identity') or {}
        execution=self.capabilities.get('execution',{})
        service=execution.get('service',{})
        proof=receipt.get('execution') or {}
        profile=self.transport.profile
        if (len(events)!=1 or not service.get('sid') or service.get('role')!='executor'
                or service.get('installation_manifest_sha256')!=profile['manifest_sha256']
                or proof.get('configuration_sha256')!=execution.get('configuration_sha256')
                or proof.get('code_identity')!=execution.get('code_identity') or proof.get('service')!=service
                or result.get('engine')!='windows-input-hash' or value.get('sha256')!=document['target_sha256']
                or type(value.get('bytes')) is not int or not 0<=value['bytes']<=64*1024**2
                or result.get('target_executed') is not False or event.get('target_executed') is not False
                or event.get('sha256')!=value['sha256'] or event.get('bytes')!=value['bytes']
                or event.get('source_sha256')!=profile.get('hash_helper_sha256')
                or event.get('process')!=process or process.get('exit_code')!=0
                or identity.get('sid')!=service.get('sid') or identity.get('session_id')!=0
                or type(process.get('pid')) is not int or process['pid']<=0 or identity.get('pid')!=process['pid']):
            raise RecoveryRequired('Windows approved input hash provenance mismatch')

    def _import(self, ctx, action, packet, parents):
        c=ctx.master.coordinator;j=c.journal;identity=getattr(ctx,'operation_identity',None)
        task=identity['task'];receipt=packet['receipt'];source=receipt['worker_id']+'/'+receipt['operation_id']
        j._owned(ctx.master.run_id,c.owner,c.fence)
        old=j.db.execute('SELECT receipt_sha,document,document_sha FROM durable_imports WHERE run=? AND task=? AND source=?',
                         (ctx.master.run_id,task,source)).fetchone()
        if old:
            if old[0]!=packet['receipt_sha256']:raise RecoveryRequired('Conflicting completion receipt for imported operation')
            saved=json.loads(old[1]);visible={e['id'] for e in ctx.evidence()}
            if fingerprint(saved)!=old[2]:raise RecoveryRequired('Imported receipt mapping integrity mismatch')
            if not set(saved['refs'])<=visible:raise RecoveryRequired('Imported evidence is missing')
            return saved
        meta=dict(receipt=receipt,receipt_sha256=packet['receipt_sha256'],transport='authenticated-lab-rpc',
                  verification='pinned Worker identity, input fingerprint, result hash; not third-party attestation')
        own=ctx.publish('lab_completion_receipt',meta,parents);refs=[own];local={}
        for event in packet['body']['observations']:
            ref=ctx.publish(event['kind'],event['payload'],[own,*parents,*[local[p] for p in event['parents']]])
            local[event['id']]=ref;refs.append(ref)
        result=packet['body']['result']
        if isinstance(result,dict):
            result=dict(result)
            if 'evidence_ref' in result:
                if result['evidence_ref'] not in local:raise RecoveryRequired('Native result has missing observation reference')
                result['evidence_ref']=local[result['evidence_ref']]
            result['lab_completion']=dict(worker_id=receipt['worker_id'],operation_id=receipt['operation_id'],receipt_sha256=packet['receipt_sha256'])
        if receipt['state']=='failed':
            safe_action = {k: v for k, v in action.items() if k != 'grant_token'} if isinstance(action, dict) else action
            ref=ctx.publish('tool_failure',dict(action=safe_action,reason=packet['body']['error'],lab_receipt=own),[own,*parents]);result={'ok':False,'lab_receipt':own}
        else:
            provider_refs=[result['evidence_ref']] if isinstance(result,dict) and 'evidence_ref' in result else []
            limitation = ('Offline capture fields only. Packet samples are bounded and timestamps belong to the capture.'
                          if isinstance(result,dict) and result.get('engine') == 'tshark'
                          else 'Static observations recovered from authenticated Worker; no functional equivalence proven.')
            if isinstance(result,dict) and result.get('engine')=='x64dbg':
                limitation='Owned debugger observations only; instruction, memory and stack coverage is bounded. No general executable equivalence.'
            if isinstance(result,dict) and result.get('engine')=='frida':
                limitation='Reviewed fixture export only. Runtime observations do not prove semantic equivalence.'
            if action['operation'].startswith(('lab.package.','lab.service.','lab.portable.')):
                limitation='Package state is scoped to the sealed private target; tool runtime health requires separate evidence.'
            if action['operation'].startswith('lab.guest.'):
                limitation='Operator-authorized disposable LAB guest operation via authenticated Worker HMAC RPC; remote rollback is not guaranteed and does not override Critic.'
            if action['operation']=='fixture_holdout':
                limitation='Independent owned fixture I/O. Only the bounded holdout cases were observed.'
            if action['operation']==HASH_OPERATION:
                limitation='SHA256 of the enrolled input read by the Windows executor. The input was not executed.'
            safe_action = {k: v for k, v in action.items() if k != 'grant_token'} if isinstance(action, dict) else action
            payload=dict(action=safe_action,result=result,status='observed',limitations=[limitation])
            if (hasattr(self,'static_context') and c.task_contract is not None
                    and not str(action.get('operation','')).startswith('lab.guest.')):
                binding=c.task_contract.binding(safe_action,result,ctx.master.digest)
                payload['task_binding']=dict(binding,operation_identity=identity)
            ref=ctx.publish('tool_result',payload,[own,*parents,*provider_refs])
        refs.append(ref);saved=dict(result=result,refs=refs,reason='Verified persistent Lab Worker completion receipt')
        j.db.execute('INSERT INTO durable_imports VALUES(?,?,?,?,?,?)',(ctx.master.run_id,task,source,packet['receipt_sha256'],canonical(saved),fingerprint(saved)))
        return saved

    def record_result(self, ctx, action, packet, parent, source_refs):
        c=ctx.master.coordinator
        from rea_operations import Invocation
        invocation=Invocation('analysis.'+action['operation'],{k:v for k,v in action.items() if k!='operation'})
        self.validate_packet(self.document(ctx.master,ctx.operation_identity['task'],invocation),packet)
        with c.journal.transaction():return self._import(ctx,action,packet,tuple(dict.fromkeys((parent,*source_refs))))['result']

    def reconcile_resources(self, master, task):
        """Explicit operator control-plane; never offered as an agent action.

        Re-observe authenticated live ownership, release the remote reservation,
        then atomically mirror that attestation locally. Unknown tasks stay so.
        """
        from rea_operations import Invocation
        c=master.coordinator;row=c.journal.tasks(master.run_id)[task]
        if row['state'] not in ('unknown','approval_required') or row['receipt']:
            raise RecoveryRequired('Only an uncertain local task can release resources')
        spec=row['spec'];i=spec['invocation']
        invocation=Invocation(i['operation'],i['parameters'],i['machine'],i['idempotency_key'],tuple(i['evidence_refs']))
        self.bind(master);document=self.document(master,task,invocation)
        inspected=self._call('resource_inspect',operation_id=document['operation_id'])
        if inspected['phase']=='released':released=inspected
        else:
            sha=inspected['proof_sha256']
            self._call('resource_reconcile',operation_id=document['operation_id'],proof_sha256=sha)
            released=self._call('resource_release',operation_id=document['operation_id'],proof_sha256=sha)
        proof=released['proof']
        resource=self.capabilities['operations'][invocation.operation]['resource']
        expected=[invocation.machine+'/'+self.capabilities['worker_id']+'/'+resource]
        if (released['phase']!='released' or released['run']!=master.run_id
                or released['operation_id']!=document['operation_id'] or proof['operation']!=document['operation_id']
                or proof['worker_id']!=self.capabilities['worker_id'] or proof['machine_id']!=self.capabilities['machine_id']
                or proof['input_sha256']!=fingerprint(document) or released['proof_sha256']!=fingerprint(proof)
                or not all(proof[k] is True for k in ('unknown_preserved','no_in_flight','late_completion_fenced'))
                or proof['resources']!=[self.capabilities['machine_id']+'/'+resource]
                or spec['resources']!=expected):raise RecoveryRequired('Remote release does not attest this local operation/resource')
        ref=c.journal.release_attested_resources(master.run_id,task,c.owner,c.fence,released,expected)
        return dict(release=released,evidence_ref=ref)

    def recover(self, master, invocation, row):
        self.bind(master);document=self.document(master,row['id'],invocation)
        # Query only. A missing operation/receipt is never resubmitted from unknown state.
        packet=self.wait(master,document)
        if invocation.operation==HASH_OPERATION and packet['receipt']['state']!='completed':
            raise RecoveryRequired('Worker reported a failed hash operation; no automatic redispatch')
        management=invocation.operation.startswith(('lab.package.','lab.service.','lab.portable.'))
        action=(dict(operation=invocation.operation) if management else
                dict(operation=invocation.operation.removeprefix('analysis.'),**invocation.parameters))
        def importer():
            ctx=Context(master,row['id'].split('/',1)[-1]);ctx.operation_identity=dict(task=row['id'])
            imported=self._import(ctx,action,packet,tuple(invocation.evidence_refs))
            from rea_lab_portable_policy import ANALYSIS as PORTABLE_ANALYSIS
            direct_portable=invocation.operation==PORTABLE_ANALYSIS and row['id']==PORTABLE_ANALYSIS
            return imported['result'] if management or direct_portable or invocation.operation==HASH_OPERATION else None,imported['refs'],imported['reason']
        return dict(state='import',importer=importer)

    def execute_package(self, ctx, invocation):
        return self.execute_management(ctx,invocation)

    def execute_file_hash(self, ctx, parameters):
        from rea_operations import Invocation
        profile=self.transport.profile
        if (profile.get('schema')!=PERMANENT_SCHEMA or parameters
                or ctx.master.digest!=profile['target_sha256']
                or ctx.operation_identity['machine']!=self.worker_identity['machine_id']):
            raise RecoveryRequired('File hash outside the approved permanent LAB scope')
        self.bind(ctx.master)
        invocation=Invocation(HASH_OPERATION,{},machine=self.worker_identity['machine_id'])
        document=self.document(ctx.master,ctx.operation_identity['task'],invocation)
        self._call('submit',document=document)
        packet=self.wait(ctx.master,document)
        if packet['receipt']['state']!='completed':
            raise RecoveryRequired('Worker did not produce a successful hash receipt')
        with ctx.master.coordinator.journal.transaction():
            return self._import(ctx,dict(operation=HASH_OPERATION),packet,())['result']

    def execute_management(self, ctx, invocation):
        from rea_lab_windows_admin import OPERATIONS as PACKAGE_OPS, SCOPE as PACKAGE_SCOPE
        from rea_lab_service_broker_policy import OPERATIONS as SERVICE_OPS, SCOPE as SERVICE_SCOPE
        from rea_lab_management_policy import SCOPE, operations
        from rea_lab_portable_policy import SCOPE as PORTABLE_SCOPE, OPERATIONS as PORTABLE_OPS
        allowed={PACKAGE_SCOPE:PACKAGE_OPS,SERVICE_SCOPE:SERVICE_OPS,PORTABLE_SCOPE:PORTABLE_OPS}
        if self.input_scope == SCOPE:
            allowed[SCOPE] = operations(self.capabilities['providers']['management']['profile'])
        if invocation.operation not in allowed.get(self.input_scope,()):
            raise ValueError('Management operation outside sealed package profile')
        self.bind(ctx.master)
        document=self.document(ctx.master,ctx.operation_identity['task'],invocation)
        self._call('submit',document=document)
        packet=self.wait(ctx.master,document)
        with ctx.master.coordinator.journal.transaction():
            return self._import(ctx,dict(operation=invocation.operation),packet,invocation.evidence_refs)['result']

    def refresh_capabilities(self):
        """Re-fetch live Worker capabilities (e.g. rotated receipt) while verifying immutable pins stay unchanged."""
        current = self.transport.call('capabilities', {})
        for k in ('worker_id', 'machine_id', 'manifest_sha256'):
            if current.get(k) != self.capabilities.get(k):
                raise RecoveryRequired(f'Lab Worker immutable identity changed ({k})')
        self.capabilities = current
        return current

    def execute_guest_privileged(
        self,
        ctx,
        operation,
        parameters,
        *,
        grant_manager,
        grant_id,
        guest_identity,
        run_lifecycle_fence=None,
        run_state='active',
        role='operator',
        source_refs=(),
        record_evidence=False,
    ):
        """Enforce run-bound `Seçili LAB'da Tam Yetki` at client+Worker boundary before executing `lab.guest.*`."""
        from rea_lab_guest_privilege import (
            FORBIDDEN_MODEL_GUEST_FIELDS,
            GUEST_OPERATIONS,
            check_no_hypervisor_or_host_escape,
            guest_op_requires_network_isolation,
        )
        from rea_operations import Invocation
        from rea_privilege_grants import (
            GRANT_TYPE_LAB_FULL,
            LAB_AUTHORITY_MODE_ADVANCED_ATTESTED,
            LAB_AUTHORITY_MODE_DISPOSABLE_FULL,
            PrivilegeDenied,
        )
        if operation not in GUEST_OPERATIONS:
            raise PrivilegeDenied('unknown_guest_operation', f'Kayıtlı olmayan konuk tam yetki işlemi: {operation!r}')
        if isinstance(parameters, dict):
            forbidden = sorted(k for k in parameters if k in FORBIDDEN_MODEL_GUEST_FIELDS)
            if forbidden:
                raise PrivilegeDenied(
                    'model_forged_grant_token',
                    f'Çağrı parametrelerinde yasaklı yetki/HMAC alanı reddedildi: {", ".join(forbidden)}',
                )
        if operation not in self.capabilities.get('operations', {}):
            raise PrivilegeDenied(
                'unsupported_transport',
                f'Seçili LAB Worker bu tam yetki işlemini ({operation}) sunmuyor (fail-closed)',
            )
        if not hasattr(self.transport, 'key'):
            raise PrivilegeDenied(
                'unsupported_transport',
                'Taşıma kanalı Worker HMAC yetki belirteci imzalamayı desteklemiyor (fail-closed)',
            )
        check_no_hypervisor_or_host_escape(operation, parameters)
        gp_caps = self.capabilities.get('guest_privilege') if isinstance(self.capabilities.get('guest_privilege'), dict) else None
        if gp_caps and gp_caps.get('production_backend'):
            worker_mode = gp_caps.get('authority_mode') or LAB_AUTHORITY_MODE_ADVANCED_ATTESTED
            grant_mode = (
                guest_identity.get('lab_authority_mode')
                if isinstance(guest_identity, dict) and guest_identity.get('lab_authority_mode')
                else LAB_AUTHORITY_MODE_ADVANCED_ATTESTED
            )
            if grant_mode != worker_mode:
                raise PrivilegeDenied(
                    'authority_mode_mismatch',
                    f'Konuk yetki modu uyuşmuyor (istemci={grant_mode!r}, Worker={worker_mode!r})',
                )
            if worker_mode == LAB_AUTHORITY_MODE_DISPOSABLE_FULL:
                if gp_caps.get('disposable_guest_confirmed') is not True:
                    raise PrivilegeDenied(
                        'disposable_guest_unconfirmed',
                        'Worker profili tek kullanımlık konuk LAB olarak onaylı değil (fail-closed)',
                    )
            else:
                needs_net_iso = guest_op_requires_network_isolation(operation, parameters)
                if needs_net_iso and (
                    gp_caps.get('network_isolation_verified') is not True
                    or not isinstance(guest_identity, dict)
                    or guest_identity.get('guest_network_isolation_verified') is not True
                    or not guest_identity.get('network_isolation_receipt_sha256')
                    or guest_identity.get('network_isolation_receipt_sha256') != gp_caps.get('network_isolation_receipt_sha256')
                    or time.time() >= int(gp_caps.get('network_isolation_expires_utc') or 0)
                ):
                    raise PrivilegeDenied(
                        'guest_network_isolation_unverified',
                        f'{operation} istemci/Worker kapısında engellendi: güvenilen Ed25519 imzalı ve güncel ağ izolasyonu makbuzu doğrulanmadı',
                    )
        eff_role = str(role or getattr(ctx, 'agent', None) or 'operator')
        grant = grant_manager.verify_lab_full_grant(
            grant_id,
            run_id=ctx.master.run_id,
            target_sha256=ctx.master.digest,
            guest_identity=guest_identity,
            run_lifecycle_fence=run_lifecycle_fence,
            run_state=run_state,
            action_summary={'operation': operation, 'machine_id': self.capabilities['machine_id'], 'role': eff_role},
        )
        # Verify live Worker identity matches pinned guest_identity before sending any privileged RPC.
        if (self.capabilities['worker_id'] != grant['guest_identity']['worker_id']
                or self.capabilities['machine_id'] != grant['guest_identity']['machine_id']
                or self.capabilities['manifest_sha256'] != grant['guest_identity']['worker_manifest_sha256']):
            raise PrivilegeDenied(
                'guest_identity_mismatch',
                'Canlı Worker kimliği yetkilendirilen konuk kimliğiyle uyuşmuyor',
            )
        worker_session = (self.capabilities.get('runtime') or {}).get('session', '')
        token = grant_manager.export_worker_grant_token(
            grant_id, self.transport.key, worker_session=worker_session,
        )
        self.bind(ctx.master)
        identity = getattr(ctx, 'operation_identity', None)
        if not identity or not identity.get('task'):
            raise RecoveryRequired('Missing durable operation identity')
        clean_params = {k: v for k, v in (parameters or {}).items() if k not in FORBIDDEN_MODEL_GUEST_FIELDS}
        params_with_token = dict(clean_params, grant_token=token)
        invocation = Invocation(operation, params_with_token, machine=self.capabilities['machine_id'])
        document = self.document(ctx.master, identity['task'], invocation)
        op_id = document['operation_id']

        def _revoke_on_worker():
            return self.revoke_guest_privilege(grant_id, min_epoch=grant['approval_epoch'] + 1)

        grant_manager.register_inflight(grant_id, op_id, _revoke_on_worker)
        grant_manager.record_audit_event(
            ctx.master.run_id, grant_id, GRANT_TYPE_LAB_FULL, 'action_dispatched',
            {
                'operation': operation,
                'operation_id': op_id,
                'role': eff_role,
                'machine_id': self.capabilities['machine_id'],
                'worker_id': self.capabilities['worker_id'],
                'parameters': clean_params,
            },
            approval_epoch=grant['approval_epoch'], actor=eff_role, target_sha256=ctx.master.digest,
        )
        try:
            self._call('submit', document=document)
            packet = self.wait(ctx.master, document)
        except BaseException as exc:
            grant_manager.record_audit_event(
                ctx.master.run_id, grant_id, GRANT_TYPE_LAB_FULL, 'action_failed',
                {'operation': operation, 'operation_id': op_id, 'role': eff_role, 'error': str(exc)[:300]},
                approval_epoch=grant['approval_epoch'], actor=eff_role, target_sha256=ctx.master.digest,
            )
            raise
        finally:
            grant_manager.unregister_inflight(grant_id, op_id)

        grant_manager.record_audit_event(
            ctx.master.run_id, grant_id, GRANT_TYPE_LAB_FULL, 'action_completed',
            {
                'operation': operation,
                'operation_id': op_id,
                'role': eff_role,
                'state': packet['receipt']['state'],
                'receipt_sha256': packet['receipt_sha256'],
            },
            approval_epoch=grant['approval_epoch'], actor=eff_role, target_sha256=ctx.master.digest,
        )
        if record_evidence:
            self.validate_packet(document, packet)
            sanitized_action = dict(operation=operation, **clean_params)
            with ctx.master.coordinator.journal.transaction():
                imported = self._import(ctx, sanitized_action, packet, tuple(dict.fromkeys(source_refs)))
            return dict(packet, imported=imported)
        return packet

    def revoke_guest_privilege(self, grant_id, *, min_epoch=1):
        """Propagate immediate grant revocation to the Worker to cancel queued & signal in-flight work."""
        if not self.bound or self.lost.is_set():
            return {
                'revoked': False,
                'remote_confirmed': False,
                'worker_reachable': False,
                'rollback_guaranteed': False,
                'cancellation_semantics': 'local_only_worker_not_confirmed',
                'reason': 'transport_lost' if self.lost.is_set() else 'not_bound',
            }
        res = self._call('revoke_privilege', grant_id=grant_id, min_epoch=int(min_epoch))
        if isinstance(res, dict):
            res = dict(res, remote_confirmed=bool(res.get('revoked')), worker_reachable=True)
        return res

    def register_durable_operations(self, registry, *, prefix='analysis.'):
        if prefix not in ('analysis.','lab.package.','lab.service.','lab.portable.','lab.guest.',HASH_OPERATION):
            raise ValueError('Unknown Lab operation family')
        if prefix==HASH_OPERATION and getattr(self.transport,'profile',{}).get('schema')!=PERMANENT_SCHEMA:
            raise ValueError('File hash requires the permanent Worker enrollment')
        for name,doc in self.capabilities['operations'].items():
            if not name.startswith(prefix) or (prefix==HASH_OPERATION and name!=HASH_OPERATION):continue
            allowlist=getattr(self,'analysis_allowlist',None)
            if prefix=='analysis.' and allowlist is not None and name not in allowlist:continue
            def discover(master,invocation):
                if (hasattr(self,'static_context') or prefix==HASH_OPERATION) and invocation.machine!=self.worker_identity['machine_id']:
                    raise RecoveryRequired('Invocation names a different LAB machine')
                self.bind(master)
                current=self.transport.call('capabilities',{})
                return dict(ready=all(current[k]==self.capabilities[k] for k in ('worker_id','machine_id','manifest_sha256')),
                            worker_id=current['worker_id'],machine_id=current['machine_id'],verification='authenticated capability inventory')
            handler=self.execute_file_hash if prefix==HASH_OPERATION else None
            schema=doc['schema']
            if prefix=='lab.guest.':
                from rea_lab_guest_privilege import model_guest_param_schema
                fam=(getattr(self,'guest_os_context',None) or {}).get('family')
                schema=model_guest_param_schema(name,guest_os_family=fam)
            registry.register(Operation(name,doc['version'],schema,handler,privilege=doc['privilege'],effect=doc['effect'],
                verification='persistent native receipt, target/input/result hashes, atomic evidence import',rollback=doc['rollback'],
                resource=self.capabilities['worker_id']+'/'+doc['resource'],discover=discover,recover=self.recover))
        if prefix=='analysis.' and getattr(self,'trusted_guest_operations',None):
            self.register_durable_operations(registry, prefix='lab.guest.')

    def close(self):
        self.closed.set()
        if self.heartbeat_thread is not None:self.heartbeat_thread.join(timeout=4)
        if self.bound and not self.lost.is_set():
            try:self.transport.call('release',self.bound)
            except Exception:pass
        return True  # This closes only the client lease; it never shuts down native tools.
