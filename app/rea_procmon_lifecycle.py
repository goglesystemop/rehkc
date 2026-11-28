"""Driver/capture coordination inside the EXISTING, single host-broker LabStore.

This module performs no OS operation. A caller must route all enrolled Workers
of a physical host to this sealed broker/journal, and still hold the Windows
machine-global collector mutex during native work. Native witnesses come from
registered handlers, never from a model response. No historical baseline is
inferred and no LabStore task/receipt is rewritten by reconciliation.
"""
from dataclasses import dataclass
import json
import math
import re
import time
import uuid
from rea_operations import Authority,Invocation,canonical,fingerprint
from rea_task_store import RecoveryRequired,OwnershipLost
from rea_procmon import DRIVER,DRIVER_SHA256,VERSION,OPERATION,PRIVILEGE,MUTEX,LIMITS
from rea_trace import ArtifactStore

SCHEMA='rea.procmon-lifecycle/2'
DRIVER_STATES=('driver_absent','driver_loaded_owned','driver_loaded_borrowed',
    'driver_loaded_unattributed','driver_resident_verified','reconciliation_required')
ACTIVE=('admitted','starting','capture_active_owned','capture_stopped_verified')
ADMIN='manage_procmon_resources'
INSPECT='lab.procmon.resource_inspect'
RECONCILE='lab.procmon.resource_reconcile'
RELEASE='lab.procmon.resource_release'


def hexd(value,size=64):
    if not isinstance(value,str) or not re.fullmatch('[a-f0-9]{'+str(size)+'}',value):raise ValueError('Invalid identity/hash')
    return value


def native_identity(value):
    if (not isinstance(value,dict) or value.get('schema')!='rea.windows-process/1'
            or type(value.get('pid')) is not int or value['pid']<=0
            or type(value.get('created_filetime')) is not int or value['created_filetime']<=0
            or type(value.get('session_id')) is not int or not value.get('sid')):
        raise ValueError('Native process generation identity required')
    hexd(value.get('boot_guid'),32);hexd(value.get('image_path_sha256'))
    return value


@dataclass(frozen=True)
class CollectorLease:
    journal_id:str
    physical_host_id:str
    operation_id:str
    fence:int
    holder:str


class LabNativeWitnesses:
    """Verify a server-private observation, using existing manifest/session pins.

RPC/model clients cannot publish lab_observations. Synthetic tests use actual
LabStore observations produced by an explicitly labelled test native handler.
This checks provenance; the native handler remains responsible for OS proof.
"""
    def __init__(self,store,manifest_sha256,*,clock=time.time,ttl=30):
        self.store=store;self.manifest=hexd(manifest_sha256);self.clock=clock;self.ttl=ttl

    def __call__(self,kind,reference,context):
        if not isinstance(reference,dict) or set(reference)!={'operation_id','observation_id','payload_sha256'}:
            raise RecoveryRequired('A native observation reference is required, not a claimed boolean')
        hexd(reference['operation_id']);hexd(reference['payload_sha256'])
        if type(reference['observation_id']) is not int:raise RecoveryRequired('Invalid native observation ID')
        with self.store.lock:
            row=self.store.operation(reference['operation_id'])
            allowed=('lab.procmon.owner_attest',) if kind=='owner' else ('lab.procmon.inspect_v2',OPERATION)
            if (row['input']['operation'] not in allowed or row['input']['manifest_sha256']!=self.manifest
                    or row['state'] not in ('running','completed')
                    or row['state']=='running' and row['session']!=self.store.session):
                raise RecoveryRequired('Native witness producer is not an enrolled live/final handler')
            event=self.store.db.execute('SELECT event FROM lab_observations WHERE operation=? AND id=?',
                (reference['operation_id'],reference['observation_id'])).fetchone()
            if not event:raise RecoveryRequired('Native witness is missing')
            event=json.loads(event[0]);value=event['payload']
        if (event['kind']!='procmon_native_witness' or fingerprint(value)!=reference['payload_sha256']
                or value.get('schema')!='rea.procmon-native-witness/1' or value.get('kind')!=kind
                or value.get('context')!=context or type(value.get('utc')) not in (int,float)
                or not 0<=self.clock()-value['utc']<self.ttl or not isinstance(value.get('data'),dict)):
            raise RecoveryRequired('Native witness type/context/digest/freshness differs')
        return value['data']


class ProcmonLifecycle:
    @staticmethod
    def enroll_host(store,physical_host_id,*,catalog=None):
        """Operator enrollment only; no native action or automatic VM approval."""
        hexd(physical_host_id)
        catalog=catalog or dict(name=DRIVER,sha256=DRIVER_SHA256,version=VERSION)
        if set(catalog)!={'name','sha256','version'} or not re.fullmatch('[A-Z][A-Z0-9_-]{1,63}',catalog['name']):
            raise ValueError('Operator driver catalog required')
        hexd(catalog['sha256'])
        value=dict(schema='rea.procmon-host-broker/1',physical_host_id=physical_host_id,
            machine_id=store.machine_id,broker_worker_id=store.worker_id,catalog=catalog,
            coordination='single_enrolled_host_broker',mutex=MUTEX)
        value['journal_id']=fingerprint(value)
        with store.transaction():
            row=store.db.execute("SELECT value FROM lab_meta WHERE key='procmon_host_v2'").fetchone()
            if row and json.loads(row[0])!=value:raise OwnershipLost('Host broker binding cannot be silently changed')
            store.db.execute("INSERT OR IGNORE INTO lab_meta VALUES('procmon_host_v2',?)",(canonical(value),))
        return value

    def __init__(self,store,enrollment,authority,*,clock=time.time,observation_ttl=30,witnesses=None):
        if not isinstance(authority,Authority) or not 1<=observation_ttl<=300:raise ValueError('Operator authority and bounded observation TTL required')
        self.store=store;self.clock=clock;self.ttl=observation_ttl;self.authority=authority;self.witnesses=witnesses
        with store.lock:
            row=store.db.execute("SELECT value FROM lab_meta WHERE key='procmon_host_v2'").fetchone()
            if not row or json.loads(row[0])!=enrollment:raise OwnershipLost('Explicit enrolled host journal required')
            if (enrollment['broker_worker_id']!=store.worker_id or enrollment['machine_id']!=store.machine_id
                    or enrollment['journal_id']!=fingerprint({k:v for k,v in enrollment.items() if k!='journal_id'})):
                raise OwnershipLost('Wrong host-broker store or enrollment digest')
            if store.db.in_transaction:raise RecoveryRequired('Initialize lifecycle outside a native transaction')
            store.db.executescript('''
              CREATE TABLE IF NOT EXISTS procmon_v2_observations (id TEXT PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL,received REAL NOT NULL);
              CREATE TABLE IF NOT EXISTS procmon_v2_state (physical TEXT PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL);
              CREATE TABLE IF NOT EXISTS procmon_v2_captures (operation TEXT PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL);
              CREATE TABLE IF NOT EXISTS procmon_v2_lease (physical TEXT PRIMARY KEY,operation TEXT NOT NULL,holder_sha TEXT NOT NULL,fence INTEGER NOT NULL,expires REAL NOT NULL);
              CREATE TABLE IF NOT EXISTS procmon_v2_fences (physical TEXT PRIMARY KEY,fence INTEGER NOT NULL);
              CREATE TABLE IF NOT EXISTS procmon_v2_events (seq INTEGER PRIMARY KEY,physical TEXT NOT NULL,operation TEXT,body TEXT NOT NULL,digest TEXT NOT NULL);
              CREATE TABLE IF NOT EXISTS procmon_v2_recovery (operation TEXT PRIMARY KEY,phase TEXT NOT NULL,body TEXT NOT NULL,digest TEXT NOT NULL);
            ''')
        self.enrollment=json.loads(canonical(enrollment));self.physical=enrollment['physical_host_id'];self.catalog=self.enrollment['catalog'];self.journal=enrollment['journal_id']
        # Raw system capture never enters ordinary result/model payloads. Reuse
        # the existing SHA256 ArtifactStore with an explicitly private budget.
        self.artifacts=ArtifactStore(store.root/'procmon-private',per_object=LIMITS['pml_bytes'],
            total=256*1024**2,storage=store.storage)
        with store.transaction():
            for (operation,) in store.db.execute('SELECT operation FROM procmon_v2_captures').fetchall():
                cap=self._capture(operation)
                if cap['state'] in ACTIVE and cap.get('session')!=store.session:
                    cap.update(interrupted_from=cap['state'],state='unknown',native_outcome='unknown',error='Host broker restarted; inspect native state')
                    self._save('procmon_v2_captures','operation',operation,cap);self._emit(operation,'capture_unknown',cap)

    def _read(self,table,key,value):
        row=self.store.db.execute('SELECT body,digest FROM '+table+' WHERE '+key+'=?',(value,)).fetchone()
        if not row:return None
        body=json.loads(row[0])
        if fingerprint(body)!=row[1]:raise RecoveryRequired('Procmon journal record is corrupt')
        return body

    def _save(self,table,key,value,body):
        self.store.db.execute('INSERT OR REPLACE INTO '+table+' VALUES(?,?,?)',(value,canonical(body),fingerprint(body)))

    def _emit(self,operation,phase,data):
        if self.store.db.execute('SELECT count(*) FROM procmon_v2_events').fetchone()[0]>=10000:
            raise RecoveryRequired('Procmon journal budget exhausted; history is retained')
        last=self.store.db.execute('SELECT digest FROM procmon_v2_events WHERE physical=? ORDER BY seq DESC LIMIT 1',(self.physical,)).fetchone()
        body=dict(schema=SCHEMA,physical_host_id=self.physical,journal_id=self.journal,operation_id=operation,
            phase=phase,utc=self.clock(),previous=last[0] if last else None,data=data)
        self.store.db.execute('INSERT INTO procmon_v2_events VALUES(NULL,?,?,?,?)',(self.physical,operation,canonical(body),fingerprint(body)))
        self.store._event(operation,'procmon_lifecycle',body)

    def _state(self):return self._read('procmon_v2_state','physical',self.physical)
    def _capture(self,operation):
        value=self._read('procmon_v2_captures','operation',operation)
        if not value:raise RecoveryRequired('No such capture in this host journal')
        if value['physical_host_id']!=self.physical or value['journal_id']!=self.journal:raise OwnershipLost('Wrong physical collector journal')
        return value

    def _observation(self,ident,fresh=True):
        body=self._read('procmon_v2_observations','id',ident)
        if not body or body['snapshot']['physical_host_id']!=self.physical:raise RecoveryRequired('Host observation missing')
        now=self.clock()
        if fresh and (not 0<=now-body['received_utc']<self.ttl or not 0<=now-body['snapshot']['observed_utc']<self.ttl):
            raise RecoveryRequired('Observation expired; record a NEW native request, never refresh old evidence')
        return body['snapshot']

    def observe(self,snapshot,source_ref):
        """Append-only observation; cannot manufacture an earlier absent baseline."""
        fields={'schema','id','physical_host_id','boot_id','driver','process_visibility_complete','processes','filter_complete','instances','free_disk_bytes','observed_utc'}
        if set(snapshot)!=fields or snapshot['schema']!='rea.procmon-kernel-observation/1':raise ValueError('Versioned kernel observation required')
        hexd(snapshot['id'],32);hexd(snapshot['physical_host_id']);hexd(snapshot['boot_id'],32);hexd(source_ref)
        if snapshot['physical_host_id']!=self.physical:raise OwnershipLost('Observation belongs to another physical host')
        d=snapshot['driver']
        if set(d)!={'name','sha256','loaded','signature_valid'} or d['name']!=self.catalog['name'] or d['loaded'] is not None and type(d['loaded']) is not bool:
            raise ValueError('Invalid driver observation')
        if d['sha256'] is not None:hexd(d['sha256'])
        if (type(snapshot['process_visibility_complete']) is not bool or type(snapshot['filter_complete']) is not bool
                or type(d['signature_valid']) is not bool or not isinstance(snapshot['processes'],list) or len(snapshot['processes'])>64
                or type(snapshot['instances']) is not int or snapshot['instances']<0
                or type(snapshot['free_disk_bytes']) is not int or snapshot['free_disk_bytes']<0
                or type(snapshot['observed_utc']) not in (int,float) or not math.isfinite(snapshot['observed_utc']) or snapshot['observed_utc']>self.clock()+5):
            raise ValueError('Incomplete/malformed observation fields')
        for identity in snapshot['processes']:native_identity(identity)
        record=dict(snapshot=snapshot,source_ref=source_ref,received_utc=self.clock())
        with self.store.transaction():
            old=self._read('procmon_v2_observations','id',snapshot['id'])
            if old:
                if old['snapshot']!=snapshot or old['source_ref']!=source_ref:raise OwnershipLost('Observation ID reused with different data')
                return snapshot['id']  # Does NOT renew the received timestamp or TTL.
            if self.store.db.execute('SELECT count(*) FROM procmon_v2_observations').fetchone()[0]>=10000:raise RecoveryRequired('Observation quota exhausted')
            self.store.db.execute('INSERT INTO procmon_v2_observations VALUES(?,?,?,?)',
                (snapshot['id'],canonical(record),fingerprint(record),record['received_utc']))
            previous=self._state();same=previous and previous['boot_id']==snapshot['boot_id'] and previous['driver_sha256']==d['sha256']
            keep=same and previous['driver_state'] in ('driver_loaded_owned','driver_loaded_borrowed','driver_resident_verified')
            if d['loaded'] is False and snapshot['filter_complete'] and snapshot['instances']==0:
                state='driver_absent';generation=None;origin=None
            elif d['loaded'] is True:
                state=previous['driver_state'] if keep else 'driver_loaded_unattributed'
                generation=previous['generation'] if keep else None;origin=previous['origin'] if keep else None
            else:state='reconciliation_required';generation=None;origin=None
            value=dict(schema=SCHEMA,physical_host_id=self.physical,boot_id=snapshot['boot_id'],driver_state=state,
                driver_sha256=d['sha256'],generation=generation,origin=origin,last_observation=snapshot['id'])
            self._save('procmon_v2_state','physical',self.physical,value)
            self._emit(None,'driver_observed',dict(observation_id=snapshot['id'],state=value))
        return snapshot['id']

    def _authorize(self,operation,grant,worker,target,*,historical=False):
        expected={'schema','physical_host_id','journal_id','principal','workers','targets','not_before','expires_utc','allow_resident','allow_borrowed','catalog_sha256'}
        if set(grant)!=expected or grant['schema']!='rea.procmon-grant/1':raise PermissionError('Sealed operator Procmon grant required')
        privilege=PRIVILEGE if operation==OPERATION else ADMIN
        from types import SimpleNamespace
        if (grant['physical_host_id']!=self.physical or grant['journal_id']!=self.journal or grant['principal']!=self.authority.principal
                or grant['catalog_sha256']!=fingerprint(self.catalog) or worker not in grant['workers'] or target not in grant['targets']
                or type(grant['allow_resident']) is not bool or type(grant['allow_borrowed']) is not bool
                or not self.authority.permits(Invocation(operation,{},machine=self.store.machine_id),SimpleNamespace(privilege=privilege))):
            raise PermissionError('Procmon grant/authority/host/worker/target scope mismatch')
        if not historical and not grant['not_before']<=self.clock()<grant['expires_utc']:raise PermissionError('Procmon operator grant is inactive')

    def _context(self,capture,*,recovery=False):
        state=self._state()
        return dict(schema='rea.procmon-witness-context/1',physical_host_id=self.physical,journal_id=self.journal,
            operation_id=capture['request']['operation_id'],request_sha256=capture['request_sha256'],
            boot_id=state['boot_id'] if recovery else capture['boot_id'],original_boot_id=capture['boot_id'],
            driver_generation=capture.get('driver_generation'),catalog_sha256=fingerprint(self.catalog),grant_sha256=capture['grant_sha256'],
            fence=capture['fence'],worker_id=capture['request']['worker_id'],observation_id=state['last_observation'])

    def admission_context(self,request,grant,observation_id):
        with self.store.lock:
            snapshot=self._observation(observation_id);state=self._state()
            provisional=dict(request=request,request_sha256=fingerprint(request),boot_id=snapshot['boot_id'],
                driver_generation=state['generation'],grant_sha256=fingerprint(grant),fence=0)
            return self._context(provisional)

    def ownership_context(self,grant,worker,observation_id):
        with self.store.lock:
            snapshot=self._observation(observation_id)
            cap=dict(request=dict(operation_id='0'*64,worker_id=worker),request_sha256=fingerprint(snapshot),boot_id=snapshot['boot_id'],
                driver_generation=None,grant_sha256=fingerprint(grant),fence=0)
            return self._context(cap)

    def proof_context(self,operation,*,recovery=False):
        with self.store.lock:return self._context(self._capture(operation),recovery=recovery)

    def _proof(self,kind,ref,capture,*,recovery=False):
        if self.witnesses is None:raise RecoveryRequired('No enrolled native witness adapter; a claimed success flag is insufficient')
        return self.witnesses(kind,ref,self._context(capture,recovery=recovery))

    def _lease(self,ticket,grant,*,expired=False):
        if not isinstance(ticket,CollectorLease) or ticket.journal_id!=self.journal or ticket.physical_host_id!=self.physical:raise OwnershipLost('Wrong global collector lease')
        row=self.store.db.execute('SELECT operation,holder_sha,fence,expires FROM procmon_v2_lease WHERE physical=?',(self.physical,)).fetchone()
        if not row or tuple(row[:3])!=(ticket.operation_id,fingerprint(ticket.holder),ticket.fence):raise OwnershipLost('Stale collector fence/holder')
        capture=self._capture(ticket.operation_id)
        self._authorize(OPERATION,grant,capture['request']['worker_id'],capture['request']['target_sha256'])
        if capture['grant_sha256']!=fingerprint(grant):raise OwnershipLost('Capture grant changed')
        if not expired and self.clock()>=row[3]:raise RecoveryRequired('Expired collector lease is reserved until explicit reconciliation')
        if capture['state'] not in ACTIVE:raise RecoveryRequired('Capture is not active; native replay refused')
        if self._state()['boot_id']!=capture['boot_id']:raise RecoveryRequired('Host boot changed; reconcile before continuing')
        return capture

    def admit(self,request,grant,holder,observation_id,*,ttl=8,reuse_witness=None):
        fields={'schema','journal_id','physical_host_id','operation_id','worker_id','run_id','task_id','target_sha256'}
        if set(request)!=fields or request['schema']!='rea.procmon-capture-request/1':raise ValueError('Immutable typed capture request required')
        for key in ('operation_id','target_sha256','journal_id','physical_host_id'):hexd(request[key])
        for key in ('worker_id','run_id'):hexd(request[key],32)
        hexd(holder)
        if not isinstance(request['task_id'],str) or not 1<=len(request['task_id'])<=100 or not 1<=ttl<=30:raise ValueError('Invalid task/lease budget')
        if request['journal_id']!=self.journal or request['physical_host_id']!=self.physical:raise OwnershipLost('Worker-local journal cannot impersonate a host-global broker')
        sha=fingerprint(request)
        with self.store.transaction():
            old=self._read('procmon_v2_captures','operation',request['operation_id'])
            self._authorize(OPERATION,grant,request['worker_id'],request['target_sha256'],historical=bool(old and old['state']=='completed'))
            if old:
                if old['request_sha256']!=sha:raise OwnershipLost('Operation ID reused with different immutable request')
                if old['state']=='completed':
                    self._verify_artifacts(old['result']['artifacts'])
                    return dict(replayed=True,result=old['result'])
                ticket=CollectorLease(self.journal,self.physical,request['operation_id'],old['fence'],holder)
                self._lease(ticket,grant)
                return ticket
            if self.store.db.execute('SELECT 1 FROM procmon_v2_lease WHERE physical=?',(self.physical,)).fetchone():
                raise RecoveryRequired('Physical host collector is reserved, including expired/unknown work')
            snapshot=self._observation(observation_id);state=self._state();d=snapshot['driver']
            if (state['last_observation']!=observation_id or state['boot_id']!=snapshot['boot_id']
                    or not snapshot['filter_complete'] or not snapshot['process_visibility_complete'] or snapshot['processes']
                    or snapshot['free_disk_bytes']<LIMITS['min_free_bytes']+LIMITS['pml_bytes']+LIMITS['export_bytes']):
                raise RecoveryRequired('Host readiness/visibility/budget is incomplete or foreign collection exists')
            if state['driver_state']=='driver_absent' and snapshot['instances']!=0:
                raise RecoveryRequired('Absent driver contradicts attached minifilter instances')
            if state['driver_state']!='driver_absent':
                if (state['driver_state'] not in ('driver_loaded_owned','driver_resident_verified','driver_loaded_borrowed')
                        or not state['generation'] or d['sha256']!=self.catalog['sha256'] or not d['signature_valid']):
                    raise RecoveryRequired('Loaded driver is unattributed or mismatched; no automatic adoption')
                if not (grant['allow_borrowed'] if state['driver_state']=='driver_loaded_borrowed' else grant['allow_resident']):
                    raise PermissionError('Driver reuse is outside the operator grant')
                # Verify reuse against a provisional, EXACT request context before issuing a lease.
                provisional=dict(request=request,request_sha256=sha,boot_id=snapshot['boot_id'],driver_generation=state['generation'],grant_sha256=fingerprint(grant),fence=0)
                data=self._proof('reuse',reuse_witness,provisional)
                if (data.get('driver_generation')!=state['generation'] or data.get('quiescent') is not True
                        or data.get('filter_instances')!=snapshot['instances'] or data.get('global_mutex_held_verified') is not True):
                    raise RecoveryRequired('Resident/borrowed driver reuse is unverified')
            row=self.store.db.execute('SELECT fence FROM procmon_v2_fences WHERE physical=?',(self.physical,)).fetchone();fence=(row[0] if row else 0)+1
            self.store.db.execute('INSERT OR REPLACE INTO procmon_v2_fences VALUES(?,?)',(self.physical,fence))
            self.store.db.execute('INSERT INTO procmon_v2_lease VALUES(?,?,?,?,?)',(self.physical,request['operation_id'],fingerprint(holder),fence,self.clock()+ttl))
            value=dict(schema=SCHEMA,physical_host_id=self.physical,journal_id=self.journal,request=request,request_sha256=sha,
                boot_id=snapshot['boot_id'],grant_sha256=fingerprint(grant),state='admitted',fence=fence,driver_generation=state['generation'],
                load_intent=None,spawn_intent=None,collector=None,result=None,native_outcome='pending',baseline_observation=observation_id,session=self.store.session)
            self._save('procmon_v2_captures','operation',request['operation_id'],value);self._emit(request['operation_id'],'capture_admitted',value)
            return CollectorLease(self.journal,self.physical,request['operation_id'],fence,holder)

    def renew(self,ticket,grant,*,ttl=8):
        if not 1<=ttl<=30:raise ValueError('Unbounded lease TTL')
        with self.store.transaction():
            self._lease(ticket,grant)
            self.store.db.execute('UPDATE procmon_v2_lease SET expires=? WHERE physical=?',(self.clock()+ttl,self.physical))

    def load_intent(self,ticket,grant):
        with self.store.transaction():
            cap=self._lease(ticket,grant);state=self._state();baseline=self._observation(cap['baseline_observation'])
            if cap['state']!='admitted' or state['driver_state']!='driver_absent' or baseline['driver']['loaded'] is not False:
                raise RecoveryRequired('An actual earlier ABSENT baseline is mandatory for an owned load')
            if cap['load_intent']:return cap['load_intent']
            intent=fingerprint(dict(operation=ticket.operation_id,baseline=cap['baseline_observation'],boot=cap['boot_id'],fence=ticket.fence,journal=self.journal))
            cap.update(load_intent=intent,state='starting',driver_generation=intent)
            self._save('procmon_v2_captures','operation',ticket.operation_id,cap);self._emit(ticket.operation_id,'driver_load_intent',cap)
            return intent

    def confirm_load(self,ticket,grant,observation_id,witness):
        with self.store.transaction():
            cap=self._lease(ticket,grant);snapshot=self._observation(observation_id)
            if not cap['load_intent'] or cap['state']!='starting' or snapshot['boot_id']!=cap['boot_id']:
                raise RecoveryRequired('No same-boot durable load intent')
            data=self._proof('load',witness,cap);driver=snapshot['driver']
            if (not cap['collector'] or data.get('loader')!=cap['collector'] or data.get('load_intent')!=cap['load_intent'] or driver['loaded'] is not True
                    or driver['sha256']!=self.catalog['sha256'] or driver['signature_valid'] is not True):
                raise RecoveryRequired('Native load result/catalog/intent mismatch')
            state=self._state()
            if state['last_observation']!=observation_id:raise RecoveryRequired('Load result observation superseded')
            state.update(driver_state='driver_loaded_owned',generation=cap['driver_generation'],origin=dict(baseline=cap['baseline_observation'],load_intent=cap['load_intent'],witness=witness))
            self._save('procmon_v2_state','physical',self.physical,state);self._emit(ticket.operation_id,'driver_owned_verified',state)

    def collector_spawned(self,ticket,grant,witness):
        """Record held Job/process identity immediately after the native spawn.

        A crash in the spawn/record gap is still unknown; absence of this record
        cannot be turned into proof that no process was started.
        """
        with self.store.transaction():
            cap=self._lease(ticket,grant);data=self._proof('spawn',witness,cap)
            if cap['state']!='starting' or not cap['spawn_intent'] or cap['collector'] or data.get('held_job_verified') is not True:
                raise RecoveryRequired('Collector spawn phase/ownership witness invalid')
            collector=native_identity(data['collector'])
            if collector['boot_guid']!=cap['boot_id']:raise OwnershipLost('Collector spawn belongs to another boot')
            cap.update(collector=collector,state='starting')
            self._save('procmon_v2_captures','operation',ticket.operation_id,cap);self._emit(ticket.operation_id,'collector_generation_recorded',cap)

    def collector_intent(self,ticket,grant):
        """Durable before-spawn boundary for BOTH cold and resident starts."""
        with self.store.transaction():
            cap=self._lease(ticket,grant)
            if cap['collector'] or cap['state'] not in ('admitted','starting'):raise RecoveryRequired('Collector already started')
            if cap['spawn_intent']:return cap['spawn_intent']
            cap.update(state='starting',spawn_intent=fingerprint(dict(request=cap['request_sha256'],fence=cap['fence'],session=cap['session'])))
            self._save('procmon_v2_captures','operation',ticket.operation_id,cap);self._emit(ticket.operation_id,'collector_spawn_intent',cap)
            return cap['spawn_intent']

    def attest_borrowed(self,grant,worker,target,observation_id,witness):
        """Explicit external-owner attestation. A grant flag alone cannot adopt a driver."""
        with self.store.transaction():
            self._authorize(RECONCILE,grant,worker,target)
            if not grant['allow_borrowed']:raise PermissionError('Borrowed driver use not granted')
            if self.store.db.execute('SELECT 1 FROM procmon_v2_lease WHERE physical=?',(self.physical,)).fetchone():raise RecoveryRequired('Capture reservation requires reconciliation first')
            snapshot=self._observation(observation_id);state=self._state()
            if (state['last_observation']!=observation_id or snapshot['driver']['loaded'] is not True
                    or snapshot['driver']['sha256']!=self.catalog['sha256'] or not snapshot['driver']['signature_valid']):raise RecoveryRequired('Borrowed kernel identity is unverified')
            cap=dict(request=dict(operation_id='0'*64,worker_id=worker),request_sha256=fingerprint(snapshot),boot_id=snapshot['boot_id'],driver_generation=None,grant_sha256=fingerprint(grant),fence=0)
            data=self._proof('owner',witness,cap)
            hexd(data.get('owner_receipt_sha256'))
            if data.get('capture_use_authorized') is not True or data.get('unload_authorized') is not False:
                raise RecoveryRequired('External owner has not authorized bounded capture use without unload')
            state.update(driver_state='driver_loaded_borrowed',generation=fingerprint(dict(observation=observation_id,witness=witness)),origin=dict(external_owner_witness=witness))
            self._save('procmon_v2_state','physical',self.physical,state);self._emit(None,'borrowed_driver_attested',state)

    def start_capture(self,ticket,grant,witness):
        with self.store.transaction():
            cap=self._lease(ticket,grant);state=self._state();data=self._proof('ready',witness,cap)
            if (cap['state'] not in ('admitted','starting') or state['driver_state'] not in ('driver_loaded_owned','driver_loaded_borrowed','driver_resident_verified')
                    or not cap['driver_generation'] or state['generation']!=cap['driver_generation']
                    or data.get('driver_generation')!=cap['driver_generation'] or data.get('capture_ready') is not True
                    or data.get('global_mutex')!=MUTEX or data.get('held_job_verified') is not True
                    or data.get('global_mutex_held_verified') is not True
                    or data.get('collector')!=cap['collector']):
                raise RecoveryRequired('Capture/driver/global mutex readiness proof is incomplete')
            collector=native_identity(data['collector'])
            if collector['boot_guid']!=cap['boot_id']:raise OwnershipLost('Collector belongs to another boot')
            cap.update(state='capture_active_owned',collector=collector)
            self._save('procmon_v2_captures','operation',ticket.operation_id,cap);self._emit(ticket.operation_id,'capture_active_owned',cap)

    def stop_capture(self,ticket,grant,observation_id,witness):
        with self.store.transaction():
            cap=self._lease(ticket,grant);snapshot=self._observation(observation_id);data=self._proof('stopped',witness,cap)
            if (cap['state']!='capture_active_owned' or data.get('collector')!=cap['collector'] or data.get('held_exit_verified') is not True
                    or data.get('job_released') is not True or data.get('capture_stopped') is not True
                    or data.get('backing_closed') is not True or data.get('pml_finalized') is not True
                    or snapshot['boot_id']!=cap['boot_id'] or not snapshot['process_visibility_complete'] or snapshot['processes']
                    or not snapshot['filter_complete'] or data.get('filter_instances')!=snapshot['instances']
                    or self._state()['last_observation']!=observation_id):
                raise RecoveryRequired('Capture cleanup unverified; a missing PID or file alone is insufficient')
            state=self._state()
            if snapshot['driver']['loaded'] is True and state['generation']==cap['driver_generation'] and state['driver_state']=='driver_loaded_owned':
                state['driver_state']='driver_resident_verified'
                self._save('procmon_v2_state','physical',self.physical,state)
            cap.update(state='capture_stopped_verified',stop_witness=witness)
            self._save('procmon_v2_captures','operation',ticket.operation_id,cap);self._emit(ticket.operation_id,'capture_stopped_verified',dict(capture=cap,kernel=state))

    def complete(self,ticket,grant,witness):
        with self.store.transaction():
            cap=self._lease(ticket,grant);data=self._proof('validated',witness,cap)
            if (cap['state']!='capture_stopped_verified' or data.get('target_sha256')!=cap['request']['target_sha256']
                    or any(data.get(k) is not True for k in ('native_pml_reopened','export_complete','parser_verified','identity_verified','oracle_verified','budgets_verified'))):
                raise RecoveryRequired('Capture result is incomplete; no validation record')
            artifacts=data.get('artifacts');self._verify_artifacts(artifacts)
            result=dict(schema='rea.procmon-capture-validation/1',operation_id=ticket.operation_id,request_sha256=cap['request_sha256'],
                collector=cap['collector'],driver=self._state(),artifacts=artifacts,validation_witness=witness,
                native_labstore_receipt='separate; only LabStore.complete can publish it')
            cap.update(state='completed',result=result,native_outcome='validation_recorded')
            self._save('procmon_v2_captures','operation',ticket.operation_id,cap)
            self.store.db.execute('DELETE FROM procmon_v2_lease WHERE physical=? AND operation=?',(self.physical,ticket.operation_id))
            self._emit(ticket.operation_id,'capture_validation_recorded',result)
            return result

    def _verify_artifacts(self,artifacts):
        if not isinstance(artifacts,list) or not 2<=len(artifacts)<=3:raise RecoveryRequired('Native PML/export artifacts required')
        if any(not isinstance(a,dict) or set(a)!={'kind','ref'} or not isinstance(a['ref'],dict) for a in artifacts):
            raise RecoveryRequired('Artifact kind/ref binding required')
        kinds={a['kind'] for a in artifacts}
        if ('pml' not in kinds or not kinds&{'export_xml','export_csv'} or len(kinds)!=len(artifacts)
                or len({a['ref'].get('sha256') for a in artifacts})!=len(artifacts)):
            raise RecoveryRequired('Distinct PML and native export artifacts required')
        for artifact in artifacts:
            if artifact['kind'] not in ('pml','export_xml','export_csv'):raise RecoveryRequired('Unrecognized raw artifact kind')
            maximum=LIMITS['pml_bytes'] if artifact['kind']=='pml' else LIMITS['export_bytes']
            size=artifact['ref'].get('bytes')
            if type(size) is not int or not 0<size<=maximum:raise RecoveryRequired('Raw artifact size exceeds budget or is empty')
            self.artifacts.verify(artifact['ref'])

    def interrupt(self,ticket,reason):
        """No receipt or resource release; expiry/death never means native success."""
        with self.store.transaction():
            cap=self._capture(ticket.operation_id)
            row=self.store.db.execute('SELECT operation,holder_sha,fence FROM procmon_v2_lease WHERE physical=?',(self.physical,)).fetchone()
            if not row or tuple(row)!=(ticket.operation_id,fingerprint(ticket.holder),ticket.fence):raise OwnershipLost('Stale interrupt')
            if cap['state']=='completed':raise RecoveryRequired('Completed validation cannot be rewritten')
            cap.update(interrupted_from=cap['state'],state='unknown',native_outcome='unknown',error=str(reason)[:1000])
            self._save('procmon_v2_captures','operation',ticket.operation_id,cap);self._emit(ticket.operation_id,'capture_unknown',cap)

    def _recovery_proof(self,cap,observation_id,witness):
        snapshot=self._observation(observation_id);data=self._proof('recovery',witness,cap,recovery=True);state=self._state()
        if (data.get('original_collector')!=cap['collector'] or data.get('owned_jobs_absent') is not True
                or data.get('no_native_in_flight') is not True or data.get('collector_generation_exited') is not True
                or not snapshot['process_visibility_complete'] or snapshot['processes']
                or not snapshot['filter_complete'] or data.get('filter_instances')!=snapshot['instances']
                or data.get('collector_quiescent') is not True or state['last_observation']!=observation_id):
            raise RecoveryRequired('Fresh native inspection has not proven collector/Job/in-flight absence')
        changed_boot=snapshot['boot_id']!=cap['boot_id']
        if changed_boot and data.get('prior_boot_ended') is not True:raise RecoveryRequired('Changed boot needs independent prior-boot death proof')
        if not changed_boot and (cap['load_intent'] or cap['spawn_intent']) and not cap['collector']:
            raise RecoveryRequired('Spawn/record gap is ambiguous; no same-boot automatic release')
        row=self.store.db.execute('SELECT operation,holder_sha,fence FROM procmon_v2_lease WHERE physical=?',(self.physical,)).fetchone()
        if not row or row[0]!=cap['request']['operation_id'] or row[2]!=cap['fence']:raise OwnershipLost('Global reservation changed')
        return dict(schema='rea.procmon-recovery/1',operation_id=cap['request']['operation_id'],request_sha256=cap['request_sha256'],physical_host_id=self.physical,
            boot_id=snapshot['boot_id'],driver_generation=cap['driver_generation'],
            reservation=dict(operation_id=row[0],holder_sha256=row[1],fence=row[2]),
            kernel={k:v for k,v in state.items() if k!='last_observation'},unknown_preserved=True,
            filter_instances=snapshot['instances'],
            native_clearance=dict(original_collector=cap['collector'],owned_jobs_absent=True,no_native_in_flight=True,
                                  collector_generation_exited=True,prior_boot_ended=changed_boot))

    def inspect_recovery(self,operation,grant,observation_id,witness):
        with self.store.transaction():
            cap=self._capture(operation);self._authorize(INSPECT,grant,cap['request']['worker_id'],cap['request']['target_sha256'])
            if cap['state']!='unknown':raise RecoveryRequired('Only unknown capture reservations can be reconciled')
            proof=self._recovery_proof(cap,observation_id,witness)
            doc=dict(phase='inspected',proof=proof,proof_sha256=fingerprint(proof),utc=self.clock(),observation_id=observation_id,witness=witness)
            old=self._read('procmon_v2_recovery','operation',operation)
            if old and old.get('phase')=='released':return old
            self.store.db.execute('INSERT OR REPLACE INTO procmon_v2_recovery VALUES(?,?,?,?)',(operation,'inspected',canonical(doc),fingerprint(doc)))
            self._emit(operation,'recovery_inspected',doc);return doc

    def recovery_step(self,operation,grant,proof_sha256,phase,*,observation_id,witness):
        if phase not in ('reconciled','released'):raise ValueError('Inspect/reconcile/release only')
        with self.store.transaction():
            cap=self._capture(operation);self._authorize(RECONCILE if phase=='reconciled' else RELEASE,grant,cap['request']['worker_id'],cap['request']['target_sha256'])
            old=self._read('procmon_v2_recovery','operation',operation)
            if not old or old['proof_sha256']!=proof_sha256:raise RecoveryRequired('Recovery proof changed/missing')
            if old['phase']=='released':return old
            if old['phase']!=('inspected' if phase=='reconciled' else 'reconciled') or not 0<=self.clock()-old['utc']<30:
                raise RecoveryRequired('Recovery sequence/proof freshness invalid')
            if cap['state']!='unknown':raise RecoveryRequired('Capture outcome changed')
            if fingerprint(self._recovery_proof(cap,observation_id,witness))!=proof_sha256:
                raise RecoveryRequired('Live kernel/capture ownership proof changed after inspection')
            row=self.store.db.execute('SELECT operation,holder_sha,fence FROM procmon_v2_lease WHERE physical=?',(self.physical,)).fetchone()
            p=old['proof']['reservation']
            if not row or tuple(row)!=(operation,p['holder_sha256'],p['fence']):raise OwnershipLost('Global reservation ownership changed')
            doc=dict(old,phase=phase,observation_id=observation_id,witness=witness)
            if phase=='released':
                self.store.db.execute('DELETE FROM procmon_v2_lease WHERE physical=? AND operation=?',(self.physical,operation))
                state=self._state()
                if state['driver_state']=='driver_loaded_owned' and state['generation']==cap['driver_generation']:
                    state['driver_state']='driver_resident_verified';self._save('procmon_v2_state','physical',self.physical,state)
                doc['kernel_after_capture_release']=state
            self.store.db.execute('UPDATE procmon_v2_recovery SET phase=?,body=?,digest=? WHERE operation=?',(phase,canonical(doc),fingerprint(doc),operation))
            self._emit(operation,'recovery_'+phase,doc);return doc

    def inspect(self,operation=None):
        with self.store.lock:
            state=self._state();lease=self.store.db.execute('SELECT operation,fence,expires FROM procmon_v2_lease WHERE physical=?',(self.physical,)).fetchone()
            cap=self._capture(operation) if operation else None
            required=not state or state['driver_state'] in ('driver_loaded_unattributed','reconciliation_required') or cap and cap['state']=='unknown'
            fresh=False
            if state:
                try:self._observation(state['last_observation']);fresh=True
                except RecoveryRequired:pass
            return dict(schema=SCHEMA,enrollment=json.loads(canonical(self.enrollment)),kernel=state,capture=cap,
                collector_lease=dict(operation_id=lease[0],fence=lease[1],expires_utc=lease[2]) if lease else None,
                observation_fresh=fresh,status='reconciliation_required' if required else ('observed' if fresh else 'observation_expired'),native_operation_rewritten=False)

    def history(self):
        with self.store.lock:
            rows=self.store.db.execute('SELECT body,digest FROM procmon_v2_events WHERE physical=? ORDER BY seq',(self.physical,)).fetchall()
        out=[];previous=None
        for body,sha in rows:
            value=json.loads(body)
            if fingerprint(value)!=sha or value['previous']!=previous:raise RecoveryRequired('Lifecycle hash chain is corrupt')
            out.append(value);previous=sha
        return out
