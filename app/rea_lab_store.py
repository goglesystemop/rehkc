"""Worker-owned operation journal. Independent of orchestrator/evidence lifetimes.

A receipt is written only after the content-addressed result has been fsynced.
Worker death turns running operations into unknown, never automatic re-execution.
"""
from contextlib import contextmanager
import io
import json
import os
import re
import stat
from pathlib import Path
import threading
import time
import uuid
from rea_operations import canonical, fingerprint
from rea_orchestrator import EvidenceStore
from rea_task_store import RecoveryRequired, OwnershipLost
from rea_trace import ArtifactStore
from rea_lab_platform import get_platform


class LabStore:
    def __init__(self, root, *, platform=None, machine_id=None):
        if machine_id is not None and not re.fullmatch(r"[a-f0-9]{32}", machine_id):
            raise ValueError("Invalid enrolled machine identity")
        self.platform=platform or get_platform();self.storage=self.platform.storage
        self.root=self.storage.private_directory(root)
        self.artifacts=ArtifactStore(self.root/'results',per_object=8*1024**2,storage=self.storage)
        self.artifact_lock=threading.Lock()
        self.lockfd=self.storage.acquire_lock(self.root/'worker.lock',blocking=False)
        try:self.evidence=EvidenceStore(self.root/'worker.sqlite',platform=self.platform)
        except BaseException:self.storage.release_lock(self.lockfd);raise
        self.db=self.evidence.db;self.lock=self.evidence.condition
        self.db.execute('PRAGMA synchronous=FULL');self.db.execute('PRAGMA busy_timeout=5000')
        self.db.executescript('''
          CREATE TABLE IF NOT EXISTS lab_meta (key TEXT PRIMARY KEY,value TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS lab_leases (run TEXT PRIMARY KEY,realm TEXT NOT NULL,target TEXT NOT NULL,
            holder TEXT NOT NULL,fence INTEGER NOT NULL,expires REAL NOT NULL);
          CREATE TABLE IF NOT EXISTS lab_operations (id TEXT PRIMARY KEY,run TEXT NOT NULL,task TEXT NOT NULL,
            realm TEXT NOT NULL,input TEXT NOT NULL,input_sha TEXT NOT NULL,state TEXT NOT NULL,
            session TEXT,started REAL,ended REAL,receipt TEXT,receipt_sha TEXT,error TEXT,
            UNIQUE(run,task));
          CREATE TABLE IF NOT EXISTS lab_resources (key TEXT PRIMARY KEY,operation TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS lab_events (seq INTEGER PRIMARY KEY,operation TEXT,event TEXT NOT NULL,
            payload TEXT NOT NULL,utc REAL NOT NULL);
          CREATE TABLE IF NOT EXISTS lab_observations (operation TEXT NOT NULL,id INTEGER NOT NULL,
            event TEXT NOT NULL,PRIMARY KEY(operation,id));
          CREATE TABLE IF NOT EXISTS lab_resource_recovery (operation TEXT PRIMARY KEY,phase TEXT NOT NULL,document TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS lab_nonces (client TEXT NOT NULL,nonce TEXT NOT NULL,utc REAL NOT NULL,
            PRIMARY KEY(client,nonce));
        ''')
        self.db.commit()
        if machine_id is not None:
            existing = self.db.execute("SELECT value FROM lab_meta WHERE key='machine_id'").fetchone()
            if existing is not None and existing[0] != machine_id:
                self.close()
                raise PermissionError('LabStore machine enrollment is immutable')
        with self.transaction():
            self.db.execute('INSERT OR IGNORE INTO lab_meta VALUES(?,?)', ('worker_id', uuid.uuid4().hex))
            self.db.execute('INSERT OR IGNORE INTO lab_meta VALUES(?,?)', ('machine_id', machine_id or uuid.uuid4().hex))
            self.worker_id=self.db.execute("SELECT value FROM lab_meta WHERE key='worker_id'").fetchone()[0]
            self.machine_id=self.db.execute("SELECT value FROM lab_meta WHERE key='machine_id'").fetchone()[0]
            self.session=uuid.uuid4().hex
            interrupted=[r[0] for r in self.db.execute("SELECT id FROM lab_operations WHERE state='running'")]
            self.db.execute("UPDATE lab_operations SET state='unknown',error='Worker interrupted; native outcome unconfirmed' WHERE state='running'")
            for operation in interrupted:self._event(operation,'unknown',{'reason':'worker restart; no final receipt'})
            for (qop_id, raw_in) in self.db.execute("SELECT id, input FROM lab_operations WHERE state='accepted'").fetchall():
                try:
                    qdoc = json.loads(raw_in)
                    qop_name = qdoc.get('operation', '') if isinstance(qdoc, dict) else 'lab.guest.'
                except Exception:
                    qop_name = 'lab.guest.'
                if isinstance(qop_name, str) and qop_name.startswith('lab.guest.'):
                    self.db.execute(
                        "UPDATE lab_operations SET state='reconciliation_required',error='Worker restarted; queued guest privileged operation requires renewal' WHERE id=?",
                        (qop_id,),
                    )
                    self._event(qop_id, 'reconciliation_required', {'reason': 'worker restart; queued privileged guest operation not auto-dispatched'})
            self._event(None,'worker_started',{'session':self.session})

    @contextmanager
    def transaction(self):
        with self.lock:
            if self.db.in_transaction:raise RuntimeError('Nested LabStore transaction')
            self.db.execute('BEGIN IMMEDIATE')
            try:yield;self.db.commit()
            except BaseException:self.db.rollback();raise

    def _event(self, operation, event, payload):
        self.db.execute('INSERT INTO lab_events VALUES(NULL,?,?,?,?)',(operation,event,canonical(payload),time.time()))

    def event(self, operation, event, payload):
        with self.transaction():self._event(operation,event,payload)

    def procmon_lifecycle(self,enrollment,authority,**options):
        """Opt-in host-global resource tables in this existing broker journal.

        Ordinary Workers keep their current schema/behavior. Procmon clients of
        one physical host must route to the SAME enrolled host-broker LabStore.
        """
        from rea_procmon_lifecycle import ProcmonLifecycle
        return ProcmonLifecycle(self,enrollment,authority,**options)

    def accept_nonce(self,client,nonce):
        with self.transaction():
            if self.db.execute('SELECT 1 FROM lab_nonces WHERE client=? AND nonce=?',(client,nonce)).fetchone():
                raise PermissionError('Persistent Lab request replay')
            if self.db.execute('SELECT count(*) FROM lab_nonces').fetchone()[0]>=100000:
                raise RecoveryRequired('Worker request journal quota exhausted')
            self.db.execute('INSERT INTO lab_nonces VALUES(?,?,?)',(client,nonce,time.time()))

    def claim_run(self, run, target, realm, holder, ttl=8):
        with self.transaction():
            row=self.db.execute('SELECT realm,target,holder,fence,expires FROM lab_leases WHERE run=?',(run,)).fetchone()
            if row:
                if row[0]!=realm or row[1]!=target:raise PermissionError('Run namespace/target mismatch')
                if row[2]!=holder and row[4]>time.time():raise OwnershipLost('Lab run lease is still active')
                fence=row[3]+int(row[2]!=holder or row[4]<=time.time())
            else:fence=1
            self.db.execute('INSERT OR REPLACE INTO lab_leases VALUES(?,?,?,?,?,?)',(run,realm,target,holder,fence,time.time()+ttl))
            self._event(None,'run_lease',dict(run=run,realm=realm,holder=holder,fence=fence))
            return fence

    def _fenced(self, run, realm, holder, fence):
        row=self.db.execute('SELECT realm,holder,fence,expires FROM lab_leases WHERE run=?',(run,)).fetchone()
        if not row or row[:3]!=(realm,holder,fence) or row[3]<=time.time():
            raise OwnershipLost('Expired/stale Lab Worker fence')

    def renew(self, run, realm, holder, fence, ttl=8):
        with self.transaction():
            self._fenced(run,realm,holder,fence)
            self.db.execute('UPDATE lab_leases SET expires=? WHERE run=?',(time.time()+ttl,run))

    def release(self, run, realm, holder, fence):
        with self.transaction():
            self._fenced(run,realm,holder,fence)
            self.db.execute('UPDATE lab_leases SET expires=0 WHERE run=?',(run,))

    def operation(self, operation):
        with self.lock:row=self.db.execute('SELECT * FROM lab_operations WHERE id=?',(operation,)).fetchone()
        if row is None:raise KeyError('Unknown operation ID')
        keys=('id','run','task','realm','input','input_sha','state','session','started','ended','receipt','receipt_sha','error')
        result=dict(zip(keys,row));result['input']=json.loads(result['input'])
        if fingerprint(result['input'])!=result['input_sha']:raise RecoveryRequired('Worker input integrity mismatch')
        return result

    def submit(self, document, realm, holder, fence, principal=None, blocked_resource=None):
        operation=document['operation_id'];run=document['run_id'];encoded=canonical(document)
        with self.transaction():
            self._fenced(run,realm,holder,fence)
            if self.db.execute('SELECT target FROM lab_leases WHERE run=?',(run,)).fetchone()[0]!=document['target_sha256']:
                raise PermissionError('Operation target differs from run lease')
            old=self.db.execute('SELECT id FROM lab_operations WHERE id=? OR (run=? AND task=?)',
                                (operation,run,document['task_id'])).fetchone()
            if old:
                result=self.operation(old[0])
                if result['id']!=operation or result['input']!=document or result['realm']!=realm:
                    raise RecoveryRequired('Duplicate operation identity has different input')
                return result
            if blocked_resource and self.db.execute("SELECT 1 FROM lab_resources r JOIN lab_operations o ON r.operation=o.id WHERE r.key=? AND o.state='unknown'",(blocked_resource,)).fetchone():
                raise RecoveryRequired('Native resource reserved by unknown operation')
            if self.db.execute('SELECT count(*) FROM lab_operations').fetchone()[0]>=4096:
                raise RecoveryRequired('Worker operation quota exhausted')
            self.db.execute('INSERT INTO lab_operations VALUES(?,?,?,?,?,?,?,NULL,NULL,NULL,NULL,NULL,NULL)',
                (operation,run,document['task_id'],realm,encoded,fingerprint(document),'accepted'))
            self._event(operation,'accepted',dict(input_sha256=fingerprint(document),run=run,task=document['task_id'],
                holder_sha256=fingerprint(holder),fence=fence,principal=principal,realm=realm))
            return self.operation(operation)

    def start(self, operation, resources):
        with self.transaction():
            row=self.operation(operation)
            if row['state']!='accepted':return False
            for resource in resources:
                if self.db.execute('SELECT 1 FROM lab_resources WHERE key=?',(resource,)).fetchone():return False
            self.db.execute("UPDATE lab_operations SET state='running',session=?,started=? WHERE id=?",(self.session,time.time(),operation))
            for resource in resources:self.db.execute('INSERT INTO lab_resources VALUES(?,?)',(resource,operation))
            self._event(operation,'running',dict(session=self.session,resources=resources))
            return True

    def observe(self, operation, kind, payload, parents=()):
        with self.transaction():
            row=self.operation(operation)
            if row['state']!='running' or row['session']!=self.session:raise OwnershipLost('Stale native observation')
            count=self.db.execute('SELECT count(*) FROM lab_observations WHERE operation=?',(operation,)).fetchone()[0]
            event=dict(id=count+1,kind=kind,payload=payload,parents=list(parents))
            if count>=32 or len(canonical(event).encode())>4*1024**2:raise ValueError('Worker observation budget exceeded')
            self.db.execute('INSERT INTO lab_observations VALUES(?,?,?)',(operation,count+1,canonical(event)))
            return count+1

    def complete(self, operation, result, *, failure=None):
        with self.lock:
            row=self.operation(operation)
            if row['state']!='running' or row['session']!=self.session:raise OwnershipLost('Stale native completion')
            events=[json.loads(r[0]) for r in self.db.execute('SELECT event FROM lab_observations WHERE operation=? ORDER BY id',(operation,))]
        body=dict(result=result,observations=events,error=failure)
        data=canonical(body).encode()
        with self.artifact_lock:reference=self.artifacts.put(io.BytesIO(data))
        reference['store']='lab-artifacts/1'
        self.storage.flush_directory(self.artifacts.root)
        with self.transaction():
            row=self.operation(operation)
            if row['state']!='running' or row['session']!=self.session:raise OwnershipLost('Stale native completion')
            receipt=dict(version='rea.lab-receipt/1',worker_id=self.worker_id,machine_id=self.machine_id,
                operation_id=operation,run_id=row['run'],task_id=row['task'],input_sha256=row['input_sha'],
                operation=row['input']['operation'],target_sha256=row['input']['target_sha256'],
                parameters_sha256=fingerprint(row['input']['parameters']),manifest_sha256=row['input']['manifest_sha256'],
                worker_session=self.session,started_utc=row['started'],completed_utc=time.time(),
                state='failed' if failure else 'completed',artifact=reference)
            if hasattr(self,'execution_identity'):receipt['execution']=self.execution_identity
            admitted=self.db.execute("SELECT payload FROM lab_events WHERE operation=? AND event='accepted' ORDER BY seq LIMIT 1",(operation,)).fetchone()
            receipt['admission']=json.loads(admitted[0]) if admitted else None
            self.db.execute('UPDATE lab_operations SET state=?,ended=?,receipt=?,receipt_sha=?,error=? WHERE id=?',
                (receipt['state'],receipt['completed_utc'],canonical(receipt),fingerprint(receipt),failure,operation))
            self.db.execute('DELETE FROM lab_resources WHERE operation=?',(operation,))
            self._event(operation,receipt['state'],dict(receipt_sha256=fingerprint(receipt),result_sha256=reference['sha256']))
            return receipt

    def unknown(self, operation, reason):
        with self.transaction():
            row=self.operation(operation)
            if row['state']!='running' or row['session']!=self.session:raise OwnershipLost('Stale native error')
            self.db.execute("UPDATE lab_operations SET state='unknown',error=? WHERE id=?",(reason[:2000],operation))
            self._event(operation,'unknown',dict(reason=reason[:2000]))

    def fetch(self, operation):
        row=self.operation(operation)
        if row['state'] not in ('completed','failed') or not row['receipt']:raise RecoveryRequired('No trustworthy completion receipt')
        receipt=json.loads(row['receipt'])
        if fingerprint(receipt)!=row['receipt_sha'] or receipt['operation_id']!=operation or receipt['input_sha256']!=row['input_sha']:
            raise RecoveryRequired('Worker receipt integrity mismatch')
        self.artifacts.verify(receipt['artifact'])
        data=(self.artifacts.root/receipt['artifact']['sha256']).read_bytes()
        return dict(receipt=receipt,receipt_sha256=row['receipt_sha'],body=json.loads(data))

    def cancel_queued(self, operation, run=None, realm=None, holder=None, fence=None):
        with self.transaction():
            if run is not None:self._fenced(run,realm,holder,fence)
            row=self.operation(operation)
            if run is not None and (row['run']!=run or row['realm']!=realm):raise PermissionError('Cancel belongs to another run/realm')
            if row['state']!='accepted':raise RecoveryRequired('Running native cancellation requires adapter attestation')
            self.db.execute("UPDATE lab_operations SET state='cancelled',ended=? WHERE id=?",(time.time(),operation))
            self._event(operation,'cancelled',dict(reason='cancelled before dispatch'))

    def close(self):
        self.evidence.close();self.storage.release_lock(self.lockfd)
