"""Real SQLite/ArtifactStore, synthetic native witnesses; NOT Windows capture.

The fake handler publishes through the existing server-only LabStore API.
Every native identity, driver load, close, reopen/export/oracle flag below is a
test double. No mock result is reported as a live Windows success.
"""
from copy import deepcopy
from dataclasses import replace
import io,json,os,selectors,subprocess,sys,tempfile,threading,unittest,uuid
from unittest.mock import patch
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_lab_store import LabStore
from rea_operations import Authority,fingerprint
from rea_procmon import DRIVER,DRIVER_SHA256,OPERATION,PRIVILEGE,MUTEX,LIMITS
from rea_procmon_lifecycle import ProcmonLifecycle,LabNativeWitnesses,ADMIN,INSPECT,RECONCILE,RELEASE
from rea_procmon_budget import check_sample
from rea_task_store import RecoveryRequired,OwnershipLost


class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);self.now=1000.
        self.store=LabStore(self.root/'worker');self.enroll=ProcmonLifecycle.enroll_host(self.store,'a'*64)
        self.worker=self.store.worker_id;self.other='b'*32;self.target='c'*64;self.holder='d'*64
        self.authority=Authority('operator',{self.store.machine_id:dict(operations=[OPERATION,INSPECT,RECONCILE,RELEASE],privileges=[PRIVILEGE,ADMIN])})
        self.grant=dict(schema='rea.procmon-grant/1',physical_host_id='a'*64,journal_id=self.enroll['journal_id'],principal='operator',
            workers=[self.worker,self.other],targets=[self.target],not_before=900,expires_utc=2000,allow_resident=True,allow_borrowed=True,
            catalog_sha256=fingerprint(self.enroll['catalog']))
        self.manifest='e'*64;self.dispatches=0;self.connect()

    def connect(self):
        self.life=self.store.procmon_lifecycle(self.enroll,self.authority,clock=lambda:self.now,
            witnesses=LabNativeWitnesses(self.store,self.manifest,clock=lambda:self.now))

    def tearDown(self):self.store.close();self.tmp.cleanup()

    def snapshot(self,loaded=False,**updates):
        r=dict(schema='rea.procmon-kernel-observation/1',id=uuid.uuid4().hex,physical_host_id='a'*64,boot_id='f'*32,
            driver=dict(name=DRIVER,sha256=DRIVER_SHA256,loaded=loaded,signature_valid=True),
            process_visibility_complete=True,processes=[],filter_complete=True,instances=0,free_disk_bytes=1024**3,observed_utc=self.now)
        r.update(updates);return r

    def observe(self,loaded=False,**updates):
        r=self.snapshot(loaded,**updates);self.life.observe(r,'1'*64);return r['id']

    def request(self,worker=None):
        return dict(schema='rea.procmon-capture-request/1',journal_id=self.enroll['journal_id'],physical_host_id='a'*64,
            operation_id=fingerprint(uuid.uuid4().hex),worker_id=worker or self.worker,run_id=uuid.uuid4().hex,
            task_id='capture/fixture',target_sha256=self.target)

    def native(self,kind,data,*,ticket=None,context=None,producer=None,manifest=None):
        # Explicit SYNTHETIC registered-handler boundary in the real LabStore.
        context=context or self.life.proof_context(ticket.operation_id,recovery=kind=='recovery')
        run=uuid.uuid4().hex;operation=fingerprint(run)
        fence=self.store.claim_run(run,self.target,'test',self.holder)
        doc=dict(operation_id=operation,run_id=run,task_id='synthetic/native-witness',target_sha256=self.target,
            operation=producer or ('lab.procmon.owner_attest' if kind=='owner' else 'lab.procmon.inspect_v2'),parameters={},
            machine_id=self.store.machine_id,manifest_sha256=manifest or self.manifest)
        self.store.submit(doc,'test',self.holder,fence);self.assertTrue(self.store.start(operation,[]));self.dispatches+=1
        payload=dict(schema='rea.procmon-native-witness/1',kind=kind,context=context,utc=self.now,data=data)
        ident=self.store.observe(operation,'procmon_native_witness',payload)
        self.store.complete(operation,dict(synthetic=True))
        return dict(operation_id=operation,observation_id=ident,payload_sha256=fingerprint(payload))

    def process(self):
        return dict(schema='rea.windows-process/1',pid=123,boot_guid='f'*32,created_filetime=10001,
            sid='S-1-5-18',session_id=0,image_path_sha256='2'*64)

    def admitted(self):
        obs=self.observe();req=self.request();return self.life.admit(req,self.grant,self.holder,obs)

    def started(self):
        ticket=self.admitted();intent=self.life.load_intent(ticket,self.grant)
        self.life.collector_intent(ticket,self.grant)
        self.life.collector_spawned(ticket,self.grant,self.native('spawn',dict(collector=self.process(),held_job_verified=True),ticket=ticket))
        obs=self.observe(True)
        self.life.confirm_load(ticket,self.grant,obs,self.native('load',dict(loader=self.process(),load_intent=intent),ticket=ticket))
        cap=self.life.inspect(ticket.operation_id)['capture']
        self.life.start_capture(ticket,self.grant,self.native('ready',dict(collector=self.process(),held_job_verified=True,capture_ready=True,
            global_mutex=MUTEX,global_mutex_held_verified=True,driver_generation=cap['driver_generation']),ticket=ticket))
        return ticket

    def stopped(self):
        t=self.started();obs=self.observe(True)
        self.life.stop_capture(t,self.grant,obs,self.native('stopped',dict(collector=self.process(),held_exit_verified=True,
            job_released=True,capture_stopped=True,backing_closed=True,pml_finalized=True,filter_instances=0),ticket=t))
        return t

    def validation(self,ticket,**changes):
        artifacts=[dict(kind=k,ref=self.life.artifacts.put(io.BytesIO(b'SYNTHETIC NOT A PML' if k=='pml' else b'<synthetic-export/>')))
            for k in ('pml','export_xml')]
        data=dict(target_sha256=self.target,native_pml_reopened=True,export_complete=True,parser_verified=True,identity_verified=True,
            oracle_verified=True,budgets_verified=True,artifacts=artifacts)
        data.update(changes);return self.native('validated',data,ticket=ticket)

    def recovery(self,ticket,**changes):
        data=dict(original_collector=self.life.inspect(ticket.operation_id)['capture']['collector'],owned_jobs_absent=True,
            no_native_in_flight=True,collector_generation_exited=True,collector_quiescent=True,filter_instances=0)
        data.update(changes);return self.native('recovery',data,ticket=ticket)

    def test_unattributed_driver_never_adopted_by_flags(self):
        obs=self.observe(True)
        with self.assertRaises(RecoveryRequired):self.life.admit(self.request(),self.grant,self.holder,obs)
        self.assertEqual(self.life.inspect()['kernel']['driver_state'],'driver_loaded_unattributed')
        self.assertEqual(self.dispatches,0)

    def test_explicit_absent_observation_is_not_historical_baseline(self):
        old=self.observe(True);new=self.observe(False)
        t=self.life.admit(self.request(),self.grant,self.holder,new);self.life.load_intent(t,self.grant)
        self.assertNotEqual(self.life.inspect(t.operation_id)['capture']['baseline_observation'],old)
        self.assertEqual(self.life.history()[0]['data']['state']['driver_state'],'driver_loaded_unattributed')

    def test_driver_owned_capture_stopped_and_resident_are_separate(self):
        t=self.stopped();r=self.life.inspect(t.operation_id)
        self.assertEqual(r['capture']['state'],'capture_stopped_verified');self.assertIsNotNone(r['collector_lease'])
        self.assertEqual(r['kernel']['driver_state'],'driver_resident_verified')
        result=self.life.complete(t,self.grant,self.validation(t))
        self.assertIsNone(self.life.inspect()['collector_lease']);self.assertIn('separate',result['native_labstore_receipt'])

    def test_duplicate_completed_resume_has_no_new_dispatch_observation_or_event(self):
        t=self.stopped();self.life.complete(t,self.grant,self.validation(t));cap=self.life.inspect(t.operation_id)['capture']
        before=(len(self.life.history()),self.dispatches,self.store.db.execute('SELECT count(*) FROM lab_observations').fetchone())
        self.now=5000
        for _ in range(2):self.assertTrue(self.life.admit(cap['request'],self.grant,self.holder,'not-used')['replayed'])
        self.assertEqual(before,(len(self.life.history()),self.dispatches,self.store.db.execute('SELECT count(*) FROM lab_observations').fetchone()))

    def test_resident_reuse_requires_fresh_native_proof_and_explicit_grant(self):
        t=self.stopped();self.life.complete(t,self.grant,self.validation(t));obs=self.observe(True);req=self.request(self.other)
        with self.assertRaises((RecoveryRequired,TypeError)):self.life.admit(req,self.grant,self.holder,obs)
        context=self.life.admission_context(req,self.grant,obs);generation=self.life.inspect()['kernel']['generation']
        witness=self.native('reuse',dict(driver_generation=generation,quiescent=True,filter_instances=0,global_mutex_held_verified=True),context=context)
        newer=self.life.admit(req,self.grant,self.holder,obs,reuse_witness=witness)
        self.assertGreater(newer.fence,t.fence);self.assertEqual(self.life.inspect(newer.operation_id)['capture']['driver_generation'],generation)

    def test_borrowed_driver_needs_independent_owner_attestation(self):
        obs=self.observe(True);ctx=self.life.ownership_context(self.grant,self.worker,obs)
        with self.assertRaises(RecoveryRequired):self.life.attest_borrowed(self.grant,self.worker,self.target,obs,{'authorized':True})
        w=self.native('owner',dict(owner_receipt_sha256='9'*64,capture_use_authorized=True,unload_authorized=False),context=ctx)
        self.life.attest_borrowed(self.grant,self.worker,self.target,obs,w)
        self.assertEqual(self.life.inspect()['kernel']['driver_state'],'driver_loaded_borrowed')

    def test_attached_filter_instances_do_not_alone_mean_active_capture(self):
        t=self.stopped();self.life.complete(t,self.grant,self.validation(t))
        obs=self.observe(True,instances=2);req=self.request(self.other)
        ctx=self.life.admission_context(req,self.grant,obs);generation=self.life.inspect()['kernel']['generation']
        # Native quiescence/held mutex proof is mandatory even with known ownership.
        w=self.native('reuse',dict(driver_generation=generation,quiescent=True,filter_instances=2,global_mutex_held_verified=True),context=ctx)
        newer=self.life.admit(req,self.grant,self.holder,obs,reuse_witness=w)
        self.assertEqual(self.life.inspect(newer.operation_id)['capture']['state'],'admitted')

    def test_borrowed_permission_is_not_permission_to_unload(self):
        obs=self.observe(True);ctx=self.life.ownership_context(self.grant,self.worker,obs)
        w=self.native('owner',dict(owner_receipt_sha256='9'*64,capture_use_authorized=True,unload_authorized=True),context=ctx)
        with self.assertRaises(RecoveryRequired):self.life.attest_borrowed(self.grant,self.worker,self.target,obs,w)

    def test_two_worker_ids_share_physical_lease_even_after_expiry(self):
        t=self.admitted();self.now+=9;obs=self.observe(False)
        with self.assertRaises(RecoveryRequired):self.life.admit(self.request(self.other),self.grant,self.holder,obs)
        with self.assertRaises(RecoveryRequired):self.life.renew(t,self.grant)
        self.assertEqual(self.life.inspect()['collector_lease']['operation_id'],t.operation_id)

    def test_parallel_admission_one_physical_reservation(self):
        obs=self.observe();requests=[self.request(w) for w in (self.worker,self.other)];result=[]
        def go(req):
            try:result.append(self.life.admit(req,self.grant,self.holder,obs))
            except RecoveryRequired:result.append('blocked')
        threads=[threading.Thread(target=go,args=(r,)) for r in requests]
        for t in threads:t.start()
        for t in threads:t.join()
        self.assertEqual(result.count('blocked'),1)
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM procmon_v2_lease').fetchone()[0],1)

    def test_wrong_broker_journal_and_enrollment_rejected(self):
        with self.assertRaises(OwnershipLost):
            # The enrolled journal is immutable; an independent Worker cannot
            # submit a request bearing this broker's identity.
            ProcmonLifecycle.enroll_host(self.store,'0'*64)
        req=self.request();req['journal_id']='0'*64
        with self.assertRaises(OwnershipLost):self.life.admit(req,self.grant,self.holder,self.observe())
        other=LabStore(self.root/'other')
        try:
            with self.assertRaises(OwnershipLost):other.procmon_lifecycle(self.enroll,self.authority)
        finally:other.close()

    def test_grant_scope_target_worker_privilege_and_time(self):
        obs=self.observe()
        for key,value in [('principal','other'),('physical_host_id','0'*64),('workers',[]),('targets',[]),('expires_utc',999),('catalog_sha256','0'*64)]:
            with self.subTest(key=key),self.assertRaises(PermissionError):
                self.life.admit(self.request(),dict(self.grant,**{key:value}),self.holder,obs)
        life=self.store.procmon_lifecycle(self.enroll,Authority('operator',{}),clock=lambda:self.now)
        with self.assertRaises(PermissionError):life.admit(self.request(),self.grant,self.holder,obs)

    def test_stale_fence_holder_and_changed_immutable_request(self):
        t=self.admitted();req=self.life.inspect(t.operation_id)['capture']['request']
        for ticket in (replace(t,fence=t.fence+1),replace(t,holder='0'*64)):
            with self.assertRaises(OwnershipLost):self.life.load_intent(ticket,self.grant)
        with self.assertRaises(OwnershipLost):self.life.admit(dict(req,task_id='other'),self.grant,self.holder,self.observe())

    def test_no_verifier_and_claimed_boolean_never_promote_capture(self):
        t=self.admitted();self.life.collector_intent(t,self.grant)
        with self.assertRaises(RecoveryRequired):self.life.collector_spawned(t,self.grant,{'held_job_verified':True})
        self.life.witnesses=None
        with self.assertRaises(RecoveryRequired):self.life.collector_spawned(t,self.grant,{'held_job_verified':True})

    def test_native_proof_manifest_context_digest_kind_and_freshness(self):
        t=self.admitted();self.life.collector_intent(t,self.grant);data=dict(collector=self.process(),held_job_verified=True)
        context=self.life.proof_context(t.operation_id)
        wrongs=[self.native('spawn',data,ticket=t,manifest='0'*64),self.native('ready',data,ticket=t),
            self.native('spawn',data,context=dict(context,fence=99))]
        good=self.native('spawn',data,ticket=t);wrongs.append(dict(good,payload_sha256='0'*64))
        for w in wrongs:
            with self.assertRaises(RecoveryRequired):self.life.collector_spawned(t,self.grant,w)
        self.now+=31
        with self.assertRaises(RecoveryRequired):self.life.collector_spawned(t,self.grant,good)

    def test_observation_replay_does_not_refresh_ttl(self):
        snap=self.snapshot();self.life.observe(snap,'1'*64);self.now+=31;self.life.observe(snap,'1'*64)
        with self.assertRaises(RecoveryRequired):self.life.admit(self.request(),self.grant,self.holder,snap['id'])
        self.assertFalse(self.life.inspect()['observation_fresh'])
        with self.assertRaises(OwnershipLost):self.life.observe(dict(snap,instances=1),'1'*64)

    def test_partial_visibility_foreign_process_filter_and_disk_fail_closed(self):
        for updates in [dict(process_visibility_complete=False),dict(processes=[self.process()]),dict(filter_complete=False),dict(instances=1),dict(free_disk_bytes=1)]:
            obs=self.observe(**updates)
            with self.assertRaises(RecoveryRequired):self.life.admit(self.request(),self.grant,self.holder,obs)

    def test_load_cannot_be_confirmed_before_intent_and_owned_collector(self):
        t=self.admitted();obs=self.observe(True)
        with self.assertRaises(RecoveryRequired):self.life.confirm_load(t,self.grant,obs,{})
        with self.assertRaises(RecoveryRequired):self.life.start_capture(t,self.grant,self.native('ready',{},ticket=t))
        self.assertEqual(self.life.inspect(t.operation_id)['capture']['state'],'admitted')

    def test_readiness_and_birth_identity_are_mandatory(self):
        t=self.admitted();self.life.collector_intent(t,self.grant)
        p=dict(self.process(),boot_guid='0'*32)
        with self.assertRaises(OwnershipLost):self.life.collector_spawned(t,self.grant,self.native('spawn',dict(collector=p,held_job_verified=True),ticket=t))
        self.assertNotEqual(self.life.inspect(t.operation_id)['capture']['state'],'capture_active_owned')

    def test_stop_requires_held_exit_job_finalize_and_latest_observation(self):
        t=self.started();old=self.observe(True);obs=self.observe(True)
        data=dict(collector=self.process(),held_exit_verified=True,job_released=True,capture_stopped=True,backing_closed=True,pml_finalized=True,filter_instances=0)
        w=self.native('stopped',data,ticket=t)
        with self.assertRaises(RecoveryRequired):self.life.stop_capture(t,self.grant,old,w)
        for key in ('held_exit_verified','job_released','capture_stopped','backing_closed','pml_finalized'):
            with self.assertRaises(RecoveryRequired):self.life.stop_capture(t,self.grant,obs,self.native('stopped',dict(data,**{key:False}),ticket=t))

    def test_missing_partial_wrong_target_export_or_oracle_never_complete(self):
        t=self.stopped()
        for changes in [dict(target_sha256='0'*64),dict(native_pml_reopened=False),dict(export_complete=False),dict(parser_verified=False),
                dict(oracle_verified=False),dict(budgets_verified=False),dict(artifacts=[])]:
            with self.assertRaises(RecoveryRequired):self.life.complete(t,self.grant,self.validation(t,**changes))
        self.assertEqual(self.life.inspect(t.operation_id)['capture']['state'],'capture_stopped_verified')

    def test_raw_artifact_corruption_prevents_completion(self):
        t=self.stopped();w=self.validation(t)
        data=json.loads(self.store.db.execute('SELECT event FROM lab_observations WHERE operation=?',(w['operation_id'],)).fetchone()[0])['payload']['data']
        ref=data['artifacts'][0]['ref'];path=self.life.artifacts.root/ref['sha256'];path.write_bytes(b'truncated')
        with self.assertRaises(ValueError):self.life.complete(t,self.grant,w)

    def test_completed_replay_checks_artifact_integrity_without_native_redispatch(self):
        t=self.stopped();result=self.life.complete(t,self.grant,self.validation(t));req=self.life.inspect(t.operation_id)['capture']['request']
        ref=result['artifacts'][0]['ref'];(self.life.artifacts.root/ref['sha256']).write_bytes(b'corrupt')
        before=self.dispatches
        with self.assertRaises(ValueError):self.life.admit(req,self.grant,self.holder,'historical')
        self.assertEqual(before,self.dispatches);self.assertEqual(self.life.inspect(t.operation_id)['capture']['state'],'completed')

    def test_capture_can_stop_while_kernel_requires_reconciliation(self):
        t=self.started();obs=self.observe(None)
        w=self.native('stopped',dict(collector=self.process(),held_exit_verified=True,job_released=True,capture_stopped=True,backing_closed=True,pml_finalized=True,filter_instances=0),ticket=t)
        self.life.stop_capture(t,self.grant,obs,w);self.life.complete(t,self.grant,self.validation(t))
        self.assertEqual(self.life.inspect()['status'],'reconciliation_required')
        with self.assertRaises(RecoveryRequired):self.life.admit(self.request(),self.grant,self.holder,obs)

    def test_unknown_keeps_reservation_and_cannot_be_replayed(self):
        t=self.started();self.life.interrupt(t,'synthetic executor/collector loss');obs=self.observe(True)
        req=self.life.inspect(t.operation_id)['capture']['request']
        for r in (req,self.request(self.other)):
            with self.assertRaises(RecoveryRequired):self.life.admit(r,self.grant,self.holder,obs)
        self.assertIsNone(self.life.inspect(t.operation_id)['capture']['result'])

    def test_inspect_reconcile_release_preserves_unknown_and_fences_old_owner(self):
        t=self.started();self.life.interrupt(t,'synthetic cut');obs=self.observe(True)
        w=self.recovery(t);proof=self.life.inspect_recovery(t.operation_id,self.grant,obs,w)
        for phase in ('reconciled','released'):
            obs=self.observe(True);w=self.recovery(t)
            self.life.recovery_step(t.operation_id,self.grant,proof['proof_sha256'],phase,observation_id=obs,witness=w)
        self.assertEqual(self.life.inspect(t.operation_id)['capture']['state'],'unknown')
        self.assertIsNone(self.life.inspect(t.operation_id)['capture']['result'])
        self.assertIsNone(self.life.inspect()['collector_lease'])
        self.assertEqual(self.life.inspect()['kernel']['driver_state'],'driver_resident_verified')
        with self.assertRaises(OwnershipLost):self.life.renew(t,self.grant)
        # A new capture is distinct; duplicate release cannot delete its lease.
        obs=self.observe(True);req=self.request(self.other);ctx=self.life.admission_context(req,self.grant,obs)
        w=self.native('reuse',dict(driver_generation=self.life.inspect()['kernel']['generation'],quiescent=True,filter_instances=0,global_mutex_held_verified=True),context=ctx)
        newer=self.life.admit(req,self.grant,self.holder,obs,reuse_witness=w)
        self.life.recovery_step(t.operation_id,self.grant,proof['proof_sha256'],'released',observation_id=obs,witness={})
        self.assertEqual(self.life.inspect()['collector_lease']['operation_id'],newer.operation_id)

    def test_spawn_record_gap_requires_explicit_prior_boot_death(self):
        t=self.admitted();self.life.collector_intent(t,self.grant);self.life.interrupt(t,'spawn/record gap');obs=self.observe()
        with self.assertRaises(RecoveryRequired):self.life.inspect_recovery(t.operation_id,self.grant,obs,self.recovery(t))
        obs=self.observe(boot_id='0'*32)
        with self.assertRaises(RecoveryRequired):self.life.inspect_recovery(t.operation_id,self.grant,obs,self.recovery(t))
        self.assertEqual(self.life.inspect_recovery(t.operation_id,self.grant,obs,self.recovery(t,prior_boot_ended=True))['phase'],'inspected')

    def test_changed_live_kernel_proof_or_missing_fresh_witness_blocks_release(self):
        t=self.started();self.life.interrupt(t,'cut');obs=self.observe(True);proof=self.life.inspect_recovery(t.operation_id,self.grant,obs,self.recovery(t))
        with self.assertRaises(RecoveryRequired):self.life.recovery_step(t.operation_id,self.grant,proof['proof_sha256'],'released',observation_id=obs,witness=self.recovery(t))
        obs=self.observe(False)
        with self.assertRaises(RecoveryRequired):self.life.recovery_step(t.operation_id,self.grant,proof['proof_sha256'],'reconciled',observation_id=obs,witness=self.recovery(t))

    def test_broker_restart_marks_active_unknown_without_new_dispatch(self):
        t=self.started();before=self.dispatches;self.store.close();self.store=LabStore(self.root/'worker');self.connect()
        cap=self.life.inspect(t.operation_id)['capture'];self.assertEqual(cap['state'],'unknown');self.assertEqual(before,self.dispatches)
        self.assertIsNotNone(self.life.inspect()['collector_lease']);self.assertIsNone(cap['result'])
        with self.assertRaises(RecoveryRequired):self.life.admit(cap['request'],self.grant,self.holder,self.observe(True))

    def test_journal_digest_and_hash_chain_corruption_detected(self):
        self.observe();self.store.db.execute("UPDATE procmon_v2_state SET digest=?",('0'*64,));self.store.db.commit()
        with self.assertRaises(RecoveryRequired):self.life.inspect()
        self.store.db.execute("UPDATE procmon_v2_events SET digest=?",('0'*64,));self.store.db.commit()
        with self.assertRaises(RecoveryRequired):self.life.history()

    def test_durable_reservation_rolls_back_if_journal_append_fails(self):
        obs=self.observe();before=len(self.life.history())
        with patch.object(self.life,'_emit',side_effect=OSError('synthetic disk write failure')):
            with self.assertRaises(OSError):self.life.admit(self.request(),self.grant,self.holder,obs)
        self.assertIsNone(self.life.inspect()['collector_lease']);self.assertEqual(len(self.life.history()),before)
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM procmon_v2_captures').fetchone()[0],0)

    @unittest.skipUnless(os.name=='posix','Local POSIX SIGKILL proof; not a Windows crash test')
    def test_real_sigkill_local_broker_preserves_unknown_without_dispatch(self):
        # Actual OS process death and actual SQLite recovery, synthetic resource.
        # Never kills any Windows/SSH/IDA/LM Studio process.
        root=self.root/'killed-broker'
        script=r'''
import json,sys,time
from pathlib import Path
sys.path[:0]=[sys.argv[1],sys.argv[2]]
from test_windows_procmon_lifecycle import Lifecycle
from rea_lab_store import LabStore
case=Lifecycle();case.setUp();case.store.close()
case.store=LabStore(Path(sys.argv[3]));case.worker=case.store.worker_id
from rea_procmon_lifecycle import ProcmonLifecycle
from rea_operations import Authority
case.enroll=ProcmonLifecycle.enroll_host(case.store,'a'*64)
case.grant.update(journal_id=case.enroll['journal_id'],workers=[case.worker,case.other])
case.authority=Authority('operator',{case.store.machine_id:dict(operations=case.authority.grants[next(iter(case.authority.grants))]['operations'],privileges=['capture_owned_system_events','manage_procmon_resources'])})
case.connect();ticket=case.admitted();case.life.collector_intent(ticket,case.grant)
print(json.dumps(dict(enrollment=case.enroll,grant=case.grant,authority=case.authority.document(),operation=ticket.operation_id)),flush=True)
sys.stdin.read()
'''
        # Child's temporary helper directory is not used for durable state.
        child=subprocess.Popen([sys.executable,'-B','-c',script,str(Path(__file__).resolve().parents[1]/'app'),
            str(Path(__file__).resolve().parent),str(root)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            env=dict(os.environ,TMPDIR=str(self.root)))
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(child.stdout,selectors.EVENT_READ)
                self.assertTrue(selector.select(8),'Child broker readiness timeout')
            line=child.stdout.readline()
            if not line:self.fail(child.stderr.read().decode())
            info=json.loads(line);child.kill();child.wait(timeout=5)
            recovered=LabStore(root)
            try:
                life=recovered.procmon_lifecycle(info['enrollment'],Authority(**info['authority']),clock=lambda:1000.)
                snapshot=life.inspect(info['operation'])
                self.assertEqual(snapshot['capture']['state'],'unknown');self.assertIsNone(snapshot['capture']['result'])
                self.assertEqual(snapshot['collector_lease']['operation_id'],info['operation'])
                self.assertEqual(recovered.db.execute('SELECT count(*) FROM lab_operations').fetchone()[0],0)
                with self.assertRaises(RecoveryRequired):life.admit(snapshot['capture']['request'],info['grant'],'d'*64,snapshot['kernel']['last_observation'])
                self.assertEqual(recovered.db.execute('PRAGMA quick_check').fetchone()[0],'ok')
            finally:recovered.close()
        finally:
            if child.poll() is None:child.kill();child.wait(timeout=5)
            child.stdin.close();child.stdout.close();child.stderr.close()


class AllocationBudget(unittest.TestCase):
    def metrics(self,**changes):
        r=dict(schema='rea.procmon-file-metrics/1',logical_bytes=128*1024**2,allocated_bytes=128*1024**2,
            volume_serial=1,file_id=2,sparse=False,compressed=False,source='GetFileInformationByHandleEx FileStandardInfo',contents_read=False)
        r.update(changes);return r

    def sample(self,m=None,**kw):return check_sample(m or self.metrics(),elapsed=kw.pop('elapsed',1),free_bytes=kw.pop('free_bytes',1024**3),**kw)

    def test_preallocation_logical_and_physical_both_count(self):
        r=self.sample();self.assertEqual(r['metrics']['allocated_bytes'],128*1024**2)
        self.assertNotIn('pml_valid',r)

    def test_sparse_logical_and_actual_allocation_caps_independently(self):
        self.sample(self.metrics(allocated_bytes=4096,sparse=True))
        for changes in [dict(logical_bytes=LIMITS['pml_bytes']+1,allocated_bytes=4096),dict(logical_bytes=4096,allocated_bytes=LIMITS['pml_bytes']+1)]:
            with self.assertRaises(ValueError):self.sample(self.metrics(**changes))

    def test_growth_requires_same_file_identity_and_increasing_time(self):
        first=self.sample();r=self.sample(self.metrics(logical_bytes=129*1024**2,allocated_bytes=129*1024**2),elapsed=2,previous=first)
        self.assertEqual(r['growth']['allocated_bytes'],1024**2)
        for changes in [dict(file_id=3),dict(volume_serial=4),dict(logical_bytes=1)]:
            with self.assertRaises(ValueError):self.sample(self.metrics(**changes),elapsed=2,previous=first)
        with self.assertRaises(ValueError):self.sample(elapsed=1,previous=first)

    def test_disk_export_events_wall_and_nan_fail_closed(self):
        for changes in [dict(free_bytes=1),dict(export_bytes=LIMITS['export_bytes']+1),dict(events=LIMITS['events']+1),dict(elapsed=36),dict(elapsed=float('nan'))]:
            with self.assertRaises(ValueError):self.sample(**changes)

    def test_missing_and_wrongly_typed_native_measurement_rejected(self):
        for changes in [dict(allocated_bytes=None),dict(logical_bytes=True),dict(contents_read=True),dict(source='stat'),dict(file_id=-1)]:
            with self.assertRaises(ValueError):self.sample(self.metrics(**changes))


if __name__=='__main__':unittest.main()
