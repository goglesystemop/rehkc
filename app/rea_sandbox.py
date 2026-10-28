"""Fail-closed disposable-VM state machine, independent of model and provider.

Existing VMs are never enrolled automatically. Guest transports must be explicitly
provisioned out-of-band; this module cannot execute a selected file on the host.
"""
from dataclasses import dataclass
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import threading
import time
from typing import Protocol
import uuid

from rea_sandbox_providers import SandboxRefused,fingerprint
from rea_trace import CATEGORIES,ArtifactStore,validate_trace


class Provider(Protocol):
    name:str
    allowed:frozenset
    def inspect(self,vm,check): ...
    def restore(self,vm,snapshot,check): ...
    def start(self,vm,check): ...
    def stop(self,vm,check): ...


class GuestChannel(Protocol):
    """Trusted deployment adapter, not a model-selected shell or network endpoint.

    All implementations must bound time/output and authenticate the exact VM.
    No network NIC is needed: VMware guest-control or QEMU guest-agent/vsock.
    Implementations are intentionally not auto-installed into existing guests.
    """
    collector_id:str
    def attest(self,job,check): ...
    def stage(self,job,sample_bytes,check): ...
    def capture(self,job,check): ...


@dataclass(frozen=True)
class SandboxProfile:
    name:str
    provider:str
    vm:str
    snapshot:str
    snapshot_fingerprint:str
    config_fingerprint:str
    guest_os:str
    baseline_receipt:str
    disposable:bool=False


@dataclass(frozen=True)
class CaptureJob:
    id:str
    run_id:str
    target_sha256:str
    guest_os:str
    vm:str
    collector_id:str
    timeout_seconds:int=60
    max_events:int=1000
    max_artifacts:int=8
    categories:tuple=CATEGORIES


class SandboxManager:
    def __init__(self,providers,profiles,channels,artifact_root,known_samples=(),baseline_receipts=()):
        profiles=tuple(profiles)
        self.providers=dict(providers);self.profiles={p.name:p for p in profiles}
        if len(self.profiles)!=len(profiles):raise ValueError('Duplicate sandbox profile')
        self.channels=dict(channels);self.artifacts=ArtifactStore(artifact_root)
        # Approval receipts are operator-supplied out of band. Models cannot add them.
        # known_samples contains (binary_sha256, known_source_sha256) pairs.
        self.known_samples=dict(known_samples);self.receipts=frozenset(baseline_receipts)
        self.lock=threading.Lock();self.active=False

    def _preflight(self,profile,check):
        if not profile.disposable:raise SandboxRefused('Profile is not an operator-owned disposable VM')
        if profile.guest_os not in ('linux','windows'):raise SandboxRefused('Unsupported guest OS')
        provider=self.providers.get(profile.provider)
        if provider is None:raise SandboxRefused('Provider is not configured')
        if profile.vm not in provider.allowed:raise SandboxRefused('VM not in provider mutation allowlist')
        if profile.baseline_receipt not in self.receipts or not profile.baseline_receipt:
            raise SandboxRefused('No operator-verified clean baseline receipt')
        state=provider.inspect(profile.vm,check)
        if state['state']!='stopped':raise SandboxRefused('Test VM must initially be stopped; current VM left untouched')
        self._baseline(profile,state)
        if profile.name not in self.channels:raise SandboxRefused('No provisioned authenticated guest collector channel')
        return provider,state

    @staticmethod
    def _baseline(profile,state):
        if state.get('provider')!=profile.provider or state.get('vm')!=profile.vm:
            raise SandboxRefused('Provider inspection identity does not match requested VM')
        if state['isolation'].get('verified') is not True:raise SandboxRefused('Isolation not verified: '+'; '.join(state['isolation']['reasons']))
        if state['config_fingerprint']!=profile.config_fingerprint:raise SandboxRefused('VM configuration drift')
        if state['snapshots'].get(profile.snapshot)!=profile.snapshot_fingerprint:
            raise SandboxRefused('Clean snapshot missing or fingerprint changed')

    def inspect_profile(self,name,check=lambda:None):
        if name not in self.profiles:raise SandboxRefused('Unknown sandbox profile')
        _,state=self._preflight(self.profiles[name],check)
        return state

    def run(self,ctx,profile_name):
        ctx.check()
        if profile_name not in self.profiles:raise SandboxRefused('Unknown sandbox profile')
        profile=self.profiles[profile_name]
        if ctx.master.digest not in self.known_samples:
            ctx.publish('sandbox_refused',{'profile':profile_name,'reason':'Selected sample has no known-source approval'})
            raise SandboxRefused('Only explicitly approved known-source fixtures are enabled in phase 3A')
        source_sha=self.known_samples[ctx.master.digest]
        if not isinstance(source_sha,str) or len(source_sha)!=64 or any(c not in '0123456789abcdef' for c in source_sha):
            raise SandboxRefused('Known-source digest is invalid')
        if ctx.path.stat().st_size>16*1024**2:raise SandboxRefused('Sandbox sample exceeds 16 MiB transfer budget')
        lock_key=fingerprint({'provider':profile.provider,'vm':profile.vm})
        quarantine=self.artifacts.root/('quarantine-'+lock_key+'.json')
        owned=False;mutating=False;provider=None;result=None;failure=None;cleanup_errors=[]
        parent=ctx.publish('sandbox_request',{'profile':profile_name,'sample_sha256':ctx.master.digest,
            'source_sha256':source_sha,'scope':'approved known-source fixture only'},
            [ctx.decision_evidence] if hasattr(ctx,'decision_evidence') else [])
        fd=os.open(self.artifacts.root/('lease-'+lock_key),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        evidence_errors=[]
        def record(kind,payload):
            try:return ctx.master.record(ctx.agent,kind,payload,[parent])
            except Exception as exc:evidence_errors.append(str(exc)[:1000])
        try:
            try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:raise SandboxRefused('VM already leased by another analysis')
            with self.lock:
                if self.active:raise SandboxRefused('Sandbox manager already has an active VM')
                self.active=True;owned=True
            if quarantine.exists():raise SandboxRefused('VM quarantined after incomplete cleanup; operator inspection required')
            provider,state=self._preflight(profile,ctx.check)
            record('sandbox_preflight',{'profile':profile.name,'state':state,'baseline_receipt':profile.baseline_receipt,
                'baseline_claim':'operator-approved identity; not automatic malware-clean proof'})
            # Persist a dirty lease BEFORE any VM mutation. A process crash must
            # not silently make an uncertain VM reusable after the flock is released.
            marker=os.open(quarantine,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
            with os.fdopen(marker,'w') as f:
                json.dump({'profile':profile.name,'run_id':ctx.master.run_id,'status':'active-or-unclean'},f)
                f.flush();os.fsync(f.fileno())
            directory=os.open(self.artifacts.root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:os.fsync(directory)
            finally:os.close(directory)
            mutating=True
            provider.restore(profile.vm,profile.snapshot,ctx.check)
            restored=provider.inspect(profile.vm,ctx.check)
            self._baseline(profile,restored)
            if restored['state']!='stopped':raise SandboxRefused('Baseline restored a running VM; stopped baseline required')
            provider.start(profile.vm,ctx.check)
            running=provider.inspect(profile.vm,ctx.check);self._baseline(profile,running)
            if running['state']!='running':raise SandboxRefused('VM did not enter running state')
            channel=self.channels[profile.name]
            job=CaptureJob(uuid.uuid4().hex,ctx.master.run_id,ctx.master.digest,profile.guest_os,profile.vm,channel.collector_id)
            request_deadline=min(ctx.master.deadline,time.monotonic()+job.timeout_seconds)
            def guest_check():
                ctx.check()
                if time.monotonic()>=request_deadline:raise TimeoutError('Sandbox guest capture deadline expired')
            attestation=channel.attest(job,guest_check)
            if (not isinstance(attestation,dict) or attestation.get('job_id')!=job.id
                or attestation.get('vm')!=profile.vm or attestation.get('external_interfaces')!=[]
                or attestation.get('collector_id')!=job.collector_id):
                raise SandboxRefused('Guest identity/network/collector attestation failed')
            guest_check();data=ctx.path.read_bytes();guest_check()
            if hashlib.sha256(data).hexdigest()!=ctx.master.digest:raise SandboxRefused('Sample changed during transfer')
            receipt=channel.stage(job,data,guest_check)
            if receipt!={'job_id':job.id,'sha256':job.target_sha256,'bytes':len(data)}:
                raise SandboxRefused('Guest transfer receipt mismatch')
            record('sandbox_transfer',receipt)
            # Runtime control-plane recheck before asking the collector to execute anything.
            self._baseline(profile,provider.inspect(profile.vm,guest_check))
            capture=channel.capture(job,guest_check);guest_check()
            if not isinstance(capture,dict) or set(capture)!={'trace','artifacts'} or not isinstance(capture['artifacts'],list):
                raise SandboxRefused('Guest capture envelope invalid')
            summary=validate_trace(capture['trace'],job_id=job.id,target_sha256=job.target_sha256,guest_os=job.guest_os)
            if summary['collector']!=job.collector_id:raise SandboxRefused('Trace collector mismatch')
            if len(capture['artifacts'])>job.max_artifacts:raise SandboxRefused('Artifact count exceeds capture budget')
            references=[]
            for binary in capture['artifacts']:
                if not hasattr(binary,'read'):raise SandboxRefused('Artifact must be a bounded byte stream')
                ref=self.artifacts.put(binary,guest_check);references.append(ref)
                record('sandbox_artifact',{'job_id':job.id,'artifact':ref,'untrusted_guest_data':True})
            trace_ref=self.artifacts.put(io.BytesIO(json.dumps(capture['trace'],allow_nan=False).encode()),guest_check)
            result={'profile':profile.name,'job_id':job.id,'target_sha256':job.target_sha256,
                    'trace':trace_ref,'artifacts':references,'summary':summary,
                    'limitations':['Guest observations are untrusted; coverage is explicit, not inferred.',
                                   'No semantic reconstruction or equivalence claim.']}
            record('dynamic_observation',result)
        except Exception as exc:
            failure=exc
            record('sandbox_failure',{'profile':profile.name,'reason':str(exc)[:2000],'error_type':type(exc).__name__})
        finally:
            # A fresh bounded cleanup budget survives cancellation/analysis deadline.
            if mutating:
                control_uncertain=profile.vm in getattr(provider,'uncertain',set())
                cleanup_deadline=time.monotonic()+120
                def cleanup_check():
                    if time.monotonic()>=cleanup_deadline:raise TimeoutError('Sandbox cleanup deadline expired')
                try:
                    provider.stop(profile.vm,cleanup_check)
                    stopped=provider.inspect(profile.vm,cleanup_check)
                    if stopped['state']!='stopped':raise SandboxRefused('VM power-off not confirmed')
                    provider.restore(profile.vm,profile.snapshot,cleanup_check)
                    clean=provider.inspect(profile.vm,cleanup_check);self._baseline(profile,clean)
                    if clean['state']!='stopped':raise SandboxRefused('Clean baseline not stopped')
                    if control_uncertain:raise SandboxRefused('Earlier control-plane completion remains unknown')
                    quarantine.unlink()
                except Exception as exc:
                    cleanup_errors.append(str(exc)[:2000])
                    # Last attempt to power off; never run a sample again from this profile.
                    try:provider.stop(profile.vm,cleanup_check)
                    except Exception as stop_exc:cleanup_errors.append(str(stop_exc)[:1000])
                    try:
                        qfd=os.open(quarantine,os.O_WRONLY|os.O_TRUNC|os.O_NOFOLLOW,0o600)
                        with os.fdopen(qfd,'w') as f:
                            json.dump({'profile':profile.name,'errors':cleanup_errors},f);f.flush();os.fsync(f.fileno())
                    except OSError:
                        cleanup_errors.append('Could not update dirty lease; existing marker retained')
                finally:
                    record('sandbox_cleanup',{'profile':profile.name,'restored':not cleanup_errors,
                        'quarantined':bool(cleanup_errors),'errors':cleanup_errors})
            if owned:
                with self.lock:self.active=False
            os.close(fd)
        if cleanup_errors:raise SandboxRefused('Cleanup unverified; VM quarantined')
        if failure:raise failure
        if evidence_errors:raise SandboxRefused('Evidence persistence failed; no trusted sandbox result')
        return result
