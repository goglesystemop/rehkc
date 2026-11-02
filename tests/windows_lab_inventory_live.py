"""Opt-in REAL W1 SSH/Windows metadata, resume/TTL and separate refresh proof.

No native tool invocation. Test-private TTL/profile/request files only; no global
SSH configuration, remote files/services/VM/network changes. Failure is blocked,
never substituted with simulated metadata.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import time
import uuid
from unittest.mock import patch
sys.dont_write_bytecode=True
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_lab_registry import load_json,validate_profile,validate_request
from rea_lab_manager import LabManager
import rea_lab_ssh
from rea_lab_ssh import SSHObserver,ECHO,decode_output,validate_observation,InvalidObservation
from rea_orchestrator import EvidenceStore
from rea_run_coordinator import code_identity

def private_write(path,value):
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    with os.fdopen(fd,'w') as f:json.dump(value,f,indent=2,ensure_ascii=False)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--profile',type=Path,required=True);p.add_argument('--request',type=Path,required=True)
    p.add_argument('--work',type=Path,required=True);a=p.parse_args();a.work.mkdir(mode=0o700,parents=True,exist_ok=False)
    profile=validate_profile(load_json(a.profile,True));request=validate_request(load_json(a.request),profile)
    profile=copy.deepcopy(profile);profile['budgets']['ttl_seconds']=5
    private_write(a.work/'profile.json',profile);private_write(a.work/'request.json',request)
    observer=SSHObserver(profile);calls=[];real=observer.observe
    def observe(section,catalog,check):
        calls.append(section);return real(section,catalog,check)
    observer.observe=observe
    store=EvidenceStore(a.work/'inventory.sqlite');report=dict(schema='rea.windows-w1-live/1',classification='real_windows_metadata',runtime_code_identity=code_identity(),native_analysis_started=False)
    wire=[];native_process=rea_lab_ssh.bounded_process
    def capture(command,input_bytes,*args,**kwargs):
        result=native_process(command,input_bytes,*args,**kwargs)
        if command[0]=='ssh' and input_bytes:
            query=json.loads(input_bytes)
            name='wire-'+str(len(wire))+'-'+query['section']
            for suffix,data in [('stdout',result[1]),('stderr',result[2])]:
                fd=os.open(a.work/(name+'.'+suffix),os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
                with os.fdopen(fd,'wb') as f:f.write(data)
            wire.append(dict(query=query,stdout=result[1],name=name))
        return result
    recorder=patch('rea_lab_ssh.bounded_process',side_effect=capture);recorder.start()
    try:
        manager=LabManager(profile,request,observer);initial=manager.run(a.work/'inventory.sqlite',store)
        private_write(a.work/'initial.json',initial);report['initial']=initial
        if initial['workflow_status']!='completed':
            report.update(status='blocked',reason=initial['reason']);return 2
        snapshots=[e['payload'] for e in initial['evidence'] if e['kind']=='lab_inventory_snapshot']
        report['powershell_versions']=sorted({s['powershell_version'] for s in snapshots})
        report['tool_states']={i['id']:i['state'] for s in snapshots if s['section']=='tools' for i in s['data']['items']}
        report['unicode_echo_verified']=all(s['echo']==ECHO for s in snapshots)
        assert report['unicode_echo_verified']
        report['initial_remote_calls']=list(calls);before=len(calls)
        immediate=manager.run(a.work/'inventory.sqlite',store,initial['run_id']);private_write(a.work/'immediate-resume.json',immediate)
        assert calls==report['initial_remote_calls'] and immediate['evidence']==initial['evidence'] and immediate['tasks']==initial['tasks']
        expire=max(s['received_utc'] for s in snapshots)+profile['budgets']['ttl_seconds']+.05
        while time.time()<expire:time.sleep(min(.05,expire-time.time()))
        stale=manager.run(a.work/'inventory.sqlite',store,initial['run_id']);private_write(a.work/'stale-resume.json',stale)
        assert len(calls)==before and stale['evidence']==initial['evidence'] and stale['tasks']==initial['tasks']
        assert stale['current_assessment']['status']=='indeterminate' and all(not s['fresh'] for s in stale['current_assessment']['freshness'].values())
        fresh_request=copy.deepcopy(request);fresh_request['request_id']=uuid.uuid4().hex;private_write(a.work/'refresh-request.json',fresh_request)
        refresh=LabManager(profile,fresh_request,observer).run(a.work/'inventory.sqlite',store);private_write(a.work/'refresh.json',refresh)
        assert refresh['run_id']!=initial['run_id'] and len(calls)==before*2
        assert store.read(initial['run_id'],initial['request_sha256'])==initial['evidence']
        # Actual Windows stdout replayed through local parser; explicitly not a
        # claim of injecting malformed/BOM output in the remote PowerShell host.
        source=wire[0];text=source['stdout'].decode('utf-8-sig')
        for data in (b'\xef\xbb\xbf'+text.encode('utf-8'),text.encode('utf-16'),b'\xfe\xff'+text.encode('utf-16be')):
            validate_observation(decode_output(data),source['query'])
        for data in (source['stdout']+b'{}',b'broken'+source['stdout']):
            try:decode_output(data)
            except InvalidObservation:pass
            else:raise AssertionError('Malformed stdout accepted')
        report['recorded_windows_output_local_bom_and_malformed_replay']='passed; local parser only'
        # One bounded real deadline experiment using ONLY the same reviewed
        # metadata template and catalog. No remote sleep/script/kill is injected.
        short=copy.deepcopy(profile);short['budgets']['timeout_seconds']=1
        short['catalog']['services']=['sshd']+['rea_w1_absent_'+str(i) for i in range(63)]
        validate_profile(short)
        start=time.monotonic()
        try:
            SSHObserver(short).observe('services',short['catalog'])
            report['real_timeout_experiment']=dict(result='completed_before_deadline; timeout not reproduced')
        except TimeoutError:
            report['real_timeout_experiment']=dict(result='local SSH deadline enforced on real Windows metadata query',elapsed_seconds=time.monotonic()-start,remote_cancellation_confirmed=False)
        report.update(status='passed',same_run_id=initial['run_id'],refresh_run_id=refresh['run_id'],
            observations_repeated_on_resume=0,observation_calls_total=len(calls),old_evidence_preserved=True,
            stale_suitability_rejected=True,refresh_is_separate_request=True,all_tasks_single_attempt=all(t['attempts']==1 for t in initial['tasks'].values()),
            limitations=['BOM/malformed-output checks replay recorded Windows stdout locally; not remote native failure injections.',
                'Tools are metadata only; no W3 runtime probe, analysis, service installation, or native execution receipt.'])
        return 0
    except Exception as exc:report.update(status='blocked',reason=type(exc).__name__+': '+str(exc));return 2
    finally:
        recorder.stop()
        store.close();private_write(a.work/'report.json',report)
        print(json.dumps({k:report[k] for k in ('status','reason','same_run_id','refresh_run_id','powershell_versions','tool_states','observations_repeated_on_resume') if k in report},indent=2))

if __name__=='__main__':raise SystemExit(main())
