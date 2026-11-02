"""Explicit simulated Windows metadata, not a live Windows/PowerShell test."""
import copy
from datetime import datetime,timezone
import hashlib
import time
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_lab_ssh import ECHO

def profile():
    return dict(schema='rea.lab-profile/1',lab_id='a'*32,machine_id='b'*32,
        transport=dict(mode='endpoint',host='192.0.2.20',port=22,user='operator',known_hosts_file='/not/a/real/known_hosts',host_key_sha256='SHA256:'+'A'*43,launcher='powershell.exe'),
        catalog=dict(roots=['C:\\Tools'],tools=[dict(id='known',paths=['C:\\Tools\\Örnek Araç.exe'])],services=['sshd'],processes=['known']),
        authority=dict(principal='operator',operations=['lab.host.inspect','lab.tools.discover','lab.services.inspect','lab.processes.inspect','lab.requirements.evaluate'],privileges=['user']),
        budgets=dict(timeout_seconds=30,ttl_seconds=300,attempts=2,stdout_bytes=2097152,stderr_bytes=65536,hash_file_bytes=67108864,hash_total_bytes=268435456),
        isolation_class='research_lab',disposable=False,unknown_executable_execution=False)

def request():return dict(schema='rea.lab-request/1',request_id='c'*32,lab_id='a'*32,requested_sections=['host','tools','services','processes'],requirements={'os':'Windows','tools':['known']})

def value(query):
    section=query['section'];data={}
    if section=='host':data=dict(os='Windows',caption='Windows 10',version='10.0',build='19045',architecture='AMD64',cpu_count=4,ram_bytes=8*1024**3,
        free_disk_bytes=20*1024**3,disk_scope='C:',account='fixture',gpu=[],elevated=False)
    if section=='tools':data=dict(items=[dict(id=t['id'],state='metadata_observed',candidates=[dict(path=p,state='metadata_observed',reason='',size_bytes=10,version='1.0',sha256='d'*64,hash_state='metadata_observed') for p in t['paths']]) for t in query['catalog']['tools']],runtime_verified=False,search_scope='approved_literal_candidates_only')
    if section=='services':data=dict(items=[dict(id=i,state='metadata_observed',status='Running',start_type='Auto',account='fixture') for i in query['catalog']['services']])
    if section=='processes':data=dict(items=[dict(id=i,state='unavailable',processes=[]) for i in query['catalog']['processes']])
    return dict(schema='rea.lab-observation/1',section=section,nonce=query['nonce'],echo=query['echo'],observed_utc=datetime.now(timezone.utc).isoformat(),
        powershell_version='5.1.fixture',powershell_edition='Desktop',data=data,coverage=dict(complete=True,truncated=False,errors=[]))

class Observer:
    template_sha256='f'*64
    def __init__(self):self.calls=[];self.fail=None
    def observe(self,section,catalog,check):
        check();self.calls.append(section)
        if self.fail:raise self.fail
        q=dict(section=section,catalog=catalog,nonce='test',echo=ECHO);v=value(q)
        return dict(schema='rea.lab-inventory/1',section=section,data=v['data'],coverage=v['coverage'],observed_utc=v['observed_utc'],
            received_utc=time.time(),elapsed_seconds=.01,powershell_version=v['powershell_version'],powershell_edition='Desktop',source={'transport':'SIMULATED'},runtime_verified=False)
