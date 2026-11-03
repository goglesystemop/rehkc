"""Fixed Windows-side enrolled client; HMAC secrets stay in the private profile."""
import hashlib,json
from pathlib import Path
from rea_lab_relay_policy import validate_call
from rea_lab_protocol import LabTransport
from rea_lab_windows_security import read_verified

def relay_request(root,manifest,request):
    owner=manifest['installer_sid'];readers=[v['sid'] for v in manifest['roles'].values()]
    if manifest.get('analysis_profile')=='service-broker-test-v1':readers.append(manifest['fixture_sid'])
    raw=read_verified(root/'manifest.json',owner,readers,max_bytes=1024*1024)
    if hashlib.sha256(raw).hexdigest()!=request['manifest_sha256']:raise ValueError('Relay installation manifest changed')
    raw=read_verified(root/'client/client.json',owner,max_bytes=65536)
    if hashlib.sha256(raw).hexdigest()!=request['client_profile_sha256']:raise ValueError('Client enrollment changed')
    profile=json.loads(raw)
    if profile['expected_server_sid']!=manifest['roles']['control']['sid']:raise ValueError('Enrolled Control SID mismatch')
    call=request['request'];validate_call(call['method'],call['arguments'])
    transport=LabTransport(**profile)
    try:
        value=transport.call(call['method'],call['arguments'],timeout=5)
        return dict(schema='rea.lab-relay-result/1',ok=True,result=value,
            route=dict(installation_manifest_sha256=request['manifest_sha256'],worker_id=profile['expected_worker_id'],
                control_sid=profile['expected_server_sid'],relay_source_sha256=request['relay_sha256'],
                authentication='pinned SSH -> role-private HMAC/nonce/fence -> pinned local Control pipe'))
    except Exception as exc:
        return dict(schema='rea.lab-relay-result/1',ok=False,error=type(exc).__name__+': '+str(exc)[:2000])
