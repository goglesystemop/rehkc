"""W1 fixed metadata observer over existing SSH; never a command execution API."""
import base64
from datetime import datetime
import hashlib
import gzip
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import tempfile
import time
from rea_operations import canonical
from rea_lab_platform import get_platform
from rea_mcp_http import decode_json
from rea_lab_registry import STATES,SECTIONS,windows_path

TEMPLATE=Path(__file__).parent/'lab_templates/windows_inventory_v1.ps1'
SESSION_TEMPLATE=Path(__file__).parent/'lab_templates/windows_session_v1.ps1'
ECHO='Türkçe: ıİşŞğĞçÇöÖüÜ; C:\\Program Files\\Örnek Araç'

class AccessBlocked(ConnectionError):pass
class InvalidObservation(ValueError):pass

def bounded_process(command,input_bytes,stdout_limit,stderr_limit,timeout,check=lambda:None):
    """Only owned local SSH/keygen subprocesses; killing SSH does not attest remote exit."""
    with tempfile.TemporaryFile() as inp,tempfile.TemporaryFile() as out,tempfile.TemporaryFile() as err:
        inp.write(input_bytes);inp.seek(0)
        process=get_platform().processes.spawn(command,stdin=inp,stdout=out,stderr=err)
        start=time.monotonic()
        try:
            while True:
                check()
                if os.fstat(out.fileno()).st_size>stdout_limit or os.fstat(err.fileno()).st_size>stderr_limit:raise InvalidObservation('SSH output budget exceeded')
                if process.poll() is not None:break
                if time.monotonic()-start>timeout:raise TimeoutError('W1 SSH deadline; remote cancellation unconfirmed')
                time.sleep(.01)
            out.seek(0);err.seek(0)
            return process.returncode,out.read(stdout_limit+1),err.read(stderr_limit+1)
        finally:
            if process.poll() is None:
                get_platform().processes.signal_group(process.pid,force=True)
            process.wait()

def decode_output(raw):
    try:
        if raw.startswith((b'\xff\xfe',b'\xfe\xff')):text=raw.decode('utf-16')
        else:text=raw.decode('utf-8-sig')
        return decode_json(text)
    except Exception as exc:raise InvalidObservation('Invalid bounded JSON/encoding response') from exc

def encoded_template(source,section):
    """Only compile the shipped, pinned section; no stdin/model content is code.

    Windows OpenSSH's cmd shell has a shorter command-line limit than Python's
    argv. A fixed in-memory gzip loader keeps EncodedCommand below that limit.
    ScriptBlock receives ONLY a compressed literal from our reviewed file.
    """
    if section not in SECTIONS:raise ValueError('Unregistered metadata section')
    start=source.index("if ($request.section -eq '"+section+"')")
    end=source.index("if ($request.section -eq '"+SECTIONS[SECTIONS.index(section)+1]+"')") if section!='processes' else source.index('$response=@{')
    helper=source[source.index('function Safe-Item'):source.index("if ($request.section -eq 'host')")] if section=='tools' else ''
    fixed=source[:source.index('function Safe-Item')]+helper+source[start:end]+source[source.index('$response=@{'):]
    zipped=base64.b64encode(gzip.compress(fixed.encode('utf-8'),mtime=0)).decode()
    loader=("$b=[Convert]::FromBase64String('"+zipped+"');$m=New-Object IO.MemoryStream(,$b);"
        "$g=New-Object IO.Compression.GzipStream($m,([IO.Compression.CompressionMode]::Decompress));"
        "$r=New-Object IO.StreamReader($g,([Text.Encoding]::UTF8));& ([ScriptBlock]::Create($r.ReadToEnd()))")
    encoded=base64.b64encode(loader.encode('utf-16le')).decode()
    if len(encoded)>7600:raise ValueError('Fixed observer command-line budget exceeded')
    return encoded

def _nullable(value,kind):return value is None or (type(value) is kind and (kind is not str or len(value)<=1024))

def validate_observation(value,query):
    keys={'schema','section','nonce','echo','observed_utc','powershell_version','powershell_edition','data','coverage'}
    if not isinstance(value,dict) or set(value)!=keys or value['schema']!='rea.lab-observation/1' or any(value[k]!=query[k] for k in ('section','nonce','echo')):
        raise InvalidObservation('Observation schema/identity/Unicode roundtrip mismatch')
    for k in ('powershell_version','powershell_edition','observed_utc'):
        if not isinstance(value[k],str) or not 1<=len(value[k])<=64:raise InvalidObservation('Invalid observer runtime/time metadata')
    try:
        date=datetime.fromisoformat(value['observed_utc'].replace('Z','+00:00'))
        if date.tzinfo is None:raise ValueError()
    except ValueError:raise InvalidObservation('Invalid observation timestamp')
    coverage=value['coverage']
    if (not isinstance(coverage,dict) or set(coverage)!={'complete','truncated','errors'} or type(coverage['complete']) is not bool
        or type(coverage['truncated']) is not bool or not isinstance(coverage['errors'],list) or len(coverage['errors'])>64
        or any(not isinstance(e,str) or len(e)>1024 for e in coverage['errors'])):raise InvalidObservation('Invalid coverage')
    if not coverage['complete']:raise AccessBlocked('Remote metadata observation incomplete')
    data=value['data'];section=query['section']
    if not isinstance(data,dict):raise InvalidObservation('Invalid data object')
    if section=='host':
        textfields={'os','caption','version','build','architecture','disk_scope','account'};ints={'cpu_count','ram_bytes','free_disk_bytes'}
        if set(data)!=textfields|ints|{'gpu','elevated'}:raise InvalidObservation('Invalid host fields')
        if any(not _nullable(data[k],str) for k in textfields) or any(not _nullable(data[k],int) or (data[k] is not None and not 0<=data[k]<=2**63) for k in ints):raise InvalidObservation('Invalid host metadata types')
        if type(data['elevated']) is not bool or not isinstance(data['gpu'],list) or len(data['gpu'])>8:raise InvalidObservation('Invalid host coverage')
        for gpu in data['gpu']:
            if not isinstance(gpu,dict) or set(gpu)!={'name','reported_ram_bytes'} or not _nullable(gpu['name'],str) or not _nullable(gpu['reported_ram_bytes'],int):raise InvalidObservation('Invalid GPU metadata')
        return value
    expected={x['id']:x for x in query['catalog']['tools']} if section=='tools' else {x:None for x in query['catalog'][section]}
    if set(data)!=({'items','search_scope','runtime_verified'} if section=='tools' else {'items'}):raise InvalidObservation('Unexpected section fields')
    if section=='tools' and (data['runtime_verified'] is not False or data['search_scope']!='approved_literal_candidates_only'):raise InvalidObservation('W1 must remain metadata only')
    items=data['items']
    if not isinstance(items,list) or len(items)!=len(expected) or any(not isinstance(x,dict) for x in items) or {x.get('id') for x in items}!=set(expected):raise InvalidObservation('Missing/foreign/duplicate inventory ID')
    process_count=0
    for item in items:
        if item.get('state') not in STATES:raise InvalidObservation('Only W1 metadata states are allowed')
        if section=='tools':
            if set(item)!={'id','state','candidates'} or not isinstance(item['candidates'],list):raise InvalidObservation('Invalid tool fields')
            allowed={windows_path(p) for p in expected[item['id']]['paths']};seen=set()
            for c in item['candidates']:
                if not isinstance(c,dict) or set(c)!={'path','state','reason','size_bytes','version','sha256','hash_state'}:raise InvalidObservation('Invalid candidate')
                path=windows_path(c['path'])
                if path not in allowed or path in seen or c['state'] not in STATES or c['hash_state'] not in ('unknown','metadata_observed'):raise InvalidObservation('Foreign candidate/state')
                seen.add(path)
                if not _nullable(c['reason'],str) or not _nullable(c['version'],str) or not _nullable(c['size_bytes'],int) or (c['size_bytes'] is not None and c['size_bytes']<0):raise InvalidObservation('Invalid candidate metadata')
                if c['sha256'] is not None and (not isinstance(c['sha256'],str) or not re.fullmatch('[a-f0-9]{64}',c['sha256'])):raise InvalidObservation('Invalid candidate hash')
                if (c['hash_state']=='metadata_observed')!=(c['sha256'] is not None):raise InvalidObservation('Contradictory hash coverage')
            if seen!=allowed:raise InvalidObservation('Incomplete candidate coverage')
            states=[c['state'] for c in item['candidates']]
            derived='metadata_observed' if 'metadata_observed' in states else 'blocked' if 'blocked' in states else 'unavailable' if all(s=='unavailable' for s in states) else 'unknown'
            if item['state']!=derived:raise InvalidObservation('Tool state not grounded in candidates')
        elif section=='services':
            if set(item)!={'id','state','status','start_type','account'} or any(not _nullable(item[k],str) for k in ('status','start_type','account')):raise InvalidObservation('Invalid service metadata')
        else:
            if set(item)!={'id','state','processes'} or not isinstance(item['processes'],list):raise InvalidObservation('Invalid process metadata')
            process_count+=len(item['processes'])
            if process_count>256:raise InvalidObservation('Process row budget')
            for row in item['processes']:
                if not isinstance(row,dict) or set(row)!={'pid','name','session_id','started_utc','image_path'} or any(type(row[k]) is not int or row[k]<0 for k in ('pid','session_id')) or any(not _nullable(row[k],str) for k in ('name','started_utc','image_path')):raise InvalidObservation('Invalid process fields')
    return value

def encode_fixed_template(source):
    """Compile a complete reviewed literal PowerShell template into a bounded EncodedCommand."""
    zipped=base64.b64encode(gzip.compress(source.encode('utf-8'),mtime=0)).decode()
    loader=("$b=[Convert]::FromBase64String('"+zipped+"');$m=New-Object IO.MemoryStream(,$b);"
        "$g=New-Object IO.Compression.GzipStream($m,([IO.Compression.CompressionMode]::Decompress));"
        "$r=New-Object IO.StreamReader($g,([Text.Encoding]::UTF8));& ([ScriptBlock]::Create($r.ReadToEnd()))")
    encoded=base64.b64encode(loader.encode('utf-16le')).decode()
    if len(encoded)>7600:raise ValueError('Fixed observer command-line budget exceeded')
    return encoded


def validate_session_observation(value,query):
    """Validate structured locale-independent Windows interactive session observation."""
    keys={'schema','nonce','echo','observed_utc','powershell_version','powershell_edition','data','coverage'}
    if (not isinstance(value,dict) or set(value)!=keys
            or value['schema']!='rea.lab-session-observation/1'
            or any(value[k]!=query[k] for k in ('nonce','echo'))):
        raise InvalidObservation('Session observation schema/identity mismatch')
    for k in ('powershell_version','powershell_edition','observed_utc'):
        if not isinstance(value[k],str) or not 1<=len(value[k])<=64:
            raise InvalidObservation('Invalid session observer runtime/time metadata')
    try:
        date=datetime.fromisoformat(value['observed_utc'].replace('Z','+00:00'))
        if date.tzinfo is None:raise ValueError()
    except ValueError:raise InvalidObservation('Invalid session observation timestamp')
    coverage=value['coverage']
    if (not isinstance(coverage,dict) or set(coverage)!={'complete','truncated','errors'}
            or type(coverage['complete']) is not bool or type(coverage['truncated']) is not bool
            or not isinstance(coverage['errors'],list) or len(coverage['errors'])>16
            or any(not isinstance(e,str) or len(e)>256 for e in coverage['errors'])):
        raise InvalidObservation('Invalid session coverage')
    data=value['data']
    if (not isinstance(data,dict)
            or set(data)!={'console_user','console_observed','interactive_session_ids','explorer_observed'}
            or not _nullable(data['console_user'],str)
            or type(data['console_observed']) is not bool or type(data['explorer_observed']) is not bool
            or not isinstance(data['interactive_session_ids'],list) or len(data['interactive_session_ids'])>32
            or any(type(sid) is not int or sid<=0 for sid in data['interactive_session_ids'])):
        raise InvalidObservation('Invalid session data fields')
    if (isinstance(data['console_user'],str) and data['console_user'].strip()) or data['interactive_session_ids']:
        state='active'
    elif coverage['complete'] and data['console_observed'] and data['explorer_observed']:
        state='closed'
    else:
        state='unknown'
    return dict(value,session_state=state)


class SSHObserver:
    def __init__(self,profile):
        self.profile=profile;self.template=TEMPLATE.read_text(encoding='utf-8');self.template_sha256=hashlib.sha256(self.template.encode()).hexdigest()
        self.session_template=SESSION_TEMPLATE.read_text(encoding='utf-8')
        self.session_template_sha256=hashlib.sha256(self.session_template.encode()).hexdigest()
    def _pin(self,check):
        t=self.profile['transport']
        # Find the enrolled public key without reading any private-key material.
        keyfile=Path(t['known_hosts_file'])
        if not keyfile.is_file():raise AccessBlocked('Known-hosts reference unavailable')
        if t['mode']=='alias':
            rc,raw,_=bounded_process(['ssh','-G',t['ssh_alias']],b'',65536,65536,5,check)
            if rc:raise AccessBlocked('Existing SSH alias unavailable')
            resolved=dict(line.split(' ',1) for line in raw.decode().splitlines() if ' ' in line)
            host=resolved.get('hostkeyalias') or resolved['hostname'];port=int(resolved['port'])
        else:host=t['host'];port=t['port']
        lookup=host if port==22 else '['+host+']:'+str(port)
        rc,raw,_=bounded_process(['ssh-keygen','-F',lookup,'-f',str(keyfile)],b'',65536,65536,5,check)
        if rc:raise AccessBlocked('Pinned host key absent from existing known-hosts')
        for line in raw.decode().splitlines():
            if not line or line.startswith('#'):continue
            fields=line.split()
            if len(fields)!=3:continue
            try:sha='SHA256:'+base64.b64encode(hashlib.sha256(base64.b64decode(fields[2],validate=True)).digest()).decode().rstrip('=')
            except ValueError:continue
            if sha==t['host_key_sha256']:return fields[1:]
        raise AccessBlocked('Host-key pin mismatch')
    def observe(self,section,catalog,check=lambda:None):
        t=self.profile['transport'];b=self.profile['budgets'];keytype,key=self._pin(check)
        query=dict(schema='rea.lab-query/1',section=section,nonce=secrets.token_hex(16),echo=ECHO,catalog=catalog,budgets=b)
        raw_input=canonical(query).encode('utf-8')
        if len(raw_input)>65536:raise InvalidObservation('Query input budget exceeded')
        encoded=encoded_template(self.template,section)
        algorithm='rsa-sha2-512,rsa-sha2-256' if keytype=='ssh-rsa' else keytype
        if keytype not in ('ssh-ed25519','ssh-rsa','ecdsa-sha2-nistp256','ecdsa-sha2-nistp384','ecdsa-sha2-nistp521'):raise AccessBlocked('Unsupported enrolled host key algorithm')
        with tempfile.TemporaryDirectory(prefix='rea-w1-ssh-') as directory:
            known=Path(directory)/'known_hosts';fd=get_platform().storage.open_file(known,os.O_WRONLY|os.O_CREAT|os.O_EXCL)
            with os.fdopen(fd,'w') as f:f.write('rea-w1-pin '+keytype+' '+key+'\n')
            command=['ssh']+(['-F','/dev/null'] if t['mode']=='endpoint' else [])+['-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
                '-o','UserKnownHostsFile='+str(known),'-o','GlobalKnownHostsFile=/dev/null','-o','HostKeyAlias=rea-w1-pin','-o','CheckHostIP=no',
                '-o','UpdateHostKeys=no','-o','ClearAllForwardings=yes','-o','ForwardAgent=no','-o','ForwardX11=no',
                '-o','PermitLocalCommand=no','-o','RemoteCommand=none','-o','SessionType=default','-o','ConnectTimeout=5','-o','HostKeyAlgorithms='+algorithm]
            if 'identity_file' in t:command+=['-i',t['identity_file'],'-o','IdentitiesOnly=yes']
            if t['mode']=='endpoint':command+=['-p',str(t['port']),'-l',t['user'],t['host']]
            else:command+=[t['ssh_alias']]
            command+=[t['launcher']+' -NoLogo -NoProfile -NonInteractive -EncodedCommand '+encoded]
            start=time.monotonic();rc,out,err=bounded_process(command,raw_input,b['stdout_bytes'],b['stderr_bytes'],b['timeout_seconds'],check)
        if rc:
            reason='authentication denied' if b'Permission denied' in err else 'host-key verification failed' if b'Host key verification failed' in err else 'SSH observer failed'
            raise AccessBlocked(reason+' (exit '+str(rc)+'); no remote cancellation claim')
        value=validate_observation(decode_output(out),query)
        return dict(schema='rea.lab-inventory/1',section=section,data=value['data'],coverage=value['coverage'],
            observed_utc=value['observed_utc'],received_utc=time.time(),elapsed_seconds=time.monotonic()-start,
            powershell_version=value['powershell_version'],powershell_edition=value['powershell_edition'],
            echo=value['echo'],source=dict(transport='existing_ssh_fixed_template',host_key_sha256=t['host_key_sha256'],
                template_sha256=self.template_sha256,stdout_sha256=hashlib.sha256(out).hexdigest(),stderr_sha256=hashlib.sha256(err).hexdigest(),
                parser_version='rea.lab-observation/1',remote_cancellation_confirmed=False),runtime_verified=False)

    def observe_session(self,check=lambda:None):
        """Observe interactive Windows user session state via the fixed reviewed template."""
        t=self.profile['transport'];b=self.profile['budgets'];keytype,key=self._pin(check)
        query=dict(schema='rea.lab-session-query/1',nonce=secrets.token_hex(16),echo=ECHO)
        raw_input=canonical(query).encode('utf-8')
        encoded=encode_fixed_template(self.session_template)
        algorithm='rsa-sha2-512,rsa-sha2-256' if keytype=='ssh-rsa' else keytype
        if keytype not in ('ssh-ed25519','ssh-rsa','ecdsa-sha2-nistp256','ecdsa-sha2-nistp384','ecdsa-sha2-nistp521'):
            raise AccessBlocked('Unsupported enrolled host key algorithm')
        with tempfile.TemporaryDirectory(prefix='rea-w1-session-') as directory:
            known=Path(directory)/'known_hosts';fd=get_platform().storage.open_file(known,os.O_WRONLY|os.O_CREAT|os.O_EXCL)
            with os.fdopen(fd,'w') as f:f.write('rea-w1-pin '+keytype+' '+key+'\n')
            command=['ssh']+(['-F','/dev/null'] if t['mode']=='endpoint' else [])+['-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
                '-o','UserKnownHostsFile='+str(known),'-o','GlobalKnownHostsFile=/dev/null','-o','HostKeyAlias=rea-w1-pin','-o','CheckHostIP=no',
                '-o','UpdateHostKeys=no','-o','ClearAllForwardings=yes','-o','ForwardAgent=no','-o','ForwardX11=no',
                '-o','PermitLocalCommand=no','-o','RemoteCommand=none','-o','SessionType=default','-o','ConnectTimeout=5','-o','HostKeyAlgorithms='+algorithm]
            if 'identity_file' in t:command+=['-i',t['identity_file'],'-o','IdentitiesOnly=yes']
            if t['mode']=='endpoint':command+=['-p',str(t['port']),'-l',t['user'],t['host']]
            else:command+=[t['ssh_alias']]
            command+=[t['launcher']+' -NoLogo -NoProfile -NonInteractive -EncodedCommand '+encoded]
            start=time.monotonic();rc,out,err=bounded_process(command,raw_input,min(65536,b['stdout_bytes']),b['stderr_bytes'],min(10,b['timeout_seconds']),check)
        if rc:
            reason='authentication denied' if b'Permission denied' in err else 'host-key verification failed' if b'Host key verification failed' in err else 'SSH session observer failed'
            raise AccessBlocked(reason+' (exit '+str(rc)+'); no remote cancellation claim')
        value=validate_session_observation(decode_output(out),query)
        return dict(schema='rea.lab-session-observation/1',session_state=value['session_state'],data=value['data'],
            coverage=value['coverage'],observed_utc=value['observed_utc'],received_utc=time.time(),
            elapsed_seconds=time.monotonic()-start,powershell_version=value['powershell_version'],
            powershell_edition=value['powershell_edition'],echo=value['echo'],
            source=dict(transport='existing_ssh_fixed_template',host_key_sha256=t['host_key_sha256'],
                template_sha256=self.session_template_sha256,stdout_sha256=hashlib.sha256(out).hexdigest(),
                stderr_sha256=hashlib.sha256(err).hexdigest(),parser_version='rea.lab-session-observation/1',
                remote_cancellation_confirmed=False))
