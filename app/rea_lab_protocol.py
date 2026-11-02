"""Authenticated bounded Lab RPC. Private Unix sockets, or verified HTTPS only.

Shared-secret request/reply authentication is NOT third-party signed attestation.
No redirects/proxies, arbitrary method names, scripts or ambient cloud credentials.
"""
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import stat
import time
from urllib.parse import urlsplit
from rea_operations import canonical
from rea_task_store import RecoveryRequired

MAX_MESSAGE=12*1024**2


def private_secret(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,'r') as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_nlink!=1 or info.st_mode&0o077:
            raise ValueError('Lab secret must be an owner-only regular file')
        key=stream.read(257).strip()
    if len(key)!=64 or any(c not in '0123456789abcdef' for c in key):raise ValueError('Expected 32-byte hexadecimal Lab secret')
    return bytes.fromhex(key)


def sign(key, value):return hmac.new(key,canonical(value).encode(),hashlib.sha256).hexdigest()


def decode(raw):
    from rea_mcp_http import decode_json
    if len(raw)>MAX_MESSAGE:raise ValueError('Lab message too large')
    return decode_json(raw)


class LabTransport:
    def __init__(self, endpoint, client_id, token_file, expected_worker_id, *, ca_file=None):
        self.endpoint,self.client_id,self.token_file=endpoint,client_id,Path(token_file)
        self.key=private_secret(self.token_file);self.expected_worker_id=expected_worker_id
        self.ca_file=ca_file
        if endpoint.startswith('unix:'):
            self.path=endpoint[5:];self.url=None
            if not Path(self.path).is_absolute():raise ValueError('Absolute Unix socket path required')
        else:
            self.url=urlsplit(endpoint);self.path=None
            if self.url.scheme!='https' or not self.url.hostname or self.url.username or self.url.password or self.url.query or self.url.fragment:
                raise ValueError('Remote Lab transport requires verified HTTPS')
            self.tls=ssl.create_default_context(cafile=ca_file);self.tls.minimum_version=ssl.TLSVersion.TLSv1_2

    def call(self, method, arguments, timeout=10):
        content=dict(protocol='rea.lab/1',client=self.client_id,nonce=secrets.token_hex(16),utc=time.time(),
                     method=method,arguments=arguments,worker_id=self.expected_worker_id)
        wire=canonical(dict(content=content,mac=sign(self.key,content))).encode()
        if len(wire)>MAX_MESSAGE:raise ValueError('Lab request too large')
        if self.path:
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as connection:
                connection.settimeout(timeout);connection.connect(self.path);connection.sendall(wire+b'\n')
                with connection.makefile('rb') as stream:raw=stream.readline(MAX_MESSAGE+1)
        else:
            connection=http.client.HTTPSConnection(self.url.hostname,self.url.port or 443,context=self.tls,timeout=timeout)
            try:
                connection.request('POST',self.url.path or '/rpc',wire,{'Content-Type':'application/json'})
                response=connection.getresponse()
                if response.status!=200:raise RecoveryRequired('Lab HTTPS status '+str(response.status))
                raw=response.read(MAX_MESSAGE+1)
            finally:connection.close()
        response=decode(raw);value=response['content']
        if not hmac.compare_digest(response.get('mac',''),sign(self.key,value)) or value.get('nonce')!=content['nonce'] or value.get('worker_id')!=self.expected_worker_id:
            raise RecoveryRequired('Lab response authentication/identity mismatch')
        if not value['ok']:raise RecoveryRequired('Lab rejected operation: '+value['error'])
        return value['result']
