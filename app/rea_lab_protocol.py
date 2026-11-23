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
from rea_lab_platform import get_platform

MAX_MESSAGE=12*1024**2


def private_secret(path):
    return get_platform().secrets.hmac_key(path)


def sign(key, value):return hmac.new(key,canonical(value).encode(),hashlib.sha256).hexdigest()


def decode(raw):
    from rea_mcp_http import decode_json
    if len(raw)>MAX_MESSAGE:raise ValueError('Lab message too large')
    return decode_json(raw)


import re


_PEM_CERT_BLOCK_RE = re.compile(r'-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----')
_HEX64 = re.compile(r'^[a-f0-9]{64}$')


def _verify_ca_cert_pin(ca_file, expected_ca_cert_sha256: str):
    if not ca_file:
        raise ValueError('expected_ca_cert_sha256 requires explicit ca_file')
    pin = str(expected_ca_cert_sha256).strip().lower()
    if not _HEX64.fullmatch(pin):
        raise ValueError('expected_ca_cert_sha256 must be 64-hex SHA-256')
    pem_text = Path(ca_file).read_text(encoding='ascii')
    blocks = _PEM_CERT_BLOCK_RE.findall(pem_text)
    if not blocks:
        raise ValueError('No PEM certificates found in ca_file')
    for blk in blocks:
        der = ssl.PEM_cert_to_DER_cert(blk)
        if hmac.compare_digest(hashlib.sha256(der).hexdigest(), pin):
            return
    raise ValueError('Lab CA certificate SHA-256 pin mismatch')


class LabTransport:
    def __init__(self, endpoint, client_id, token_file, expected_worker_id, *, ca_file=None, expected_server_sid=None,
                 expected_ca_cert_sha256=None, expected_server_cert_sha256=None, min_tls_version=None):
        self.endpoint,self.client_id,self.token_file=endpoint,client_id,Path(token_file)
        self.key=private_secret(self.token_file);self.expected_worker_id=expected_worker_id
        self.ca_file=ca_file
        self.expected_server_sid=expected_server_sid
        self.expected_ca_cert_sha256=None
        self.expected_server_cert_sha256=None
        self.min_tls_version=min_tls_version
        if expected_server_sid is not None and not endpoint.startswith('pipe:'):raise ValueError('Service SID pin requires a local named pipe')
        if endpoint.startswith('pipe:'):
            self.path=endpoint;self.url=None
            get_platform().require('local_ipc')
        elif endpoint.startswith('unix:'):
            self.path=endpoint[5:];self.url=None
            if not Path(self.path).is_absolute():raise ValueError('Absolute Unix socket path required')
        else:
            self.url=urlsplit(endpoint);self.path=None
            if self.url.scheme!='https' or not self.url.hostname or self.url.username or self.url.password or self.url.query or self.url.fragment:
                raise ValueError('Remote Lab transport requires verified HTTPS')
            if expected_ca_cert_sha256 is not None:
                _verify_ca_cert_pin(ca_file, expected_ca_cert_sha256)
                self.expected_ca_cert_sha256=str(expected_ca_cert_sha256).strip().lower()
            if expected_server_cert_sha256 is not None:
                spin=str(expected_server_cert_sha256).strip().lower()
                if not _HEX64.fullmatch(spin):
                    raise ValueError('expected_server_cert_sha256 must be 64-hex SHA-256')
                self.expected_server_cert_sha256=spin
            self.tls=ssl.create_default_context(cafile=ca_file)
            if min_tls_version is None or min_tls_version == 'TLSv1.2':
                self.tls.minimum_version=ssl.TLSVersion.TLSv1_2
            elif min_tls_version == 'TLSv1.3':
                self.tls.minimum_version=ssl.TLSVersion.TLSv1_3
            else:
                raise ValueError('min_tls_version must be TLSv1.2 or TLSv1.3')

    def call(self, method, arguments, timeout=10):
        content=dict(protocol='rea.lab/1',client=self.client_id,nonce=secrets.token_hex(16),utc=time.time(),
                     method=method,arguments=arguments,worker_id=self.expected_worker_id)
        wire=canonical(dict(content=content,mac=sign(self.key,content))).encode()
        if len(wire)>MAX_MESSAGE:raise ValueError('Lab request too large')
        if self.path:
            pin={'expected_server_sid':self.expected_server_sid} if self.expected_server_sid is not None else {}
            raw=get_platform().channel.request(self.endpoint,wire,timeout,MAX_MESSAGE,**pin)
        else:
            connection=http.client.HTTPSConnection(self.url.hostname,self.url.port or 443,context=self.tls,timeout=timeout)
            try:
                connection.connect()
                if self.expected_server_cert_sha256 is not None:
                    der=connection.sock.getpeercert(binary_form=True)
                    if not der or not hmac.compare_digest(hashlib.sha256(der).hexdigest(), self.expected_server_cert_sha256):
                        raise RecoveryRequired('Lab HTTPS server certificate SHA-256 pin mismatch')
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
