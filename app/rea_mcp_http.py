"""Bounded Streamable HTTP MCP client. No shell, redirects, proxies or auto replay."""
import http.client
import ipaddress
import json
import math
import socket
import threading
import time
from urllib.parse import urlsplit


class McpError(RuntimeError):
    pass


class SessionExpired(McpError):
    pass


class McpToolError(McpError):
    """Final tool error response, distinct from an interrupted HTTP request."""


def decode_json(raw):
    def pairs(items):
        out = {}
        for key, value in items:
            if key in out:
                raise McpError('Duplicate JSON key')
            out[key] = value
        return out
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(McpError('Nonfinite JSON')))


class StreamableMcp:
    """Local tunnel by default; remote endpoints require explicit HTTPS opt-in."""
    def __init__(self, endpoint, *, allow_remote=False, timeout=45, max_bytes=2*1024**2):
        u = urlsplit(endpoint)
        try:
            local = ipaddress.ip_address(u.hostname).is_loopback
        except (ValueError, TypeError):
            local = u.hostname == 'localhost'
        if (u.scheme not in ('http', 'https') or not u.hostname or u.username or u.password
                or u.query or u.fragment or not u.path.startswith('/')
                or (not local and (not allow_remote or u.scheme != 'https'))):
            raise ValueError('Use an explicit loopback MCP endpoint, or opt in to verified remote HTTPS')
        if not math.isfinite(timeout) or not 0 < timeout <= 360 or not 1024 <= max_bytes <= 4*1024**2:
            raise ValueError('Invalid MCP transport budget')
        self.endpoint, self.host, self.path = endpoint, u.hostname, u.path
        self.port, self.tls = u.port or (443 if u.scheme == 'https' else 80), u.scheme == 'https'
        self.timeout, self.max_bytes = timeout, max_bytes
        self.session = None
        self.protocol = '2025-03-26'
        self.server = None
        self.generation = 0
        self.sequence = 0
        self.lock = threading.RLock()
        self.last_cancel_confirmed = None

    def _http(self, payload, check, timeout, *, verb='POST', expected=None):
        started = time.monotonic()
        cls = http.client.HTTPSConnection if self.tls else http.client.HTTPConnection
        connection = cls(self.host, self.port, timeout=min(3, timeout))
        done, failures, sockets = threading.Event(), [], []
        def monitor():
            while not done.wait(.025):
                try:
                    check()
                    if time.monotonic()-started >= timeout:
                        raise TimeoutError('IDA MCP HTTP operation deadline expired')
                except Exception as exc:
                    failures.append(exc)
                    sock = sockets[0] if sockets else connection.sock
                    if sock:
                        try: sock.shutdown(socket.SHUT_RDWR)
                        except OSError: pass
                    return
        check()
        watcher = threading.Thread(target=monitor, name='rea-ida-http-cancel', daemon=True)
        watcher.start()
        try:
            headers = {'Accept':'application/json, text/event-stream', 'Content-Type':'application/json',
                       'MCP-Protocol-Version':self.protocol}
            if self.session:
                headers['Mcp-Session-Id'] = self.session
            connection.connect()
            sockets.append(connection.sock)
            connection.sock.settimeout(max(.01, timeout-(time.monotonic()-started)))
            connection.request(verb, self.path, None if payload is None else json.dumps(payload, allow_nan=False).encode(), headers)
            response = connection.getresponse()
            if response.status == 404 and self.session:
                self.session = None
                self.server = None
                raise SessionExpired('IDA MCP session expired; request was not replayed')
            if verb == 'DELETE' and response.status in (200, 202, 204, 405):
                return None
            if expected is None and response.status in (200, 202, 204):
                return None
            if response.status != 200:
                raise McpError('IDA MCP HTTP status '+str(response.status))
            sid = response.getheader('Mcp-Session-Id')
            if sid is not None:
                if not 1 <= len(sid) <= 256 or any(not 33 <= ord(c) <= 126 for c in sid):
                    raise McpError('Invalid MCP session header')
                if self.session and sid != self.session:
                    raise McpError('Unexpected MCP session change')
                self.session = sid
            content_type = response.getheader('Content-Type', '').split(';')[0].strip()
            if content_type == 'application/json':
                raw = response.read(self.max_bytes+1)
                if failures: raise failures[0]
                check()
                if len(raw) > self.max_bytes:
                    raise McpError('MCP response exceeds byte budget')
                return self._response(decode_json(raw), expected)
            if content_type != 'text/event-stream':
                raise McpError('Unsupported MCP response content type')
            size, data = 0, []
            while True:
                check()
                line = response.readline(self.max_bytes-size+1)
                size += len(line)
                if size > self.max_bytes:
                    raise McpError('MCP SSE exceeds byte budget')
                if not line:
                    raise McpError('MCP stream ended before matching response')
                if failures: raise failures[0]
                line = line.decode('utf-8').rstrip('\r\n')
                if line.startswith('data:'):
                    data.append(line[5:].lstrip(' '))
                elif not line and data:
                    value = decode_json('\n'.join(data)); data = []
                    if isinstance(value, dict) and 'id' not in value and 'method' in value:
                        continue  # Notifications are untrusted; no server-initiated capabilities advertised.
                    return self._response(value, expected)
        except Exception as exc:
            if failures:
                raise failures[0] from exc
            raise
        finally:
            done.set(); connection.close(); watcher.join(timeout=1)

    @staticmethod
    def _response(value, expected):
        if (not isinstance(value, dict) or value.get('jsonrpc') != '2.0'
                or type(value.get('id')) is not int or value['id'] != expected
                or ('result' in value) == ('error' in value)):
            raise McpError('Malformed or mismatched MCP response')
        if 'error' in value:
            raise McpError('MCP JSON-RPC error '+str(value['error'].get('code') if isinstance(value['error'],dict) else 'unknown'))
        return value['result']

    def call(self, method, params=None, *, check=lambda:None, timeout=None):
        budget = self.timeout if timeout is None else min(self.timeout, timeout)
        if not math.isfinite(budget) or budget <= 0:
            raise ValueError('Invalid MCP call timeout')
        deadline = time.monotonic()+budget
        while not self.lock.acquire(timeout=.025):
            check()
            if time.monotonic() >= deadline:
                raise TimeoutError('IDA MCP client queue deadline expired')
        ident = None
        try:
            check()
            remaining = deadline-time.monotonic()
            if remaining <= 0: raise TimeoutError('IDA MCP call deadline expired')
            self.sequence += 1
            ident = self.sequence
            return self._http({'jsonrpc':'2.0','id':ident,'method':method,'params':params or {}},
                              check, remaining, expected=ident)
        except Exception:
            # Disconnect does not cancel a remote operation. Best effort explicit notification;
            # a successful notification is NOT proof that IDA finished cancellation.
            if ident is not None and method != 'initialize':
                try:
                    self._http({'jsonrpc':'2.0','method':'notifications/cancelled',
                                'params':{'requestId':ident,'reason':'client operation aborted'}},lambda:None,1)
                except Exception: pass
                self.last_cancel_confirmed = False
            raise
        finally:
            self.lock.release()

    def initialize(self, check=lambda:None):
        deadline = time.monotonic()+self.timeout
        while not self.lock.acquire(timeout=.025):
            check()
            if time.monotonic() >= deadline:raise TimeoutError('IDA MCP initialization queue deadline expired')
        try:
            if self.server is None:
                result = self.call('initialize', {'protocolVersion':self.protocol,'capabilities':{},
                    'clientInfo':{'name':'rehkc-ida-static','version':'1'}},check=check,
                    timeout=max(.001,deadline-time.monotonic()))
                if (not isinstance(result,dict) or result.get('protocolVersion') not in ('2025-03-26','2025-06-18','2025-11-25')
                        or not isinstance(result.get('serverInfo'),dict) or 'tools' not in result.get('capabilities',{})):
                    raise McpError('Incompatible MCP initialization')
                self.protocol = result['protocolVersion']
                self._http({'jsonrpc':'2.0','method':'notifications/initialized'},check,min(5,max(.001,deadline-time.monotonic())))
                self.server = result['serverInfo']
                self.generation += 1
            return self.server
        finally:self.lock.release()

    def tool(self, name, arguments, check=lambda:None):
        value = self.call('tools/call', {'name':name,'arguments':arguments}, check=check)
        if not isinstance(value,dict): raise McpError('Invalid MCP tool response')
        if value.get('isError'):
            texts = [c.get('text','') for c in value.get('content',[]) if isinstance(c,dict) and c.get('type')=='text']
            raise McpToolError('IDA MCP tool failed: '+name+'; untrusted remote error: '+'\n'.join(texts)[:2000])
        if isinstance(value.get('structuredContent'),dict):
            return value['structuredContent']
        texts = [c.get('text','') for c in value.get('content',[]) if isinstance(c,dict) and c.get('type')=='text']
        if len(texts) != 1:
            raise McpError('Expected one bounded MCP text result')
        try: return decode_json(texts[0])
        except (ValueError, McpError): return texts[0]

    def close(self):
        with self.lock:
            if self.session:
                try: self._http(None,lambda:None,min(2,self.timeout),verb='DELETE')
                finally: self.session = None; self.server = None
