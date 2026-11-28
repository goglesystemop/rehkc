"""Official Hex-Rays MCP adapter. Only reviewed read operations reach execute_python."""
from contextlib import contextmanager
import hashlib
import json
import ntpath
import os
from pathlib import Path
import re
import stat
import time

from rea_mcp_http import StreamableMcp, McpError, McpToolError
from rea_lab_platform import get_platform

IDA_OPERATIONS = ('ida_functions', 'ida_disassemble', 'ida_pseudocode', 'ida_xrefs')
PROCEDURE = r'(?:0x[0-9a-fA-F]{1,16}|[A-Za-z_?$@.][A-Za-z0-9_?$@.:]{0,255})'
REFERENCE = 'Database.sha256 Database.path Functions.get_all Functions.get_name Functions.get_at Functions.get_disassembly Functions.get_pseudocode Xrefs.to_ea Xrefs.from_ea'


def validate_ida_action(action):
    if not isinstance(action,dict) or set(action) != {'operation','procedure'} or action['operation'] not in IDA_OPERATIONS:
        raise ValueError('IDA action is not allowlisted')
    procedure = action['procedure']
    if not isinstance(procedure,str) or (procedure != '' if action['operation']=='ida_functions' else not re.fullmatch(PROCEDURE,procedure)):
        raise ValueError('Expected discovery or one exact IDA symbol/address')


def analysis_code(operation, procedure, digest):
    """Literal data interpolation only; never accept model Python or API names."""
    validate_ida_action({'operation':operation,'procedure':procedure})
    if not re.fullmatch('[a-f0-9]{64}',digest): raise ValueError('Expected SHA256')
    # Each query independently pins input identity. func_t is obtained and consumed in
    # one execution; no remote pointer retained between calls.
    prefix = ("def run(db):\n"
              f"    if db.sha256 != {digest!r}: raise ValueError('IDA target SHA256 mismatch')\n"
              "    identity = {'sha256': db.sha256, 'path': str(db.path)}\n")
    if operation == 'ida_functions':
        return prefix + """    rows = []
    truncated = False
    for i, func in enumerate(db.functions.get_all()):
        if i >= 1000:
            truncated = True
            break
        rows.append({'address':hex(func.start_ea), 'end':hex(func.end_ea), 'name':str(db.functions.get_name(func))[:256]})
    return {'identity':identity, 'functions':rows, 'returned':len(rows), 'truncated':truncated}
"""
    lookup = (f"    procedure = {procedure!r}\n"
              "    if procedure.startswith('0x'):\n"
              "        func = db.functions.get_at(int(procedure,16))\n"
              "    else:\n"
              "        matches = []\n"
              "        for i, candidate in enumerate(db.functions.get_all()):\n"
              "            if i >= 100000: raise ValueError('Symbol scan budget exceeded')\n"
              "            if db.functions.get_name(candidate) == procedure: matches.append(candidate)\n"
              "        if len(matches) != 1: raise ValueError('Expected one exact function')\n"
              "        func = matches[0]\n"
              "    if func is None: raise ValueError('Function not found')\n"
              "    address = hex(func.start_ea)\n"
              "    name = str(db.functions.get_name(func))[:256]\n")
    if operation in ('ida_disassemble','ida_pseudocode'):
        expr = "'\\n'.join(db.functions.get_disassembly(func))" if operation=='ida_disassemble' else 'str(db.functions.get_pseudocode(func))'
        body = f"    text = {expr}\n    return {{'identity':identity,'address':address,'name':name,'text':text[:32768],'truncated':len(text)>32768}}\n"
    else:
        body = """    incoming, outgoing = [], []
    truncated = False
    for direction, iterator in ((incoming,db.xrefs.to_ea(func.start_ea)),(outgoing,db.xrefs.from_ea(func.start_ea))):
        for i, xref in enumerate(iterator):
            if i >= 256:
                truncated = True
                break
            direction.append({'from':hex(xref.from_ea),'to':hex(xref.to_ea),'type':str(xref.type.name)[:64]})
    return {'identity':identity,'address':address,'name':name,'incoming':incoming,'outgoing':outgoing,'truncated':truncated,'scope':'references to/from function entry only'}
"""
    return prefix + lookup + body


class IdaProvider:
    """Operator maps local target hashes to approved Windows database paths.

    The endpoint-wide flock also guards database selection, not just execution.
    Unconfirmed remote completion leaves a durable quarantine marker. Other MCP
    clients outside REA cannot be locked by this adapter; explicit instance IDs
    and per-query target SHA256 checks prevent accidental current-target use.
    """
    def __init__(self, endpoint, targets, state_dir, *, allow_open=False, allow_remote=False, timeout=45, instances=None,
                 input_paths=None):
        if type(allow_open) is not bool or type(allow_remote) is not bool or not isinstance(targets,dict) or not 1<=len(targets)<=128:
            raise ValueError('Explicit boolean permissions and bounded target registry required')
        self.client = StreamableMcp(endpoint,allow_remote=allow_remote,timeout=timeout)
        self.targets = dict(targets)
        for digest, path in self.targets.items():
            if (not re.fullmatch('[a-f0-9]{64}',digest) or not isinstance(path,str)
                    or not ntpath.isabs(path) or len(path)>1024 or any(ord(c)<32 for c in path)):
                raise ValueError('Invalid operator IDA target mapping')
        self.allow_open = bool(allow_open)
        self.instances = dict(instances or {})
        if (set(self.instances)-set(self.targets) or any(not isinstance(v,str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}',v) for v in self.instances.values())
                or self.instances and self.allow_open):
            raise ValueError('Pinned borrowed instances cannot authorize opening databases')
        self.input_paths = dict(input_paths or {})
        if (set(self.input_paths)-set(self.instances) or any(
                not isinstance(path,str) or not ntpath.isabs(path) or len(path)>1024 or any(ord(c)<32 for c in path)
                for path in self.input_paths.values())):
            raise ValueError('Separate IDA input paths require an explicitly pinned database instance')
        self.storage=get_platform().storage
        self.state=self.storage.private_directory(state_dir)
        # Canonical host/port prevents path variants or localhost/127.0.0.1 bypass.
        host = 'loopback' if self.client.host in ('127.0.0.1','localhost','::1') else self.client.host.lower()
        self.key = hashlib.sha256(f'{host}:{self.client.port}'.encode()).hexdigest()
        self.dirty = self.state/(self.key+'.uncertain')
        self.reference_digest = None
        self.domain_version = None
        self.inventory = None
        self.prepared_generation = None
        self.owned = set()

    @classmethod
    def from_config(cls, path):
        config = json.loads(Path(path).read_text())
        if not isinstance(config,dict) or set(config)-{'endpoint','targets','state_dir','allow_open','allow_remote','timeout','instances','input_paths'}:
            raise ValueError('Unexpected IDA configuration')
        return cls(**config)

    @contextmanager
    def lease(self, check):
        fd=None
        try:
            deadline=time.monotonic()+self.client.timeout
            while True:
                check()
                if time.monotonic()>=deadline:raise TimeoutError('IDA database lease queue deadline expired')
                try:fd=self.storage.acquire_lock(self.state/(self.key+'.lock'),blocking=False);break
                except BlockingIOError:time.sleep(.025)
            if self.dirty.exists():raise McpError('IDA completion uncertain; operator must verify remote idle state before clearing quarantine')
            yield
        finally:
            if fd is not None:self.storage.release_lock(fd)

    def _mark_uncertain(self):
        fd=self.storage.open_file(self.dirty,os.O_CREAT|os.O_WRONLY|os.O_TRUNC)
        with os.fdopen(fd,'wb') as stream:
            stream.write(b'Unconfirmed remote operation; verify IDA idle before operator reset.\n');self.storage.flush_file(stream)
        self.storage.flush_directory(self.state)

    def _tool(self,name,args,check):
        # Persist before any remote operation which may keep running after disconnect/crash.
        pending = name in ('open_database','execute_python','close_database')
        audit=getattr(self,'audit',None)
        if audit:audit('started',name,args)
        if pending: self._mark_uncertain()
        try:
            result = self.client.tool(name,args,check)
        except McpToolError as exc:
            # A final ordinary API error completed the request. Timeout/cancellation
            # errors remain ambiguous even when the server returned an error body.
            if pending and not any(s in str(exc).lower() for s in ('timeout','timed out','deadline','cancel')):
                self.dirty.unlink()
            if audit:audit('tool_error',name,args)
            raise
        if pending: self.dirty.unlink()
        if audit:audit('completed',name,args)
        return result

    def _prepare(self,check):
        self.client.initialize(check)
        if self.inventory is None or self.prepared_generation != self.client.generation:
            value = self.client.call('tools/list',check=check)
            tools = value.get('tools',[]) if isinstance(value,dict) else []
            inventory = {t.get('name'):t for t in tools if isinstance(t,dict)}
            for name, keys in {'open_database':('path','set_current'), 'execute_python':('code','instance_id','timeout'),
                               'list_databases':(), 'reference':('query',)}.items():
                if name not in inventory or not set(keys)<=set(inventory[name].get('inputSchema',{}).get('properties',{})):
                    raise McpError('Official IDA MCP contract unavailable: '+name)
            self.inventory = inventory
            ref = self._tool('reference',{'query':REFERENCE},check)
            self.reference_digest = hashlib.sha256(json.dumps(ref,sort_keys=True).encode()).hexdigest()
            version = re.search(r'IDA Domain API reference ([0-9.]+)',str(ref))
            self.domain_version = version.group(1) if version else None
            self.prepared_generation = self.client.generation

    def _select(self,path,check,expected_instance=None):
        listing = self._tool('list_databases',{},check)
        if not isinstance(listing,dict) or not isinstance(listing.get('instances'),list):
            raise McpError('Invalid IDA database inventory')
        matches = [v for v in listing['instances'] if isinstance(v,dict) and isinstance(v.get('path'),str)
                   and ntpath.normcase(ntpath.normpath(v['path'])) == ntpath.normcase(ntpath.normpath(path))]
        if len(matches)>1: raise McpError('Ambiguous IDA database selection')
        prior = matches[0] if matches else None
        if prior and prior.get('status') in ('current','attached') and isinstance(prior.get('instance_id'),str):
            if expected_instance is not None and prior['instance_id']!=expected_instance:raise McpError('Approved IDA database instance changed')
            return prior['instance_id'],False
        if not self.allow_open: raise McpError('Approved IDA database is not attached; opening new workers is disabled')
        opened = self._tool('open_database',{'path':path,'set_current':False,'gui':False},check)
        if (not isinstance(opened,dict) or not isinstance(opened.get('instance_id'),str)
                or not opened['instance_id'] or opened.get('recovery') != 'none'):
            raise McpError('IDA open result invalid or required database recovery')
        self.owned.add(opened['instance_id'])
        return opened['instance_id'],True

    def query(self,digest,operation,procedure='',check=lambda:None):
        validate_ida_action({'operation':operation,'procedure':procedure})
        if digest not in self.targets: raise ValueError('No operator-approved IDA database for this target SHA256')
        code = analysis_code(operation,procedure,digest)
        with self.lease(check):
            self._prepare(check)
            instance, opened = self._select(self.targets[digest],check,self.instances.get(digest))
            result = self._tool('execute_python',{'code':code,'instance_id':instance,
                'timeout':min(30,self.client.timeout)},check)
            check()
            data = result.get('result') if isinstance(result,dict) else None
            if (not isinstance(data,dict) or not isinstance(data.get('identity'),dict)
                    or data['identity'].get('sha256')!=digest
                    or ntpath.normcase(ntpath.normpath(str(data['identity'].get('path','')))) !=
                       ntpath.normcase(ntpath.normpath(self.input_paths.get(digest,self.targets[digest])))):
                raise McpError('IDA result target/database identity mismatch')
            self._validate_data(operation,data)
            return {'engine':'ida','operation':operation,'address':data.get('address'),
                'database':{'path':self.targets[digest],'instance_id':instance,'opened_by_rea':opened or instance in self.owned},
                'provenance':{'source':'official Hex-Rays IDA MCP','endpoint':self.client.endpoint,
                    'server':self.client.server,'domain_reference_version':self.domain_version,
                    'protocol':self.client.protocol,'transport':'streamable-http',
                    'template_version':'rea.ida-read/1','template_sha256':hashlib.sha256(code.encode()).hexdigest(),'reference_sha256':self.reference_digest,
                    'target_sha256':digest},
                'validation':{'database_input_hash_matches':True,'database_path_matches':True,
                    'instance_pin_matches':digest in self.instances,'untrusted_tool_output':True,'functional_equivalence_verified':False},
                'result':data,'limitations':['Static database observations only; stored input hash is not current disk attestation.',
                    'IDA analysis/decompiler may populate internal caches; REA never patches, renames or explicitly saves.',
                    'Xrefs cover the function entry only, not every instruction.']}

    @staticmethod
    def _validate_data(operation,data):
        if type(data.get('truncated')) is not bool: raise McpError('Missing explicit IDA truncation state')
        def address(a): return isinstance(a,str) and re.fullmatch(r'0x[0-9a-fA-F]{1,16}',a)
        if operation=='ida_functions':
            rows=data.get('functions')
            if (not isinstance(rows,list) or len(rows)>1000 or type(data.get('returned')) is not int
                    or data['returned']!=len(rows) or len({r.get('address') for r in rows if isinstance(r,dict)})!=len(rows)):
                raise McpError('Invalid IDA function inventory')
            if any(not isinstance(r,dict) or not address(r.get('address')) or not address(r.get('end'))
                   or not isinstance(r.get('name'),str) or len(r['name'])>256 for r in rows):
                raise McpError('Invalid IDA function row')
        elif not address(data.get('address')) or not isinstance(data.get('name'),str):
            raise McpError('Invalid IDA function identity')
        elif operation!='ida_xrefs':
            if not isinstance(data.get('text'),str) or not data['text'].strip() or len(data['text'])>32768:
                raise McpError('Empty or oversized IDA code result')
        else:
            for direction in ('incoming','outgoing'):
                rows=data.get(direction)
                if not isinstance(rows,list) or len(rows)>256 or any(not isinstance(r,dict) or not address(r.get('from'))
                    or not address(r.get('to')) or not isinstance(r.get('type'),str) or len(r['type'])>64 for r in rows):
                    raise McpError('Invalid IDA xref result')

    def execute(self,ctx,action):
        result = self.query(ctx.master.digest,action['operation'],action['procedure'],ctx.check)
        parents = [ctx.decision_evidence] if getattr(ctx,'decision_evidence',None) else []
        ident = ctx.publish('static_provider_observation',result,parents)
        return dict(result,evidence_ref=ident)

    def close(self):
        # Existing attached GUI/worker leases are borrowed, never closed by REA.
        if self.dirty.exists():
            try: self.client.close()
            except Exception: pass
            return False  # No claim of remote completion/cleanup after disconnect.
        try:
            with self.lease(lambda:None):
                for instance in tuple(self.owned):
                    closed = self._tool('close_database',{'instance_id':instance},lambda:None)
                    if not isinstance(closed,dict) or closed.get('closed') is not True:
                        self._mark_uncertain()
                        return False
                    self.owned.remove(instance)
                self.client.close()
        except Exception:
            return False
        return True


def compare_static_findings(ctx):
    """Prepare cited same-target/same-address comparisons, never equivalence claims."""
    observations = []
    for row in ctx.evidence('tool_result'):
        p = row['payload']; action = p.get('action',{}); result = p.get('result',{})
        if not isinstance(result,dict): continue
        operation = action.get('operation','')
        if operation not in ('ida_pseudocode','ghidra_decompile'): continue
        addr = result.get('address') or action.get('procedure')
        if not isinstance(addr,str) or not re.fullmatch('0x[0-9a-fA-F]{1,16}',addr): continue
        observations.append({'evidence_ref':row['id'],'engine':result.get('engine'),
            'address':hex(int(addr,16)),'address_basis':'provider_reported' if result.get('address') else 'requested_only',
            'target_sha256':ctx.master.digest})
    pairs = [{'left':a,'right':b,'status':'requires_independent_validation'} for i,a in enumerate(observations)
        for b in observations[i+1:] if a['address']==b['address'] and {a['engine'],b['engine']}=={'ida','ghidra'}]
    return ctx.publish('static_engine_comparison',{'pairs':pairs,'functional_equivalence_verified':False,
        'limitations':['Exact virtual addresses only; rebased databases require an explicit mapping.',
                        'Agreement of decompilers is not independent behavioral validation.']},
        sorted({v['evidence_ref'] for pair in pairs for v in (pair['left'],pair['right'])}))
