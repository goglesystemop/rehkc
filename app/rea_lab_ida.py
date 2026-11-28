"""Selected LAB IDA sidecar over an existing pinned SSH forward.

The Worker retains its own capability manifest. The terminal MCP result is
committed locally, so an interruption *before* that commit remains unknown.
"""
from pathlib import Path
import re
import shutil
import subprocess
import ntpath
from types import SimpleNamespace
from urllib.parse import urlsplit

from rea_ida import IdaProvider, PROCEDURE, analysis_code, validate_ida_action
from rea_lab_client import LabTools
from rea_lab_registry import load_json
from rea_lab_selection import check_binding
from rea_operations import Operation, fingerprint
from rea_orchestrator import Context
from rea_task_store import RecoveryRequired

OP = 'analysis.ida_pseudocode'
PROFILE = 'rea.lab-ida-profile/1'
TASK = 'lab-ida-pseudocode'


def parse_profile(doc, binding):
    from rea_lab_registry import windows_path
    if (not isinstance(doc,dict) or set(doc)!={'schema','lab_id','enrollment_sha256','endpoint','unit','remote_port','targets','operations'}
            or doc['schema']!=PROFILE or doc['operations']!=[OP]
            or any(doc[k]!=binding[k] for k in ('lab_id','enrollment_sha256'))
            or not isinstance(doc['targets'],dict) or not 1<=len(doc['targets'])<=32):
        raise ValueError('IDA profili seçili LAB ile eşleşmiyor')
    for sha,pin in doc['targets'].items():
        if (not re.fullmatch('[a-f0-9]{64}',sha) or not isinstance(pin,dict)
                or set(pin)!={'database','input_path','isolated_copy'} or type(pin['isolated_copy']) is not bool):
            raise ValueError('Geçersiz IDA hedef kaydı')
        db,source=(windows_path(pin[k]) for k in ('database','input_path'))
        if (not db.endswith(('.i64','.idb')) or not source.endswith(('.exe','.dll'))
                or pin['isolated_copy'] and ntpath.dirname(db)==ntpath.dirname(source)):
            raise ValueError('IDA hedefi ve izinli izole kopya ayrı ayrı tanımlanmalı')
    return doc


def _verify_open_instance(endpoint, sha, pin, instance_id, lease_dir=None):
    """Verify an already-open IDB's embedded PE path and db.sha256 through IdaProvider lease/quarantine."""
    from rehkc_paths import config_dir
    state=Path(lease_dir) if lease_dir is not None else config_dir()/'lab-ida-leases'
    ida=IdaProvider(endpoint,{sha:pin['database']},state,allow_open=False,timeout=8,
                    instances={sha:instance_id},input_paths={sha:pin['input_path']})
    try:
        with ida.lease(lambda:None):
            ida._prepare(lambda:None)
            selected,opened=ida._select(pin['database'],lambda:None,expected_instance=instance_id)
            if opened or selected!=instance_id:
                raise RecoveryRequired('IDA veritabanı instance kimliği değişti')
            LabIda._verify_input(ida,sha,selected,lambda:None)
    finally:
        ida.close()


def _probe_mcp(profile, route, lease_dir=None):
    from rea_mcp_http import StreamableMcp, McpError
    m=StreamableMcp(profile['endpoint'],timeout=8)
    try:
        m.initialize()
        names={row['name'] for row in m.call('tools/list')['tools']}
        if not {'execute_python','list_databases','reference','open_database'}<=names:
            raise RecoveryRequired('IDA MCP gerekli araçları sunmuyor')
        listing=m.tool('list_databases',{})['instances']
        if not isinstance(listing,list):
            raise McpError('Geçersiz IDA veritabanı listesi')
        server=m.server
    finally:
        m.close()
    open_databases=[dict(instance_id=row['instance_id'],path=row['path'],status=row['status'])
        for row in listing if isinstance(row,dict) and isinstance(row.get('path'),str)
        and row.get('status') in ('current','attached')
        and isinstance(row.get('instance_id'),str) and row['instance_id']]
    targets={}
    has_mismatch=False
    has_blocked=False
    has_ready=False
    for sha,pin in profile['targets'].items():
        db_norm=ntpath.normcase(ntpath.normpath(pin['database']))
        matches=[row for row in open_databases
                 if ntpath.normcase(ntpath.normpath(row['path']))==db_norm]
        entry=dict(database=pin['database'],input_path=pin['input_path'],
                   isolated_copy=pin['isolated_copy'],open=bool(matches),
                   instance_id=None,verified=False,identity_mismatch=False,
                   verification_blocked=False,verified_via=None,reason=None)
        if len(matches)>1:
            entry.update(identity_mismatch=True,reason='Aynı IDB için birden fazla açık instance')
            has_mismatch=True
        elif len(matches)==1:
            inst=matches[0]['instance_id']
            entry['instance_id']=inst
            try:
                _verify_open_instance(profile['endpoint'],sha,pin,inst,lease_dir=lease_dir)
                entry.update(verified=True,verified_via='leased_ida_provider')
                has_ready=True
            except RecoveryRequired as exc:
                entry.update(identity_mismatch=True,reason=str(exc)[:200])
                has_mismatch=True
            except McpError as exc:
                msg=str(exc)
                if 'instance changed' in msg or 'Ambiguous' in msg:
                    entry.update(identity_mismatch=True,reason=msg[:200])
                    has_mismatch=True
                else:
                    entry.update(verification_blocked=True,reason=msg[:200])
                    has_blocked=True
            except (OSError,TimeoutError,ValueError) as exc:
                entry.update(verification_blocked=True,reason=str(exc)[:200])
                has_blocked=True
        targets[sha]=entry
    if has_mismatch:state='identity_mismatch'
    elif has_ready:state='ready'
    elif has_blocked:state='identity_unverified'
    else:state='no_open_idb'
    return dict(state=state,server=server,route=route,open_databases=open_databases,
                targets=targets,probe_scope='metadata_and_leased_identity_only')


def probe_profile(lab, binding, profile, lease_dir=None):
    parse_profile(profile,binding)
    route=verify_forward(lab.transport.registry,profile['endpoint'],profile['unit'],profile['remote_port'])
    return _probe_mcp(profile,route,lease_dir=lease_dir)


def observe_windows_session(registry):
    """Locale-independent read-only Windows session observation via the fixed SSH observer template."""
    from rea_lab_ssh import SSHObserver
    try:
        if not isinstance(registry,dict) or not isinstance(registry.get('transport'),dict) or not isinstance(registry.get('budgets'),dict):
            return dict(state='unknown',observed=False,active=None)
        obs=SSHObserver(registry).observe_session()
        state=obs['session_state']
        return dict(state=state,observed=state!='unknown',
                    active=True if state=='active' else False if state=='closed' else None,
                    console_user=obs['data']['console_user'],
                    interactive_session_ids=obs['data']['interactive_session_ids'],
                    template_sha256=obs['source']['template_sha256'],
                    observed_utc=obs['observed_utc'])
    except Exception:
        return dict(state='unknown',observed=False,active=None)


def inspect_profile(lab, binding, profile, lease_dir=None):
    """Classify IDA readiness into explicit operator states without starting services."""
    from rea_lab_os_context import build_guest_os_context, require_guest_os_adapter
    from rea_mcp_http import McpError
    try:
        parse_profile(profile,binding)
    except (ValueError,TypeError,KeyError) as exc:
        return dict(state='identity_mismatch',error=str(exc)[:300])
    worker_meta = dict((binding or {}).get('worker') or {})
    inv = (getattr(lab, 'capabilities', None) or {}).get('inventory') or {}
    if not worker_meta.get('os') and inv.get('os'):
        worker_meta['os'] = inv['os']
    if not worker_meta.get('architecture') and inv.get('architecture'):
        worker_meta['architecture'] = inv['architecture']
    if worker_meta:
        try:
            require_guest_os_adapter(
                build_guest_os_context(worker_meta),
                'windows_ida_mcp',
                allow_legacy_missing_arch=('architecture' not in worker_meta),
            )
        except RecoveryRequired as exc:
            return dict(state='unsupported_guest_os', error=str(exc)[:300])
    try:
        route=verify_forward(lab.transport.registry,profile['endpoint'],profile['unit'],profile['remote_port'])
    except (RecoveryRequired,OSError,ValueError,subprocess.SubprocessError) as exc:
        return dict(state='tunnel_unverified',error=str(exc)[:300])
    try:
        result=_probe_mcp(profile,route,lease_dir=lease_dir)
    except (OSError,TimeoutError,McpError,RecoveryRequired) as exc:
        session=observe_windows_session(getattr(lab.transport,'registry',None))
        return dict(state='mcp_unreachable',error=str(exc)[:300],session=session)
    return dict(result,profile=profile)


def verify_forward(registry, endpoint, unit, remote_port):
    """Confirm that the existing loopback listener belongs to the enrolled SSH route."""
    url = urlsplit(endpoint)
    transport = registry['transport']
    if (transport['mode'] != 'endpoint' or url.scheme != 'http' or url.hostname != '127.0.0.1'
            or url.username or url.password or url.path != '/mcp' or not url.port or url.query or url.fragment
            or not re.fullmatch(r'[A-Za-z0-9_.-]+\.service', unit) or type(remote_port) is not int
            or not 1 <= remote_port <= 65535):
        raise RecoveryRequired('Expected a loopback IDA endpoint and an enrolled SSH forward')
    def output(args):
        return subprocess.run(args, check=True, capture_output=True, text=True, timeout=5).stdout.strip()
    pid = int(output(['systemctl', '--user', 'show', unit, '--property=MainPID', '--value']))
    if pid <= 0 or Path(f'/proc/{pid}/exe').resolve() != Path(shutil.which('ssh') or '/invalid').resolve():
        raise RecoveryRequired('IDA forward has no authenticated SSH process')
    args = Path(f'/proc/{pid}/cmdline').read_bytes().rstrip(b'\0').decode().split('\0')
    forward = f'127.0.0.1:{url.port}:127.0.0.1:{remote_port}'
    peer = transport['user'] + '@' + transport['host']
    bindings = [args[i + 1] for i, k in enumerate(args[:-1]) if k == '-L']
    ports = [args[i + 1] for i, k in enumerate(args[:-1]) if k == '-p']
    if (bindings != [forward] or ports not in ([], [str(transport['port'])])
            or not ports and transport['port'] != 22 or args[-1] != peer
            or not {'StrictHostKeyChecking=yes', 'BatchMode=yes', 'ExitOnForwardFailure=yes'} <= set(args)
            or any(k in args for k in ('-J', '-F', '-W'))):
        raise RecoveryRequired('IDA tunnel destination or identity policy differs from the enrolled LAB')
    rows = output(['ss', '-H', '-ltnp', f'( sport = :{url.port} )']).splitlines()
    if (len(rows) != 1 or rows[0].split()[3] != f'127.0.0.1:{url.port}'
            or f'pid={pid},' not in rows[0]):
        raise RecoveryRequired('IDA endpoint is not owned by the selected tunnel')
    return dict(unit=unit, forward=forward, peer=peer, port=transport['port'],
                host_key_sha256=transport['host_key_sha256'], argv_sha256=fingerprint(args))


class LabIda:
    """One read-only typed operation shared by local or cloud decision adapters."""

    sandbox = None
    input_scope = None

    def __init__(self, enrollment, binding, lab, ida, unit, remote_port):
        self.enrollment, self.binding, self.lab, self.ida = enrollment, binding, lab, ida
        if ida.allow_open or not ida.instances or set(ida.targets) != set(ida.instances):
            raise ValueError('LAB IDA needs pre-attached, explicitly pinned database instances')
        check_binding(enrollment, binding, lab)
        from rea_lab_os_context import build_guest_os_context, require_guest_os_adapter
        worker_meta = dict((binding or {}).get('worker') or {})
        if not worker_meta.get('architecture'):
            inv = (getattr(lab, 'capabilities', None) or {}).get('inventory') or {}
            if inv.get('architecture'):
                worker_meta['architecture'] = inv['architecture']
        self.guest_os_context = build_guest_os_context(worker_meta)
        require_guest_os_adapter(
            self.guest_os_context,
            'windows_ida_mcp',
            allow_legacy_missing_arch=('architecture' not in worker_meta),
        )
        self.unit, self.remote_port = unit, remote_port
        self.route = self._forward()
        self.worker_identity = dict(lab.worker_identity, ida_sidecar=dict(route=self.route,
                                    databases=ida.targets, inputs=ida.input_paths, instances=ida.instances,
                                    endpoint=ida.client.endpoint))
        self.capabilities = {'operations': {OP: {'route': 'pinned SSH IDA MCP sidecar'}}}
        self.analysis_allowlist = frozenset((OP,))
        self.engine = lab.engine
        self.static_context = dict(lab_id=binding['lab_id'], machine_id=lab.worker_identity['machine_id'],
                                   worker_id=lab.worker_identity['worker_id'], os=binding['worker']['os'],
                                   operations=[OP], route='read-only tunneled IDA MCP')

    @classmethod
    def from_config(cls, enrollment, binding, path):
        spec = load_json(path, private=True)
        if not isinstance(spec, dict) or set(spec) != {'unit','remote_port','provider'}:
            raise ValueError('Expected the private selected-LAB IDA configuration')
        lab = LabTools(check_binding(enrollment, binding))
        ida = None
        try:
            ida = IdaProvider(**spec['provider'])
            return cls(enrollment, binding, lab, ida, spec['unit'], spec['remote_port'])
        except BaseException:
            if ida is not None:
                ida.close()
            lab.close()
            raise

    @classmethod
    def prepare(cls,enrollment,binding,spec,digest,state,check):
        if not isinstance(spec,dict) or set(spec)!={'profile','allow_isolated_open'} or type(spec['allow_isolated_open']) is not bool:
            raise ValueError('Geçersiz IDA görev seçimi')
        profile=parse_profile(spec['profile'],binding)
        pin=profile['targets'].get(digest)
        if pin is None:
            raise RecoveryRequired('PE SHA256 onaylı IDA hedefleri arasında değil')
        lab=LabTools(check_binding(enrollment,binding))
        ida=None
        try:
            from rea_lab_os_context import build_guest_os_context, require_guest_os_adapter
            worker_meta = dict((binding or {}).get('worker') or {})
            if not worker_meta.get('architecture'):
                inv = (getattr(lab, 'capabilities', None) or {}).get('inventory') or {}
                if inv.get('architecture'):
                    worker_meta['architecture'] = inv['architecture']
            require_guest_os_adapter(
                build_guest_os_context(worker_meta),
                'windows_ida_mcp',
                allow_legacy_missing_arch=('architecture' not in worker_meta),
            )
            route=verify_forward(lab.transport.registry,profile['endpoint'],profile['unit'],profile['remote_port'])
            ida=IdaProvider(profile['endpoint'],{digest:pin['database']},state,
                            allow_open=spec['allow_isolated_open'] and pin['isolated_copy'])
            with ida.lease(check):
                ida._prepare(check)
                instance,_=ida._select(pin['database'],check)
                ida.allow_open=False
                ida.instances={digest:instance}
                ida.input_paths={digest:pin['input_path']}
                cls._verify_input(ida,digest,instance,check)
            tool=cls(enrollment,binding,lab,ida,profile['unit'],profile['remote_port'])
            tool.verify_each_dispatch=True
            if tool.route!=route:raise RecoveryRequired('IDA tüneli hazırlık sırasında değişti')
            return tool
        except BaseException:
            if ida is not None:ida.close()
            lab.close()
            raise

    @classmethod
    def resume_prepared(cls,enrollment,binding,spec,digest,cfg,state):
        if cfg.get('lab_ida')!=spec or cfg.get('lab_selection')!=binding:
            raise RecoveryRequired('Kalıcı LAB IDA profili değişmiş')
        profile=parse_profile(spec['profile'],binding)
        pin=cfg['lab_worker']['ida_sidecar']
        target=profile['targets'].get(digest)
        if (target is None or pin['databases']!={digest:target['database']}
                or pin['inputs']!={digest:target['input_path']}):
            raise RecoveryRequired('Kalıcı IDB veya PE kimliği değişmiş')
        lab=LabTools(check_binding(enrollment,binding))
        ida=None
        try:
            ida=IdaProvider(profile['endpoint'],pin['databases'],state,instances=pin['instances'],
                            input_paths=pin['inputs'])
            tool=cls(enrollment,binding,lab,ida,profile['unit'],profile['remote_port'])
            if tool.worker_identity!=cfg['lab_worker']:
                raise RecoveryRequired('Kalıcı LAB, tünel veya IDA kimliği değişmiş')
            tool.verify_each_dispatch=True
            return tool
        except BaseException:
            if ida is not None:ida.close()
            lab.close()
            raise

    @staticmethod
    def _verify_input(ida,digest,instance,check):
        value=ida._tool('execute_python',dict(instance_id=instance,timeout=10,
            code="def run(db):\n    return {'path':str(db.path), 'sha256':db.sha256}\n"),check)
        result=value.get('result',{})
        expected=ida.input_paths.get(digest,ida.targets[digest])
        if (result.get('sha256')!=digest or not isinstance(result.get('path'),str)
                or ntpath.normcase(ntpath.normpath(result['path']))!=ntpath.normcase(ntpath.normpath(expected))):
            raise RecoveryRequired('IDA veritabanı gömülü PE yolu veya SHA256 uyuşmuyor')

    @classmethod
    def recovery_only(cls, configuration):
        tool=cls.__new__(cls)
        tool.worker_identity=configuration['lab_worker']
        pin=tool.worker_identity['ida_sidecar']
        lab_sel=configuration.get('lab_selection') or {}
        tool.static_context=configuration.get('lab_scope') or dict(
            lab_id=lab_sel.get('lab_id',''),
            machine_id=tool.worker_identity['machine_id'],
            worker_id=tool.worker_identity['worker_id'],
            os=(lab_sel.get('worker') or {}).get('os',''),
            operations=[OP], route='read-only tunneled IDA MCP')
        tool.capabilities={'operations': {OP: {'route': 'pinned SSH IDA MCP sidecar'}}}
        tool.analysis_allowlist=frozenset((OP,))
        tool.engine=None
        tool.route=pin['route']
        tool.ida=SimpleNamespace(targets=pin['databases'],instances=pin['instances'],input_paths=pin['inputs'])
        tool.lab=None
        return tool

    def _forward(self):
        return verify_forward(self.lab.transport.registry, self.ida.client.endpoint, self.unit, self.remote_port)

    def bind(self, master):
        if self.lab is None:raise RecoveryRequired('Çevrimdışı kurtarma yeni IDA işlemi başlatamaz')
        # The sidecar has its own target grant. Do not claim a hash Worker lease
        # for a different file or assign the Worker an operation it lacks.
        check_binding(self.enrollment, self.binding, self.lab)
        if (master.digest not in self.ida.targets or self._forward() != self.route
                or self.ida.dirty.exists()):
            raise RecoveryRequired('LAB IDA target, tunnel or terminal state requires reconciliation')
        live = self.lab.transport.call('capabilities', {})
        keys = ('worker_id', 'machine_id', 'manifest_sha256')
        if any(live.get(key) != self.lab.capabilities[key] for key in keys):
            raise RecoveryRequired('Enrolled LAB identity changed')
        if 'inventory' in self.lab.capabilities or 'inventory' in live:
            from rea_lab_os_context import build_guest_os_context, check_guest_os_drift
            inv = live.get('inventory')
            if not isinstance(inv, dict) or not inv.get('os') or not inv.get('architecture'):
                raise RecoveryRequired('Live LAB Worker capabilities missing guest OS/architecture inventory')
            live_os_ctx = build_guest_os_context(dict(inv))
            if getattr(self, 'guest_os_context', None) is not None:
                check_guest_os_drift(self.guest_os_context, live_os_ctx, allow_unprobed_live_build=True)

    def _identity(self, master, task, procedure):
        return dict(run_id=master.run_id, task_id=task, target_sha256=master.digest,
                    operation=OP, procedure=procedure, lab=self.static_context,
                    database=dict(path=self.ida.targets[master.digest], instance=self.ida.instances[master.digest],
                                  input_path=self.ida.input_paths.get(master.digest,self.ida.targets[master.digest])),
                    route=self.route)

    def execute(self, ctx, action):
        validate_ida_action(action)
        if ('analysis.' + action['operation'] != OP
                or ctx.operation_identity['machine'] != self.static_context['machine_id']):
            raise RecoveryRequired('Operation outside the selected LAB IDA scope')
        coordinator = ctx.master.coordinator
        identity = self._identity(ctx.master, ctx.operation_identity['task'], action['procedure'])
        op = fingerprint(identity)
        if any(row['payload']['operation_id']==op for row in ctx.evidence('lab_ida_completion')):
            raise RecoveryRequired('Use query-only recovery for an existing IDA terminal')
        if getattr(self,'verify_each_dispatch',False):
            with self.ida.lease(ctx.check):
                self.ida._prepare(ctx.check)
                instance,_=self.ida._select(self.ida.targets[ctx.master.digest],ctx.check,
                                            self.ida.instances[ctx.master.digest])
                self._verify_input(self.ida,ctx.master.digest,instance,ctx.check)
        template = analysis_code(action['operation'],action['procedure'],ctx.master.digest)
        previous = getattr(self.ida,'audit',None)
        def audit(phase,name,args):
            if previous:previous(phase,name,args)
            if name=='execute_python' and args.get('code')==template:
                coordinator.journal.event(ctx.master.run_id,identity['task_id'],'lab_ida_mcp_call',
                    dict(phase=phase,operation_id=op,instance_id=args.get('instance_id'),request_sha256=fingerprint(args)))
        self.ida.audit=audit
        try:
            value = self.ida.query(ctx.master.digest, action['operation'], action['procedure'], ctx.check)
        finally:
            self.ida.audit=previous
        if self._forward() != self.route:
            raise RecoveryRequired('IDA tunnel changed during query; terminal not admitted')
        proof = dict(identity=identity, operation_id=op, result_sha256=fingerprint(value))
        row = coordinator.journal.tasks(ctx.master.run_id)[identity['task_id']]
        parents = row['spec']['invocation']['evidence_refs']
        with coordinator.journal.transaction():
            scope = ctx.publish('lab_ida_completion', proof, parents)
            observation = ctx.publish('static_provider_observation', value, [scope])
            result = dict(value, evidence_ref=observation, lab_operation=proof)
            payload = dict(action=action, result=result, status='observed', limitations=value['limitations'])
            if coordinator.task_contract is not None:
                payload['task_binding'] = dict(coordinator.task_contract.binding(action,value,ctx.master.digest),
                                               operation_identity=ctx.operation_identity)
            ctx.publish('tool_result', payload, [scope, observation, *parents])
        return result

    def record_result(self, ctx, action, result, parent, source_refs):
        # Evidence is already committed atomically with the terminal.
        return result

    def recover(self, master, invocation, row):
        if invocation.machine != self.static_context['machine_id']:
            raise RecoveryRequired('IDA recovery selects another LAB')
        identity = self._identity(master, row['id'], invocation.parameters['procedure'])
        op = fingerprint(identity)
        evidence = Context(master, row['id']).evidence()
        terminals = [item for item in evidence if item['kind']=='lab_ida_completion'
                     and item['payload'].get('operation_id')==op]
        if not terminals:
            return dict(state='wait', reason='IDA has no committed terminal for this operation')
        if len(terminals) != 1 or terminals[0]['payload']['identity'] != identity:
            raise RecoveryRequired('IDA terminal identity mismatch')
        terminal = terminals[0]
        proof = terminal['payload']
        observations = [item for item in evidence if item['kind']=='static_provider_observation'
                        and item['parents']==[terminal['id']]]
        if len(observations)!=1 or fingerprint(observations[0]['payload'])!=proof['result_sha256']:
            raise RecoveryRequired('IDA terminal observation mismatch')
        observation = observations[0]
        result = dict(observation['payload'], evidence_ref=observation['id'], lab_operation=proof)
        refs = [terminal['id'], observation['id']]
        tools = [item for item in evidence if item['kind']=='tool_result' and set(refs)<=set(item['parents'])]
        if len(tools)!=1 or tools[0]['payload']['result']!=result:
            raise RecoveryRequired('IDA terminal evidence or identity mismatch')
        return dict(state='complete', result=result, evidence_refs=[*refs,tools[0]['id']],
                    reason='Committed IDA terminal recovered')

    def register_durable_operations(self, registry):
        def discover(master, invocation):
            if invocation.machine != self.static_context['machine_id']:
                raise RecoveryRequired('IDA invocation selects another LAB')
            self.bind(master)
            return dict(ready=True, machine_id=invocation.machine, route=self.route)
        schema = dict(type='object', required=['procedure'], additionalProperties=False,
                      properties={'procedure': {'type':'string', 'pattern':'^'+PROCEDURE+'$', 'maxLength':256}})
        registry.register(Operation(OP, '1', schema,
            lambda ctx, params:self.execute(ctx, dict(operation='ida_pseudocode', **params)),
            effect='temporary', resource='ida', max_attempts=1, discover=discover, recover=self.recover,
            verification='pinned LAB/SSH/IDA database and journaled terminal result'))

    def close(self):
        if self.lab is None:return True
        try:
            return self.ida.close()
        finally:
            self.lab.close()


def run_static(enrollment,binding,spec,target,state,goal,procedure,*,resume=None,contract=None,pause_after_terminal=False,lab_association=None,lab_guest_os=None):
    from rea_analysis import digest_file
    from rea_lab_os_context import canonical_guest_os_identity
    from rea_operations import Authority,Invocation,OperationRegistry
    from rea_orchestrator import EvidenceStore
    from rea_run_coordinator import RunCoordinator
    from rea_task_contract import TaskContract
    from rehkc_goal_state import SCHEMA,read_state
    from rehkc_paths import config_dir
    validate_ida_action(dict(operation='ida_pseudocode',procedure=procedure))
    digest=digest_file(target)
    machine=binding['worker']['machine_id']
    invocation=Invocation(OP,{'procedure':procedure},machine=machine)
    if contract is not None:
        TaskContract.parse(contract,digest).invocation(invocation,digest)
    saved=read_state(state) if resume else None
    if resume and (not saved or saved['run_id']!=resume or saved['target_sha256']!=digest):
        raise RecoveryRequired('Yerel IDA görev kimliği eşleşmiyor')
    if saved:
        cfg=saved['configuration']
        if (cfg.get('mode')!='lab-ida-static' or cfg.get('lab_selection')!=binding
                or cfg.get('lab_ida')!=spec or cfg.get('procedure')!=procedure
                or cfg.get('goal')!=goal or cfg.get('task_contract')!=contract):
            raise RecoveryRequired('Kalıcı IDA görev kapsamı değişmiş')
        if lab_association is not None and cfg.get('lab_association')!=lab_association:
            raise RecoveryRequired('Saved Proxmox association does not match sealed run configuration')
        tools=LabIda.recovery_only(cfg)
    else:
        tools=LabIda.prepare(enrollment,binding,spec,digest,config_dir()/'lab-ida-leases',lambda:None)
        if lab_guest_os is not None:
            tools.guest_os_context = lab_guest_os
        cfg=dict(workflow=SCHEMA,mode='lab-ida-static',goal=goal,lab_selection=binding,lab_ida=spec,
                 procedure=procedure,lab_worker=tools.worker_identity,lab_scope=tools.static_context)
        if getattr(tools, 'guest_os_context', None) is not None:
            cfg['lab_guest_os'] = canonical_guest_os_identity(tools.guest_os_context)
        if lab_association is not None:
            cfg['lab_association'] = lab_association
        if contract is not None:cfg['task_contract']=contract
    store=coordinator=None
    try:
        registry=OperationRegistry()
        tools.register_durable_operations(registry)
        authority=Authority('local-operator',{machine:{'operations':[OP],'privileges':['user']}})
        store=EvidenceStore(state)
        coordinator=RunCoordinator(target,store,registry,authority,configuration=cfg,run_id=resume)
        master=coordinator.master
        if master.digest!=digest:raise RecoveryRequired('Hedef analiz hazırlığından sonra değişti')
        if saved and TASK not in saved['tasks']:
            raise RecoveryRequired('Kurtarılabilir IDA işlemi kaydedilmemiş')
        def paused_handler(ctx,parameters):
            registry.operations[OP].handler(ctx,parameters)
            raise RecoveryRequired('IDA terminali yazıldı; controller sonucu teslim edilmeden duraklatıldı')
        try:
            value=coordinator.execute(TASK,invocation,handler=paused_handler if pause_after_terminal else None)
        except RecoveryRequired as exc:
            return dict(run_id=master.run_id,target_sha256=digest,status='paused',reason=str(exc))
        report=dict(run_id=master.run_id,target_sha256=digest,status='partial',goal_verified=False,
                    mode='lab-ida-static',result=value)
        def finalize():
            master.record('lab','lab_ida_finished',report,[value['evidence_ref']])
            return report
        report=coordinator.once('lab-ida-final',finalize)
        coordinator.close(completed=True)
        return report
    finally:
        try:
            if coordinator is not None:coordinator.close()
        finally:
            tools.close()
            if store is not None:store.close()
