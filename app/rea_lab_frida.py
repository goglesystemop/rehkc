"""A sealed, owned-process Frida operation and its portable evidence contract."""
import hashlib
import json
import ntpath
import os
from pathlib import Path
import re
from zipfile import ZipFile

from rea_model_adapter import object_schema
from rea_operations import Operation, fingerprint
from rea_semantic_fixture import SHA256 as SEMANTIC_SHA256, HOLDOUT, HOLDOUT_KIND, verify_holdout
from rea_trace import CATEGORIES, VERSION, validate_trace
from rea_x64dbg_advanced import SHA256 as ADVANCED_SHA256
from rea_x64dbg import CASES as BRANCH_CASES, FIXTURE_SHA256 as BRANCH_SHA256, expected as branch_expected

OPERATION = 'frida_attach_trace'
PROFILE = 'frida-owned-v1'
SCOPE = 'owned_fixture_instrumentation'
KIND = 'frida_trace_observation'
PRIVILEGE = 'instrument_owned_process'
FIXTURE_SHA256 = 'ef2693d70ad7521a957721aa4864d632849342c7e03d3fcfef6c72e23c1b76a1'
FIXTURE_HASHES = (FIXTURE_SHA256, SEMANTIC_SHA256, BRANCH_SHA256, ADVANCED_SHA256)
FRIDA_VERSION = '17.5.1'
WHEEL_NAME = 'frida-17.5.1-cp37-abi3-win_amd64.whl'
WHEEL_SHA256 = '7efdeb7e95c8e025517e203c2d1121c9eb07c9a3f33a1312ed5960c757e2fe98'
WHEEL_MEMBERS = ('frida/__init__.py', 'frida/core.py', 'frida/_frida.pyd')
FUNCTION = 'rea_fixture_eval'
EXPECTED = ((1, 4, 7), (7, 3, 24), (11, 2, 35))
POST_DETACH = 45
LIMITS = dict(timeout=22, cpu_seconds=12, memory_bytes=512*1024**2,
              max_processes=3, stdout_bytes=65536, stderr_bytes=16384)
SCRIPT = """
const image = Process.getModuleByName("input.exe");
const hook = image.getExportByName("rea_fixture_eval");
let sequence = 0;
Interceptor.attach(hook, {
    onEnter(args) {
        this.a = args[0].toInt32();
        this.b = args[1].toInt32();
    },
    onLeave(result) {
        send({kind: "call", sequence: ++sequence, a: this.a, b: this.b, result: result.toInt32()});
    }
});
send({kind: "ready", module: image.name, symbol: "rea_fixture_eval",
      rva: hook.sub(image.base).toUInt32()});
"""
SCRIPT_SHA256 = hashlib.sha256(SCRIPT.encode()).hexdigest()
SCRIPT_V2 = SCRIPT.replace('rva: hook.sub(image.base).toUInt32()',
    'base: image.base.toString(), address: hook.toString(), size: image.size, rva: hook.sub(image.base).toUInt32()')
SCRIPT_V2_SHA256 = hashlib.sha256(SCRIPT_V2.encode()).hexdigest()


def script_pin(digest):
    if digest==ADVANCED_SHA256:
        return SCRIPT_V2, SCRIPT_V2_SHA256, '4'
    if digest==BRANCH_SHA256:
        return SCRIPT_V2, SCRIPT_V2_SHA256, '3'
    if digest==SEMANTIC_SHA256:
        return SCRIPT_V2, SCRIPT_V2_SHA256, '2'
    if digest==FIXTURE_SHA256:
        return SCRIPT, SCRIPT_SHA256, '1'
    raise ValueError('Fixture outside Frida allowlist')


def fixture_cases(digest):
    return tuple((a,b,branch_expected(a,b)) for a,b in BRANCH_CASES) if digest in (BRANCH_SHA256,ADVANCED_SHA256) else EXPECTED


def verify_hook_address(hook):
    base, address = (hook[k] for k in ('base','address'))
    if any(not isinstance(x,str) or not re.fullmatch(r'0x[0-9a-f]{1,16}',x) for x in (base,address)):
        raise ValueError('Invalid Frida runtime address')
    if (not 0<int(base,16)<2**63 or int(address,16)-int(base,16)!=hook['rva']
            or type(hook['size']) is not int or not hook['rva']<hook['size']<=2**20):
        raise ValueError('Frida address, base and RVA disagree')



def stage_wheel(wheel, runtime, storage):
    """Extract only pinned runtime members into this new service profile."""
    if wheel.name != WHEEL_NAME or wheel.stat().st_size > 50*1024**2:
        raise ValueError('Unexpected Frida wheel name or size')
    with wheel.open('rb') as stream:
        if hashlib.file_digest(stream, 'sha256').hexdigest() != WHEEL_SHA256:
            raise ValueError('Frida wheel SHA256 mismatch')
        stream.seek(0)
        with ZipFile(stream) as archive:
            files = {}
            for member in WHEEL_MEMBERS:
                path = runtime/'frida-site'/member
                storage.private_directory(path.parent)
                with archive.open(member) as source, os.fdopen(
                        storage.open_file(path, os.O_CREAT|os.O_EXCL|os.O_WRONLY), 'wb') as output:
                    digest = hashlib.sha256()
                    size = 0
                    while block := source.read(1024*1024):
                        size += len(block)
                        if size > 120*1024**2:
                            raise ValueError('Frida runtime member size exceeded')
                        output.write(block)
                        digest.update(block)
                    storage.flush_file(output)
                files[str(path.relative_to(runtime.parent))] = digest.hexdigest()
    return files


def trace_document(operation, identity, calls, digest=FIXTURE_SHA256):
    trace = dict(version=VERSION, job_id=operation, target_sha256=digest, guest_os='windows',
        collector='rea.frida.owned-fixture.v1', coverage={
            kind: dict(status='partial' if kind=='execution' else 'unavailable',
                       reason='One reviewed export only' if kind=='execution' else 'Outside the owned export hook')
            for kind in CATEGORIES}, events=[
                dict(id=f'call-{i}',time_ns=event['time_ns'],pid=identity['pid'],kind='execution',
                     data={k: event[k] for k in ('sequence','a','b','result')})
                for i,event in enumerate(calls,1)])
    validate_trace(trace,job_id=operation,target_sha256=digest,guest_os='windows')
    return trace


def verify_result(result, operation, digest=FIXTURE_SHA256):
    _, script_sha, version = script_pin(digest)
    trace = result['trace']
    target = result['target']
    validate_trace(trace,job_id=operation,target_sha256=digest,guest_os='windows')
    if (trace['collector']!='rea.frida.owned-fixture.v1' or trace['coverage']['execution']['status']!='partial'
            or any(trace['coverage'][kind]['status']!='unavailable' for kind in CATEGORIES if kind!='execution')
            or result['trace_sha256'] != fingerprint(trace)):
        raise ValueError('Frida trace digest mismatch')
    events = trace['events']
    observed = tuple((e['data']['a'],e['data']['b'],e['data']['result']) for e in events)
    expected=fixture_cases(digest)
    if (observed != expected or [e['data']['sequence'] for e in events] != [1,2,3]
            or any(e['kind']!='execution' or e['pid']!=target['pid']
                   or set(e['data'])!={'sequence','a','b','result'}
                   or any(type(value) is not int for value in e['data'].values()) for e in events)
            or result['fixture_results'] != [x[2] for x in expected]
            or result['post_detach_result'] != POST_DETACH):
        raise ValueError('Frida events differ from independently known fixture behavior')
    hook = result['hook']
    if digest in (SEMANTIC_SHA256,BRANCH_SHA256):
        verify_hook_address(hook)
    if (hook['module'].casefold() != 'input.exe' or hook['symbol'] != FUNCTION
            or type(hook['rva']) is not int or not 0<hook['rva']<65536
            or result['script_sha256']!=script_sha or result['script_version']!=version
            or result['frida_version']!=FRIDA_VERSION or result['coverage']!=dict(
                events=3,dropped=0,truncated=False,timed_out=False,script_errors=0)
            or result['cleanup']!=dict(script_unloaded=True,session_detached=True,
                    detached_reason='application-requested',process_exit_code=0,
                    process_exit_verified=True,post_detach_events=0)
            or not 0<result['attach_utc']<=result['detach_utc']
            or not re.fullmatch('[0-9a-f]{32}',result['job_id'])):
        raise ValueError('Incomplete Frida lifecycle, hook or cleanup evidence')


def validate_receipt(capabilities, document, receipt, body):
    from rea_task_store import RecoveryRequired
    try:
        provider = capabilities['providers']
        execution = receipt['execution']
        service = execution['service']
        event, = body['observations']
        payload = event['payload']
        provenance = payload['provenance']
        value = payload['result']
        digest = document['target_sha256']
        _, script_sha, _ = script_pin(digest)
        holdout = document['operation']=='analysis.'+HOLDOUT
        if holdout:
            if digest!=SEMANTIC_SHA256:
                raise ValueError('Independent oracle unavailable for this fixture')
            verify_holdout(value,document['operation_id'])
        else:
            verify_result(value,document['operation_id'],digest)
        target = value['target']
        helper = provenance['helper']['process_identity']
        # On a POSIX controller, the remote path still uses Windows separators.
        expected_path = ntpath.join(provider['runtime'], 'python.exe')
        identity = dict(run=document['run_id'],task=document['task_id'],
                        operation_id=document['operation_id'],worker_session=receipt['worker_session'])
        if (provider['provider']!='windows-native-frida' or provider['input_scope']!=SCOPE
                or provider['target_sha256']!=digest or document['parameters'] or provider['script_sha256']!=script_sha
                or payload['operation']!=(HOLDOUT if holdout else OPERATION)
                or payload['engine']!=('fixture' if holdout else 'frida')
                or event['kind']!=(HOLDOUT_KIND if holdout else KIND)
                or provenance['execution_host']!='windows-native-worker' or provenance['operation_identity']!=identity
                or provenance['runtime']!=provider['frida'] or provenance['limits']!=LIMITS
                or execution['code_identity']!=capabilities['execution']['code_identity']
                or execution['configuration_sha256']!=capabilities['execution']['configuration_sha256']
                or service!=capabilities['execution']['service'] or service!=provenance['service']
                or service['role']!='executor' or service['session_id']!=0
                or target['schema']!='rea.windows-process/1' or helper['schema']!='rea.windows-process/1'
                or target['pid']==helper['pid'] or helper['pid']!=provenance['helper']['pid']
                or any(p['sid']!=service['sid'] or p['session_id']!=0
                       or p['boot_guid']!=execution['process']['boot_guid'] for p in (target,helper))
                or target['image_path_sha256']!=provider['target_image_path_sha256']
                or helper['image_path_sha256']!=hashlib.sha256(expected_path.casefold().encode()).hexdigest()
                or provenance['helper']['exit_code']!=0
                or provenance['helper']['job_limits']!=dict(memory_bytes=LIMITS['memory_bytes'],
                       cpu_seconds=LIMITS['cpu_seconds'],wall_seconds=LIMITS['timeout'])
                or provenance['helper']['stderr_sha256']!=hashlib.sha256(b'').hexdigest()
                or not re.fullmatch('[0-9a-f]{64}',provenance['helper']['stdout_sha256'])
                or body['result']!=dict(payload,evidence_ref=event['id'])):
            raise ValueError('Frida operation, process, service or receipt mismatch')
    except (KeyError, TypeError, ValueError) as exc:
        raise RecoveryRequired('Frida receipt rejected: '+str(exc)) from exc


class WindowsFrida:
    def __init__(self, config, targets, root, platform):
        if len(targets)!=1 or not set(targets)<=set(FIXTURE_HASHES) or set(config)!={'runtime','frida'}:
            raise ValueError('Frida requires the reviewed fixture and sealed runtime')
        self.runtime = Path(config['runtime'])
        self.platform = platform
        self.scratch = platform.storage.private_directory(Path(root)/'frida-private')
        self.digest, = targets
        image = targets[self.digest]
        _, script_sha, _ = script_pin(self.digest)
        self.native_identity = dict(provider='windows-native-frida',input_scope=SCOPE,
            target_sha256=self.digest,script_sha256=script_sha,runtime=str(self.runtime),
            frida=config['frida'],target_image_path_sha256=hashlib.sha256(image.casefold().encode()).hexdigest())

    def register(self, registry):
        registry.register(Operation('analysis.'+OPERATION,'1',object_schema({}),self.execute,
            privilege=PRIVILEGE,effect='instrumentation',resource='owned-frida',
            discover=lambda master,invocation:dict(ready=master.digest==self.digest,input_scope=SCOPE),
            verification='Owned Job/birth identity, known export calls, detach event and exit',
            rollback='Owned Job cleanup; ambiguous detach remains unknown'))

        if self.digest==SEMANTIC_SHA256:
            registry.register(Operation('analysis.'+HOLDOUT,'1',object_schema({}),self.holdout,
                privilege=PRIVILEGE,effect='temporary',resource='owned-frida',
                discover=lambda master,invocation:dict(ready=master.digest==self.digest,input_scope=SCOPE),
                verification='Owned fixture stdin/stdout and process exit, without instrumentation',
                rollback='Owned Job cleanup; incomplete results are unknown'))

    def holdout(self, ctx, parameters):
        return self.execute(ctx,parameters,holdout=True)

    def execute(self, ctx, parameters, *, holdout=False):
        from rea_lab_worker import NativeOperationFailed
        if parameters:
            raise ValueError('Reviewed Frida operation takes no parameters')
        lifecycle = self.platform.lifecycle
        operation = ctx.operation_identity['operation_id']
        audit = []
        pending = bytearray()
        result = []
        def event(name, payload):
            lifecycle.store.event(operation,name,payload)
        def receive(chunk):
            pending.extend(chunk)
            while b'\n' in pending:
                line, rest = pending.split(b'\n',1)
                pending[:] = rest
                item = json.loads(line)
                if set(item)=={'audit','payload'} and item['audit'] in ('frida_owned_target','frida_attached','frida_cleanup'):
                    audit.append(item['audit'])
                    event(item['audit'],item['payload'])
                elif set(item)=={'result'} and not result:
                    result.append(item['result'])
                else:
                    raise ValueError('Unexpected Frida helper record')
        system = Path(os.environ['SystemRoot'])
        env = {key:str(self.scratch) for key in ('APPDATA','LOCALAPPDATA','USERPROFILE','TEMP','TMP')}
        env.update(SystemRoot=str(system),WINDIR=str(system),PATH=str(system/'System32'))
        helper = self.platform.processes.run_bounded(
            [str(self.runtime/'python.exe'),'-I','-S','-B',str(self.runtime/'app/rea_lab_frida_child.py'),
             str(ctx.path),operation,*(['--holdout'] if holdout else [])],
            cwd=self.scratch,env=env,check=ctx.check,on_stdout=receive,
            on_started=lambda identity:event('frida_helper_started',identity),**LIMITS)
        stdout, stderr = helper.pop('stdout'), helper.pop('stderr')
        if helper['exit_code'] or stderr or pending or len(result)!=1:
            raise RuntimeError('Frida helper or cleanup outcome unconfirmed; exit '+str(helper['exit_code']))
        value, = result
        if 'failure' in value:
            if audit[-1:]==['frida_cleanup'] and value.get('process_exit_verified') is True and value.get('attach_outcome_known') is True:
                raise NativeOperationFailed('Frida observation failed after owned cleanup: '+value['failure'])
            raise RuntimeError('Frida failure with unconfirmed cleanup')
        expected=['frida_owned_target','frida_cleanup'] if holdout else ['frida_owned_target','frida_attached','frida_cleanup']
        if audit != expected:
            raise ValueError('Frida lifecycle audit is incomplete')
        if holdout:
            verify_holdout(value,operation)
        else:
            verify_result(value,operation,self.digest)
        helper.update(stdout_sha256=hashlib.sha256(stdout).hexdigest(),stderr_sha256=hashlib.sha256(stderr).hexdigest())
        payload = dict(engine='fixture' if holdout else 'frida',operation=HOLDOUT if holdout else OPERATION,result=value,provenance=dict(target_sha256=ctx.master.digest,
            execution_host='windows-native-worker',service=lifecycle.execution_metadata(),operation_identity=ctx.operation_identity,
            helper=helper,runtime=self.native_identity['frida'],limits=LIMITS))
        ref = ctx.publish(HOLDOUT_KIND if holdout else KIND,payload)
        return dict(payload,evidence_ref=ref)

    def close(self):
        return True
