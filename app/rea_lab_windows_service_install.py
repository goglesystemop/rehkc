"""Owned REA service install/control/rollback. No system Python/LSA changes.

Only new ProgramData/REA-Lab-UUID profiles and REA[-Test-*] service names.
Uninstall removes service registrations, NEVER journals, receipts or runtime data.
"""
import argparse,hashlib,json,os
from pathlib import Path
import secrets,shutil,subprocess,sys,time,uuid
from rea_lab_platform import get_platform
from rea_lab_service_policy import service_names,validate_manifest,file_sha256
from rea_lab_scm import SCM,STOPPED,RUNNING,service_sid
from rea_lab_windows_security import privilege,apply_new_acl,read_verified,verify_acl
from rea_win32 import *
from rea_operations import canonical,fingerprint

from rea_lab_management_policy import DELEGATED, PROVISIONER, PRIVILEGES as MANAGEMENT_PRIVILEGES, operations as management_ops
from rea_lab_service_broker_policy import FIXTURE_EXE, SYSTEM, virtual_sid

PTH = b'Lib\nDLLs\n.\napp\n'


def runtime_sources(source, python_root, *, test, broker):
    for name in ('python.exe','python3.dll','python311.dll','vcruntime140.dll','vcruntime140_1.dll','LICENSE.txt'):
        yield python_root/name, Path(name)
    if broker:
        yield python_root/'python.exe', Path(FIXTURE_EXE)
    for directory in ('Lib','DLLs'):
        for path in sorted((python_root/directory).rglob('*')):
            if path.is_file() and not any(x in path.parts for x in ('site-packages','__pycache__','test','tests')):
                yield path, path.relative_to(python_root)
    for path in sorted((source/'app').glob('*.py')):
        yield path, Path('app')/path.name
    if test:
        for name in ('windows_service_fixture.py','windows_service_child.py'):
            yield source/'tests'/name, Path('tests')/name


def management_runtime_pin(source, python_root):
    """Operator-side inventory for a reviewed offline package. Approval pins this digest."""
    files = {str(Path('runtime')/relative): file_sha256(path)
             for path, relative in runtime_sources(Path(source), Path(python_root), test=True, broker=True)}
    files['runtime\\python311._pth'] = hashlib.sha256(PTH).hexdigest()
    return fingerprint(files)


class PartialInstallError(RuntimeError):
    def __init__(self,message,root):super().__init__(message);self.root=str(root)
def write_private(path,data):
    storage=get_platform().storage
    with os.fdopen(storage.open_file(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY),'wb') as f:f.write(data);storage.flush_file(f)
def save_state(root,state):
    storage=get_platform().storage;path=Path(root)/'client/install-state.json'
    temporary,stream=storage.temporary_file(path.parent,prefix='install-')
    try:
        with stream:stream.write(canonical(state).encode());storage.flush_file(stream)
        storage.atomic_replace(temporary,path)
    finally:temporary.unlink(missing_ok=True)
def service_binary(root,name,role,manifest_sha):
    return subprocess.list2cmdline([str(Path(root)/'runtime/python.exe'),'-I','-S','-B',str(Path(root)/'runtime/app/rea_lab_windows_service.py'),
        '--name',name,'--role',role,'--manifest',str(Path(root)/'manifest.json'),'--manifest-sha256',manifest_sha])

def install(source,python_root,target,*,pair,automatic=False,drain_seconds=5,fail_after=None,ida_profile=None,tshark_profile=None,frida_wheel=None,package_test=None,broker_test=None,management=None,portable=None,debugger_archive=None,procmon_probe=None):
    management_profile = management['profile'] if management is not None else None
    provision = management_profile == PROVISIONER
    broker=broker_test is not None or provision or procmon_probe is not None
    names=service_names(pair,broker=broker);test=pair!='REA-Lab'
    if sum(x is not None for x in (ida_profile,tshark_profile,frida_wheel,package_test,broker_test,management,portable,procmon_probe))>1 or (not test and (frida_wheel is not None or package_test is not None)):
        raise ValueError('Each experimental backend requires a separate isolated service profile')
    if procmon_probe is not None:
        from rea_procmon import PROBE_PROFILE, PROBE, KIND, verify_runtime_files
        if not test or automatic or Path(target).read_bytes()!=b'REA W5-C compatibility enrollment':
            raise PermissionError('Explicit isolated Procmon compatibility enrollment required')
        if sys.getwindowsversion().build!=19045 or __import__('struct').calcsize('P')!=8:
            raise PermissionError('Procmon compatibility profile is enrolled only for Windows10 build19045 x64')
        verify_runtime_files((Path(procmon_probe)/'Procmon64.exe').read_bytes(),(Path(procmon_probe)/'Procmon401.sys').read_bytes())
    if debugger_archive is not None and (not test or automatic or frida_wheel is None):
        raise ValueError('W5-A requires a fresh isolated debugger and Frida enrollment')
    if management is not None and (not test or automatic or not management_ops(management_profile)
            or Path(target).read_bytes() != b'REA W4-C enrollment placeholder'):
        raise ValueError('Explicit isolated W4-C enrollment required')
    if provision:
        from rea_lab_management_policy import validate_enrollment
        grant = management['grant']
        validate_enrollment(management['machine_id'], pair, grant, management['recipe'], management['delegated_pair'])
        if not grant['not_before'] <= time.time() < grant['expires']:
            raise PermissionError('Management grant not active for enrollment')
    if broker_test is not None:
        from rea_lab_service_broker_policy import PROFILE as BROKER_PROFILE, OPERATIONS as BROKER_OPS, PRIVILEGE as BROKER_PRIV, request_for as service_request
        if automatic or broker_test not in ('normal','cut_create') or Path(target).read_bytes()!=b'REA W4-B enrollment placeholder':
            raise ValueError('Explicit manual broker test enrollment required')
    if package_test is not None:
        from rea_lab_windows_admin import PROFILE as PACKAGE_PROFILE, OPERATIONS as PACKAGE_OPERATIONS, PRIVILEGE as PACKAGE_PRIVILEGE, request_for, test_faults
        test_faults(package_test)
        if automatic or Path(target).read_bytes()!=b'REA W4-A enrollment placeholder':
            raise ValueError('Only a fresh manual W4-A test enrollment is allowed')
    if fail_after and not test:raise ValueError('Failure injection is isolated-test only')
    storage=get_platform().storage;operator=process_sid();source=Path(source).resolve(strict=True);python_root=Path(python_root).resolve(strict=True)
    limit = 64 * 1024**2
    if tshark_profile is not None:
        from rea_lab_tshark import validate_profile
        from rea_pcap import MAX_BYTES
        if not test or ida_profile is not None:
            raise ValueError('TShark requires an isolated capture-only service profile')
        validate_profile(tshark_profile)
        limit = MAX_BYTES
    if frida_wheel is not None:
        from rea_lab_frida import FIXTURE_HASHES, FRIDA_VERSION, WHEEL_SHA256, PRIVILEGE, stage_wheel
        from rea_semantic_fixture import SHA256 as SEMANTIC_SHA256, PROFILE as SEMANTIC_PROFILE, HOLDOUT
        limit=65536
    if portable is not None:
        from rea_lab_portable_policy import PE_LIMIT
        limit=PE_LIMIT
    with Path(target).open('rb') as stream:
        data = stream.read(limit + 1)
    if portable is not None:
        from rea_lab_portable_policy import PROFILE as PORTABLE_PROFILE, OPERATIONS as PORTABLE_OPS, ANALYSIS as PORTABLE_ANALYSIS, PRIVILEGE as PORTABLE_PRIV, request_for as portable_request
        from rea_lab_windows_portable import pe_header
        if (not test or automatic or len(data)>PE_LIMIT
                or portable!=portable_request(portable['machine_id'],portable['grant'],portable['catalog']['id'],
                                              hashlib.sha256(data).hexdigest())):
            raise PermissionError('Explicit enrolled portable PE profile required')
        pe_header(data)
    if len(data) > limit:
        raise ValueError('Approved input exceeds the profile byte budget')
    sha=hashlib.sha256(data).hexdigest();root=Path(os.environ['ProgramData'])/('REA-Lab-'+uuid.uuid4().hex)
    if frida_wheel is not None and sha not in FIXTURE_HASHES:
        raise ValueError('Only the reviewed Frida fixture SHA256 is approved')
    from rea_x64dbg import FIXTURE_SHA256 as BRANCH_SHA256, OPERATION as DEBUG_OP, PROFILE as DEBUG_PROFILE, stage as stage_debugger
    from rea_x64dbg_advanced import SHA256 as ADVANCED_SHA256, OPERATION as ADVANCED_OP
    if frida_wheel is not None and (sha in (BRANCH_SHA256,ADVANCED_SHA256)) != (debugger_archive is not None):
        raise ValueError('W5-A fixture and debugger runtime must be enrolled together')
    if tshark_profile is not None:
        from rea_pcap import inspect_capture
        inspect_capture(data)
    if ida_profile is not None:
        if not test:raise ValueError('IDA rollout requires separate versioned test services; no implicit production migration')
        from rea_lab_windows_backend import validate_ida_profile
        validate_ida_profile(ida_profile,{sha:str(target)})
    state=dict(schema='rea.service-install-state/1',root=str(root),pair=pair,installer_sid=operator,created=[],binaries={},phase='staging')
    if broker:state['broker']=True
    with SCM(install=True) as scm:
        for name in names.values():
            try:scm.configuration(name)
            except FileNotFoundError:pass
            else:raise FileExistsError('Existing service refused; no takeover: '+name)
        storage.private_directory(root);storage.private_directory(root/'client');save_state(root,state)
        try:
            runtime=storage.private_directory(root/'runtime');files={}
            def copy_file(src,dst):
                storage.private_directory(dst.parent)
                with open(src,'rb') as stream:raw=stream.read(64*1024**2+1)
                if len(raw)>64*1024**2:raise ValueError('Runtime file budget exceeded')
                expected=hashlib.sha256(raw).hexdigest();write_private(dst,raw)
                if file_sha256(dst)!=expected or file_sha256(src)!=expected:raise ValueError('Source/dependency changed while staging')
                files[str(dst.relative_to(root))]=expected
            total_bytes = 0
            for src, relative in runtime_sources(source, python_root, test=test, broker=broker):
                if provision:
                    total_bytes += src.stat().st_size
                    budget = management['grant']['budget']
                    if (total_bytes + len(PTH) > budget['max_staged_bytes']
                            or shutil.disk_usage(root).free - src.stat().st_size < budget['min_free_bytes']):
                        raise ValueError('Approved runtime staging exceeds disk budget')
                copy_file(src,runtime/relative)
            frida=None
            if frida_wheel is not None:
                staged=stage_wheel(Path(frida_wheel),runtime,storage)
                files.update(staged)
                frida=dict(runtime=str(runtime),frida=dict(version=FRIDA_VERSION,wheel_sha256=WHEEL_SHA256,files=staged))
            if debugger_archive is not None:
                debug_root=runtime/'x64dbg'
                debug_files=stage_debugger(Path(debugger_archive),debug_root,storage)
                files.update({str((debug_root/name).relative_to(root)):digest for name,digest in debug_files.items()})
            if procmon_probe is not None:
                for name in ('Procmon64.exe','Procmon401.sys'):
                    copy_file(Path(procmon_probe)/name,runtime/'procmon'/name)
            write_private(runtime/'python311._pth',PTH);files['runtime\\python311._pth']=file_sha256(runtime/'python311._pth')
            if provision and fingerprint(files) != management['recipe']['runtime_sha256']:
                raise PermissionError('Staged runtime differs from operator-approved package closure')
            for role,name in names.items():
                binary=service_binary(root,name,role,'0'*64);state['binaries'][role]=[binary];save_state(root,state)
                scm.create(name,binary,system=broker and role=='executor');state['created'].append(name);save_state(root,state)
            state['phase']='services_created';save_state(root,state)
            if fail_after=='services':raise RuntimeError('Intentional isolated partial-install test')
            roles={role:dict(name=name,account='NT SERVICE\\'+name,sid=virtual_sid(name) if broker and role=='executor' else service_sid(name)) for role,name in names.items()}
            if broker:
                fixture_sid=virtual_sid(pair+'-Fixture')
                roles['executor'].update(account='LocalSystem',sid=SYSTEM,service_sid=virtual_sid(names['executor']))
                active=storage.private_directory(root/'active')
                active_identity=storage.package_directory(active)
                active_identity.pop('acl')
            if len({x['sid'] for x in roles.values()})!=2:raise ValueError('Distinct service SIDs required')
            for role in roles:storage.private_directory(root/role);storage.private_directory(root/role/'state')
            probe=secrets.token_hex(32).encode();client=secrets.token_hex(32).encode()
            for role in roles:write_private(root/role/'probe.key',probe)
            write_private(root/'executor/operator.key',client);write_private(root/'client/operator.key',client)
            input_name='input.exe' if frida is not None or portable is not None else 'input.dat'
            from rea_lab_store import LabStore
            enrolled_machine = management['machine_id'] if management is not None else portable['machine_id'] if portable else None
            store=LabStore(root/'executor/state',machine_id=enrolled_machine);worker=store.worker_id;machine=store.machine_id;store.close()
            if package_test is not None:
                request=request_for(machine)
                data=canonical(request).encode();sha=hashlib.sha256(data).hexdigest()
            if broker_test is not None:
                request=service_request(machine,pair,root,files,int(time.time())+1800)
                data=canonical(request).encode();sha=hashlib.sha256(data).hexdigest()
            if provision:
                from rea_lab_management_policy import request_for
                request=request_for(machine,pair,root,files,management['grant'],management['recipe'],management['delegated_pair'])
                delegate_sid=request['catalog']['manager_sid']
                management=dict(profile=management_profile,request=request,active_identity=active_identity,owner=operator,
                                runtime_readers=[roles['control']['sid'],fixture_sid,delegate_sid],test=management['test'])
                shared=storage.private_directory(root/'handoff')
                write_private(shared/'runtime.json',canonical(files).encode())
                write_private(shared/'gate',b'')
            if management_profile == DELEGATED:
                request=management['request']
                if roles['executor']['sid']!=request['catalog']['manager_sid'] or pair!=request['delegated_pair']:
                    raise PermissionError('Delegated service account differs from management enrollment')
                management={key:value for key,value in management.items() if key!='machine_id'}
            if management is not None:
                data=canonical(request).encode();sha=hashlib.sha256(data).hexdigest()
            write_private(root/'executor'/input_name,data);write_private(root/'client'/input_name,data)
            executor_endpoint=get_platform().channel.executor_endpoint(root/'executor/state')
            control_endpoint=get_platform().channel.control_endpoint(root/'control/state',worker)
            operations=['lab.file.sha256']+(['lab.fixture.wait1','lab.fixture.wait2','lab.fixture.wait3','lab.fixture.delay','lab.fixture.release','lab.fixture.peer_denied','lab.fixture.acl_probe'] if test and ida_profile is None and tshark_profile is None and frida is None else [])
            if ida_profile is not None:
                from rea_ida import IDA_OPERATIONS
                operations+=['analysis.'+name for name in IDA_OPERATIONS]
            if tshark_profile is not None:
                from rea_lab_tshark import OPERATION
                operations.append('analysis.' + OPERATION)
            if frida is not None:
                from rea_lab_frida import OPERATION
                operations.append('analysis.'+OPERATION)
                if sha==SEMANTIC_SHA256:operations.append('analysis.'+HOLDOUT)
                if debugger_archive is not None:operations.append('analysis.'+(ADVANCED_OP if sha==ADVANCED_SHA256 else DEBUG_OP))
            if package_test is not None:operations=list(PACKAGE_OPERATIONS)
            if broker_test is not None:operations=list(BROKER_OPS)
            if management is not None:operations=list(management_ops(management_profile))
            if portable is not None:operations=[*PORTABLE_OPS,PORTABLE_ANALYSIS]
            if procmon_probe is not None:operations=[PROBE]
            executor=dict(root=str(root/'executor/state'),targets={sha:str(root/'executor'/input_name)},clients={
                'control':dict(token_file=str(root/'executor/probe.key'),realm='control',targets=[],operations=[],control_audit=True),
                'operator':dict(token_file=str(root/'executor/operator.key'),realm='operator',targets=[sha],operations=operations,diagnostics=True)},
                fixture_root=str(root/'executor'))
            if debugger_archive is not None:
                executor['clients']['operator']['resource_reconcile']=True
            if package_test is not None:
                executor['package']=dict(request=request,test_faults=package_test)
                executor['clients']['operator']['privileges']=[PACKAGE_PRIVILEGE]
            if broker_test is not None:
                executor['broker']=dict(request=request,active_identity=active_identity,owner=operator,
                                        runtime_readers=[roles['control']['sid'],fixture_sid],test=broker_test)
                executor['clients']['operator']['privileges']=[BROKER_PRIV]
                executor['clients']['operator']['schema']='rea.service-management-grant/1'
            if management is not None:
                executor['management']=management
                executor['clients']['operator']['privileges']=[MANAGEMENT_PRIVILEGES[management_profile]]
                executor['clients']['operator']['schema']='rea.service-management-grant/1'
            if portable is not None:
                executor['portable']=portable
                executor['clients']['operator']['privileges']=['user',PORTABLE_PRIV]
            if ida_profile is not None:executor['ida']=ida_profile
            if tshark_profile is not None:executor['tshark']=tshark_profile
            if frida is not None:
                executor['frida']=frida
                executor['clients']['operator']['privileges']=['user',PRIVILEGE]
            if debugger_archive is not None:
                executor['debugger']=dict(runtime=str(debug_root),files=debug_files)
            if procmon_probe is not None:
                executor['procmon_probe']=dict(runtime=str(runtime/'procmon'),expires_utc=int(time.time())+1800)
                executor['clients']['operator']['privileges']=['probe_procmon_driver']
            from rea_lab_execution import configuration_identity
            executor_identity=configuration_identity(executor)
            roles['executor']['configuration_sha256']=executor_identity
            control=dict(root=str(root/'control/state'),endpoint=control_endpoint,executor_name=names['executor'],executor_sid=roles['executor']['sid'],
                executor_configuration_sha256=executor_identity,probe=dict(endpoint=executor_endpoint,client_id='control',token_file=str(root/'control/probe.key'),
                    expected_worker_id=worker,expected_server_sid=roles['executor']['sid']))
            for role,config in (('executor',executor),('control',control)):
                path=root/role/'server.json';raw=canonical(config).encode();write_private(path,raw)
                roles[role].update(config=str(path),config_sha256=hashlib.sha256(raw).hexdigest())
            profile=dict(endpoint=control_endpoint,client_id='operator',token_file=str(root/'client/operator.key'),expected_worker_id=worker,expected_server_sid=roles['control']['sid'])
            write_private(root/'client/client.json',canonical(profile).encode())
            manifest=dict(schema='rea.windows-services/1',root=str(root),pair=pair,test_profile=test,roles=roles,installer_sid=operator,client_sid=operator,
                files=files,drain_seconds=drain_seconds,startup_delay_seconds=1 if test else 0,source_input_sha256=sha,
                runtime_source='existing approved Python snapshot, excluding site-packages; source/dependency SHA256 verified',automatic=automatic,
                dependency_policy='soft readiness dependency; no SCM hard dependency blocking independent executor stop')
            if ida_profile is not None:manifest['analysis_profile']='ida-read-v1'
            if tshark_profile is not None:manifest['analysis_profile']='tshark-offline-v1'
            if frida is not None:manifest['analysis_profile']=SEMANTIC_PROFILE if sha==SEMANTIC_SHA256 else 'frida-owned-v1'
            if debugger_archive is not None:manifest['analysis_profile']=DEBUG_PROFILE
            if package_test is not None:manifest['analysis_profile']=PACKAGE_PROFILE
            if portable is not None:manifest['analysis_profile']=PORTABLE_PROFILE
            if broker_test is not None:manifest['analysis_profile']=BROKER_PROFILE
            if procmon_probe is not None:manifest['analysis_profile']=PROBE_PROFILE
            if broker:manifest['fixture_sid']=fixture_sid
            if management is not None:manifest['analysis_profile']=management_profile
            if provision:manifest['delegate_sid']=delegate_sid
            validate_manifest(manifest);raw=canonical(manifest).encode();write_private(root/'manifest.json',raw);digest=hashlib.sha256(raw).hexdigest()
            state.update(manifest_sha256=digest,roles=roles,phase='sealing');save_state(root,state)
            # Only THIS freshly-created tree. Never modify W2b-A or other services.
            with privilege('SeRestorePrivilege'):
                for role in roles:
                    paths=list((root/role).rglob('*'))+[root/role]
                    for path in sorted(paths,key=lambda p:len(p.parts),reverse=True):
                        if path.is_symlink() or path.stat().st_file_attributes&0x400:raise PermissionError('Reparse point in new service profile')
                        apply_new_acl(path,roles[role]['sid'])
                readers=[r['sid'] for r in roles.values()]
                if broker:
                    readers.append(fixture_sid)
                    apply_new_acl(active,fixture_sid,[delegate_sid] if provision else [])
                if provision:
                    readers.append(delegate_sid)
                    for path in (shared/'gate', shared/'runtime.json', shared):
                        apply_new_acl(path,operator,[delegate_sid])
                for path in sorted(list(runtime.rglob('*'))+[runtime,root/'manifest.json',root],key=lambda p:len(p.parts),reverse=True):
                    apply_new_acl(path,operator,readers)
            for role,name in names.items():
                binary=service_binary(root,name,role,digest);state['binaries'][role].append(binary);save_state(root,state)
                scm.configure(name,binary,automatic=automatic,control=role=='control',recovery=not ((provision or procmon_probe is not None) and role=='executor'),
                              **({'driver_probe':True} if procmon_probe is not None and role=='executor' else {}))
            state['phase']='installed';save_state(root,state)
            owned=OwnedServices(root);owned.verify_runtime()
            installed = dict(root=str(root),manifest_sha256=digest,roles=roles,client_profile=str(root/'client/client.json'),
                             target=str(root/'client'/input_name),automatic=automatic)
            if provision:
                installed['delegate_enrollment'] = dict(management, profile=DELEGATED, machine_id=machine)
            return installed
        except BaseException as exc:
            state.update(phase='partial',error=type(exc).__name__+': '+str(exc));save_state(root,state)
            raise PartialInstallError('New REA partial install retained at '+str(root)+'; rollback removes owned service registrations only',root) from exc

class OwnedServices:
    def __init__(self,root):
        self.root=get_platform().storage.path(root)
        if self.root.parent!=Path(os.environ['ProgramData']) or not __import__('re').fullmatch('REA-Lab-[a-f0-9]{32}',self.root.name):raise ValueError('Owned REA ProgramData install required')
        raw=get_platform().secrets.read_file(self.root/'client/install-state.json',1024*1024);self.state=json.loads(raw)
        self.names=service_names(self.state['pair'],broker=self.state.get('broker') is True)
        if self.state['installer_sid']!=process_sid() or self.state['root']!=str(self.root):raise PermissionError('Installer identity/root mismatch')
        self.manifest=None
        if 'manifest_sha256' in self.state:
            raw=Path(self.root/'manifest.json').read_bytes()
            if hashlib.sha256(raw).hexdigest()!=self.state['manifest_sha256']:raise ValueError('Owned manifest hash mismatch')
            self.manifest=validate_manifest(json.loads(raw))
    def verify(self,role):
        # Durable create intent covers a crash between CreateService success and
        # recording its return. Exact UUID-root image/account pins still apply.
        if role not in self.state['binaries']:raise PermissionError('Service creation was not intended by this install')
        with SCM() as scm:cfg=scm.configuration(self.names[role])
        account='LocalSystem' if self.state.get('broker') and role=='executor' else 'NT SERVICE\\'+self.names[role]
        if cfg['binary'] not in self.state['binaries'][role] or cfg['account']!=account or cfg['type']!=0x10:
            raise PermissionError('Owned SCM registration changed; refusing control/delete')
        return cfg
    def verify_runtime(self):
        if self.manifest is None:raise ValueError('No sealed runtime')
        owner=self.manifest['installer_sid'];readers=[r['sid'] for r in self.manifest['roles'].values()]
        if self.state.get('broker'):readers.append(self.manifest['fixture_sid'])
        if 'delegate_sid' in self.manifest:readers.append(self.manifest['delegate_sid'])
        for name,sha in self.manifest['files'].items():
            limit=120*1024**2 if (self.manifest.get('analysis_profile') in ('frida-owned-v1','frida-semantic-v1','x64dbg-owned-v1') and Path(name).parts==
                ('runtime','frida-site','frida','_frida.pyd')) else 64*1024**2
            if hashlib.sha256(read_verified(self.root/name,owner,readers,max_bytes=limit)).hexdigest()!=sha:
                raise ValueError('Pinned runtime/source mismatch: '+name)
        with privilege('SeBackupPrivilege'):
            for value in self.manifest['roles'].values():
                if hashlib.sha256(read_verified(value['config'],value['sid'],backup=True)).hexdigest()!=value['config_sha256']:raise ValueError('Pinned private role configuration mismatch')
        return True
    def start(self,role):
        self.verify(role);self.verify_runtime()
        with SCM() as scm:scm.start(self.names[role]);return scm.wait(self.names[role],RUNNING)
    def stop(self,role):
        self.verify(role)
        with SCM() as scm:
            deadline=time.monotonic()+135;transitions=[]
            while True:
                status=scm.status(self.names[role]);transitions.append(status)
                if status['state']==STOPPED:return dict(status=status,transitions=transitions)
                if status['state']==RUNNING:scm.stop(self.names[role])
                if time.monotonic()>deadline:raise TimeoutError('Owned service did not drain/stop')
                time.sleep(.1)
    def restart(self,role):
        stopped=self.stop(role);started=self.start(role);return dict(stopped=stopped,started=started)
    def status(self):
        with SCM() as scm:return {role:dict(configuration=self.verify(role),status=scm.status(name)) for role,name in self.names.items()}
    def crash_for_test(self,role):
        if self.manifest is None or not self.manifest['test_profile']:raise PermissionError('Crash injection is isolated-test only')
        self.verify(role)
        from rea_lab_windows_process import birth
        with SCM() as scm:status=scm.status(self.names[role])
        if status['state']!=RUNNING:raise ValueError('Only a running owned test service can be cut')
        h=handle(OpenProcess(0x101001,False,status['pid']))
        try:
            identity=birth(h,status['pid']);expected=self.manifest['roles'][role]['sid']
            image=hashlib.sha256(str(self.root/'runtime/python.exe').casefold().encode()).hexdigest()
            if identity['sid']!=expected or identity['image_path_sha256']!=image:raise PermissionError('Owned service process identity mismatch')
            terminate=api(K,'TerminateProcess',w.BOOL,[HANDLE,w.UINT]);checked(terminate(h,1067));checked(Wait(h,10000)==0)
            return identity
        finally:Close(h)
    def uninstall(self):
        result=[]
        for role in ('control','executor'):
            if role not in self.state['binaries']:continue
            try:
                self.verify(role)
                self.stop(role)
                with SCM() as scm:
                    scm.delete(self.names[role])
                result.append(self.names[role])
            except FileNotFoundError:continue
        return dict(removed=result,evidence_preserved=True,root=str(self.root))

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=['install','status','start','stop','restart','uninstall','verify'])
    p.add_argument('--root',type=Path);p.add_argument('--source',type=Path);p.add_argument('--python-root',type=Path);p.add_argument('--target',type=Path)
    p.add_argument('--pair',default='REA-Lab');p.add_argument('--role',choices=['executor','control']);p.add_argument('--automatic',action='store_true')
    profiles = p.add_mutually_exclusive_group()
    profiles.add_argument('--ida-profile',type=Path,help='Trusted loopback/target/instance pins; isolated service profile only')
    profiles.add_argument('--tshark-profile',type=Path,help='Trusted TShark executable/hash/version pins; isolated capture profile only')
    profiles.add_argument('--frida-wheel',type=Path,help='Pinned wheel for isolated owned-process Frida profile only')
    a=p.parse_args()
    if a.action=='install':value=install(a.source,a.python_root,a.target,pair=a.pair,automatic=a.automatic,
        ida_profile=json.loads(a.ida_profile.read_text()) if a.ida_profile else None,
        tshark_profile=json.loads(a.tshark_profile.read_text()) if a.tshark_profile else None,frida_wheel=a.frida_wheel)
    else:
        owned=OwnedServices(a.root)
        value=owned.status() if a.action=='status' else owned.verify_runtime() if a.action=='verify' else owned.uninstall() if a.action=='uninstall' else getattr(owned,a.action)(a.role)
    print(json.dumps(value,indent=2))


def enroll_management(source, python_root, target, machine, grant, recipe, *, test='normal'):
    """Install matching stopped SCM roles for one package under an operator grant."""
    from rea_lab_management_policy import validate_grant, validate_recipe
    validate_grant(grant)
    validate_recipe(recipe)
    scope = grant['machines'].get(machine)
    if not scope:
        raise PermissionError('Machine outside operator management grant')
    prefix = scope['service_prefix']
    pair = prefix + uuid.uuid4().hex[8:]
    delegated_pair = 'REA-Test-' + uuid.uuid4().hex
    high = None
    try:
        high = install(source, python_root, target, pair=pair, drain_seconds=20,
                       management=dict(profile=PROVISIONER, machine_id=machine, grant=grant, recipe=recipe,
                                       delegated_pair=delegated_pair, test=test))
        low = install(source, python_root, target, pair=delegated_pair, drain_seconds=20,
                      management=high['delegate_enrollment'])
    except PartialInstallError as exc:
        try:
            OwnedServices(exc.root).uninstall()
        finally:
            if high is not None:
                OwnedServices(high['root']).uninstall()
        raise
    return high, low


if __name__=='__main__':main()
