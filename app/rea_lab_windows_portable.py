"""Private Windows portable preparation over the existing LabStore and Job owner."""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import struct
import sys

from rea_lab_portable_policy import (
    ANALYSIS, HEALTH, INSPECT, INSTALL, KIND, OPERATIONS, PACKAGE_KIND, PE_LIMIT, PRIVILEGE,
    ROLLBACK, SCOPE, STAGE, VERIFY, admit, members, request_for, schema, verified_archive,
)
from rea_lab_tshark import pinned_read
from rea_lab_windows_admin import WindowsPackage
from rea_mcp_http import decode_json
from rea_operations import Operation, fingerprint
from rea_task_store import RecoveryRequired

LIMITS = dict(timeout=25,stdout_bytes=192*1024,stderr_bytes=16384,memory_bytes=384*1024**2,
              cpu_seconds=18,max_processes=1)


def pe_header(data):
    if len(data)<64 or data[:2]!=b'MZ':
        raise ValueError('Approved input is not PE')
    offset = struct.unpack_from('<I',data,0x3c)[0]
    if offset > len(data)-26 or data[offset:offset+4]!=b'PE\0\0':
        raise ValueError('Invalid PE signature')
    machine,count = struct.unpack_from('<HH',data,offset+4)
    if machine!=0x8664 or not 1<=count<=96 or struct.unpack_from('<H',data,offset+24)[0]!=0x20b:
        raise ValueError('Expected approved x64 PE32+ input')
    return dict(machine=machine,sections=count,format='PE32+')


def parse_manalyze(raw, expected):
    value=decode_json(raw)
    if not isinstance(value,dict) or len(value)!=1:
        raise ValueError('Manalyze must describe one approved file')
    item=next(iter(value.values()))
    if not isinstance(item,dict):
        raise ValueError('Invalid Manalyze PE result')
    pe=item.get('PE Header',{})
    sections=item.get('Sections',{})
    if (not isinstance(pe,dict) or not isinstance(sections,dict)
            or not re.fullmatch(r'(?:IMAGE_FILE_MACHINE_)?AMD64',str(pe.get('Machine')),re.I)
            or pe.get('NumberofSections') not in (expected['sections'],str(expected['sections']))
            or len(sections)!=expected['sections']):
        raise ValueError('Manalyze machine/sections disagree with independent PE header: '+str(value)[:650])
    return dict(format=expected['format'],machine=pe['Machine'],section_count=len(sections),
                section_names=list(sections),details=item)


class WindowsPortable(WindowsPackage):
    def __init__(self, config, backend):
        self.platform = backend
        self.storage = backend.storage
        self.store = backend.lifecycle.store
        self.request = config['portable']
        self.catalog = self.request['catalog']
        self.target = self.request['target_sha256']
        if (backend.name!='windows-native-service' or self.store is None or set(config['targets'])!={self.target}
                or self.request!=request_for(self.store.machine_id,self.request['grant'],self.catalog['id'],self.target)
                or platform.machine().upper()!=self.catalog['architecture']
                or sys.getwindowsversion().build<self.catalog['minimum_windows_build']):
            raise PermissionError('Portable package does not match approved Worker or Windows platform')
        self.root=self.storage.private_directory(Path(config['root'])/'portable')
        self.stage=self.storage.private_directory(self.root/'stage')
        self.scratch=self.storage.private_directory(self.root/'scratch')
        self.active=self.root/'active'
        self.quarantine=self.root/'quarantine'
        plugins=self.storage.private_directory(self.scratch/'disabled-plugins')
        system=Path(os.environ['SystemRoot'])
        self.env={key:str(self.scratch) for key in ('APPDATA','LOCALAPPDATA','USERPROFILE','TEMP','TMP','MANALYZE_CACHE_DIR')}
        self.env.update(SystemRoot=str(system),WINDIR=str(system),PATH=str(system/'System32'),
                        MANALYZE_PLUGIN_DIR=str(plugins),MANALYZE_CONFIG_DIR=str(self.active),
                        MANALYZE_DATA_DIR=str(self.active))
        self.native_identity=dict(provider='windows-portable-cli',input_scope=SCOPE,request=self.request,
            request_sha256=fingerprint(self.request),backend=self.catalog['backend'])

    def register(self, registry):
        for operation in (*OPERATIONS, ANALYSIS):
            def handler(ctx, params, name=operation):
                return self.execute(ctx,name,params)
            registry.register(Operation(operation,'1',schema(self.request,operation),handler,
                privilege='user' if operation==ANALYSIS else PRIVILEGE,
                effect='read' if operation in (INSPECT, VERIFY) else 'temporary',resource=operation,max_attempts=1,
                discover=lambda master,inv:dict(ready=master.digest==self.target),
                verification='approved portable release, private NTFS ownership, typed and independently validated output',
                rollback='retain only journal-owned package files in quarantine'))

    def publish(self, ctx, operation, state, **details):
        row=dict(schema='rea.windows-portable-observation/1',state=state,operation=operation,tool=self.catalog,
            provenance=dict(target_sha256=self.target,operation_identity=ctx.operation_identity,
                machine_id=self.store.machine_id,worker_id=self.store.worker_id,
                service=self.platform.lifecycle.execution_metadata(),grant_sha256=fingerprint(self.request['grant'])),**details)
        ref=ctx.publish(KIND if operation==ANALYSIS else PACKAGE_KIND,row)
        return dict(row,evidence_ref=ref)

    def blob(self, directory, path, raw, digest, ctx):
        self.storage.private_directory(directory)
        if path.exists():
            raise RecoveryRequired('Portable object already exists without this operation receipt')
        return self.put(directory,path,raw,digest,ctx.check,budget=max(1,len(raw)))[1]

    def previous(self, run, name):
        if not name.startswith(STAGE+'/'):
            return super().previous(run,name)
        with self.store.lock:
            found=self.store.db.execute('SELECT id FROM lab_operations WHERE run=? AND task=?',(run,name)).fetchone()
        if not found:
            raise RecoveryRequired('Portable staged part has no receipt')
        row=self.store.operation(found[0])
        if row['realm']!='operator' or row['input']['operation']!=STAGE or row['input']['target_sha256']!=self.target:
            raise RecoveryRequired('Portable stage predecessor mismatch')
        return row

    def parts(self, run):
        return [self.stage/run/f'{i:04}.part' for i in range(len(self.catalog['chunks']))]

    def archive(self, run):
        raw = b''.join(self.check_file(p,sha,self.catalog['bytes'])[0]
                       for p,sha in zip(self.parts(run),self.catalog['chunks']))
        return verified_archive(self.catalog,raw)

    def observed_install(self):
        with self.store.lock:
            found=self.store.db.execute('SELECT id FROM lab_operations WHERE task=? ORDER BY rowid LIMIT 1',(INSTALL,)).fetchone()
        if not found:
            raise RecoveryRequired('Portable installation has no journal owner')
        row=self.store.operation(found[0])
        witnesses=[v for v in self.observations(row) if v['state']=='install_owned']
        if (len(witnesses)!=1 or row['input']['target_sha256']!=self.target
                or row['state'] not in ('completed','unknown')):
            raise RecoveryRequired('Portable installation ownership is not established')
        return row,witnesses[0]['directory_identity']

    def check_tree(self, root, identity, run, *, complete):
        if self.storage.package_directory(root)!=identity:
            raise PermissionError('Portable directory identity/ACL changed')
        with self.archive(run) as archive:
            approved=members(archive,self.catalog)
            files={}
            expected_dirs={str(Path(name).parent).replace('\\','/') for name in approved if '/' in name}
            for path in root.rglob('*'):
                name=path.relative_to(root).as_posix()
                if path.is_symlink() or path.stat().st_file_attributes&0x400:
                    raise PermissionError('Unexpected reparse point in portable package')
                if path.is_dir():
                    if not any(d==name or d.startswith(name+'/') for d in expected_dirs):
                        raise PermissionError('Foreign directory in portable package')
                    continue
                if name not in approved:
                    raise PermissionError('Foreign file in portable package')
                content=archive.read(approved[name])
                files[name]=self.check_file(path,hashlib.sha256(content).hexdigest(),max(1,len(content)))[1]['sha256']
            if complete and set(files)!=set(approved):
                raise RecoveryRequired('Portable package closure is incomplete')
        return files

    def native(self, ctx, arguments):
        if self.catalog['id']!='manalyze':
            raise RecoveryRequired('No registered CLI backend for this catalog entry')
        with pinned_read(self.storage,self.active/self.catalog['executable'],8*1024**2,private=True) as (exe, raw):
            if hashlib.sha256(raw).hexdigest()!=self.catalog['executable_sha256']:
                raise PermissionError('Pinned portable executable changed')
            pe_header(raw)
            result=self.platform.processes.run_bounded([str(exe),*arguments],cwd=self.active,env=self.env,
                check=ctx.check,**LIMITS)
        stdout,stderr=result.pop('stdout'),result.pop('stderr')
        if result['exit_code'] or stderr:
            raise RecoveryRequired('Portable CLI failed health/analysis: '+str(result['exit_code'])+' '+stderr.decode('utf-8','replace')[:320])
        result.update(stdout_sha256=hashlib.sha256(stdout).hexdigest(),stderr_sha256=hashlib.sha256(stderr).hexdigest())
        return stdout,result

    def execute(self, ctx, operation, params):
        raw=admit(self.request,operation,ctx.operation_identity['task'],params)
        with self.storage.lock(self.root/'portable.lock'):
            ctx.check()
            try:
                return self.apply(ctx,operation,params,raw)
            except (OSError,ValueError,RecoveryRequired) as exc:
                if operation==ANALYSIS:
                    from rea_lab_worker import NativeOperationFailed
                    raise NativeOperationFailed(type(exc).__name__+': '+str(exc)[:750]) from exc
                return self.publish(ctx,operation,'blocked',reason=type(exc).__name__+': '+str(exc)[:750])

    def apply(self, ctx, operation, params, raw):
        run=ctx.operation_identity['run']
        if operation==STAGE:
            index=params['index']
            path=self.parts(run)[index]
            if not path.parent.exists() and sum(p.is_dir() for p in self.stage.iterdir())>=8:
                raise RecoveryRequired('Portable staging workspace quota exhausted')
            info=self.blob(path.parent,path,raw,self.catalog['chunks'][index],ctx)
            return self.publish(ctx,operation,'staged',chunk=index,file=info)
        if operation==VERIFY:
            for i in range(len(self.parts(run))):
                self.require(run,f'{STAGE}/{i}','staged')
            with self.archive(run) as archive:
                paths=members(archive,self.catalog)
            return self.publish(ctx,operation,'archive_verified',files=len(paths),archive_sha256=self.catalog['sha256'])
        if operation==INSTALL:
            self.require(run,VERIFY,'archive_verified')
            if shutil.disk_usage(self.root).free < self.catalog['expanded_bytes']+self.request['grant']['budget']['min_free_bytes']:
                raise RecoveryRequired('Portable disk budget not met')
            identity=self.storage.create_package_directory(self.active)
            self.publish(ctx,operation,'install_owned',directory_identity=identity)
            with self.archive(run) as archive:
                for name, info in members(archive,self.catalog).items():
                    data=archive.read(info)
                    path=self.active/name
                    self.blob(path.parent,path,data,hashlib.sha256(data).hexdigest(),ctx)
            files=self.check_tree(self.active,identity,run,complete=True)
            return self.publish(ctx,operation,'installation_verified',files=files,closure_sha256=fingerprint(files))
        if operation==INSPECT and not self.active.exists() and not self.quarantine.exists():
            return self.publish(ctx,operation,'unavailable',staged_parts=sum(path.exists() for path in self.parts(run)))
        row,identity=self.observed_install()
        if operation in (INSPECT,ROLLBACK):
            target=self.quarantine if self.quarantine.exists() else self.active
            if target==self.quarantine and self.active.exists():
                raise RecoveryRequired('Conflicting portable package directories')
            files=self.check_tree(target,identity,row['run'],complete=False)
            if operation==ROLLBACK and target==self.active:
                ctx.check()
                self.storage.quarantine_package_directory(self.active,self.quarantine,identity)
                if self.active.exists() or self.check_tree(self.quarantine,identity,row['run'],complete=False)!=files:
                    raise RecoveryRequired('Portable rollback postcondition unknown')
            state='rolled_back' if self.quarantine.exists() else 'installation_verified'
            if state!='rolled_back' and (row['state']!='completed'
                    or self.store.fetch(row['id'])['body']['result']['state']!='installation_verified'):
                state='blocked'
            return self.publish(ctx,operation,state,install_operation_id=row['id'],files=files)
        if row['state']!='completed' or self.store.fetch(row['id'])['body']['result']['state']!='installation_verified':
            raise RecoveryRequired('Portable installation has no verified receipt')
        files=self.check_tree(self.active,identity,row['run'],complete=True)
        if operation==HEALTH:
            stdout,process=self.native(ctx,self.catalog['version_args'])
            banner=stdout.decode('utf-8','strict').strip()
            if not re.search(r'(?i)manalyze[^\r\n]*\b'+re.escape(self.catalog['runtime_version'])+r'\b',banner):
                raise RecoveryRequired('Portable CLI version check failed: '+banner[:160])
            return self.publish(ctx,operation,'operation_verified',version=self.catalog['runtime_version'],banner=banner,process=process,
                                closure_sha256=fingerprint(files),install_operation_id=row['id'])
        self.require(row['run'],HEALTH,'operation_verified')
        with pinned_read(self.storage,ctx.path,PE_LIMIT,private=True) as (path, target):
            if hashlib.sha256(target).hexdigest()!=self.target:
                raise PermissionError('Portable PE target SHA256 changed')
            expected=pe_header(target)
            stdout,process=self.native(ctx,[*self.catalog['analysis_args'],str(path)])
        result=parse_manalyze(stdout,expected)
        return self.publish(ctx,operation,'operation_verified',engine=self.catalog['id'],result=result,
            validated=expected,process=process,target_executed=False,closure_sha256=fingerprint(files),
            install_operation_id=row['id'])
