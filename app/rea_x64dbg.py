"""Pinned x64dbg headless distribution and W5-A fixture evidence contract."""
import hashlib
import os
from zipfile import ZipFile

from rea_operations import fingerprint

OPERATION = 'x64dbg_owned_debug'
KIND = 'x64dbg_instruction_observation'
PROFILE = 'x64dbg-owned-v1'
SCOPE = 'owned_branch_fixture_debugging'
PRIVILEGE = 'instrument_owned_process'
RELEASE = '2026.04.20'
ARCHIVE_SHA256 = '985561ea9fbd5e3cc557c9b5868ec608fcf450bfc88f0ac4a7279ded2a9ce7ec'
ARCHIVE_SIZE = 31524116
FIXTURE_SHA256 = '63fd8f2dffbc3e4f6aec633cb78ac92b3ad76caed845c60ab9deeaf855b663b9'
ENTRY, JCC, FALLTHROUGH, TAKEN = 0x1000, 0x1003, 0x1005, 0x100b
CASES = ((1, 4), (7, 3), (11, 2))
POST_DETACH = 45
NATIVE_FILES = (
    'headless.exe', 'x64bridge.dll', 'x64dbg.dll', 'TitanEngine.dll', 'Scylla.dll',
    'dbghelp.dll', 'DeviceNameResolver.dll', 'jansson.dll', 'lz4.dll', 'XEDParse.dll',
    'LLVMDemangle.dll', 'msvcp140.dll', 'vcruntime140.dll', 'vcruntime140_1.dll',
    'msdia140.dll', 'ldconvert.dll', 'loaddll.exe', 'asmjit.dll',
)
LIMITS = dict(wall_seconds=36, max_steps=4, memory_bytes=512*1024**2, cpu_seconds=12,
              output_bytes=128*1024, max_processes=1, memory_read_bytes=8)


def expected(a, b):
    return 3*a-b if a<7 else 3*a+b


def stage(archive, destination, storage):
    """Copy only the reviewed headless dependencies from the pinned archive."""
    with archive.open('rb') as stream:
        if archive.stat().st_size != ARCHIVE_SIZE or hashlib.file_digest(stream,'sha256').hexdigest() != ARCHIVE_SHA256:
            raise PermissionError('x64dbg release size or SHA256 mismatch')
        stream.seek(0)
        files = {}
        with ZipFile(stream) as zipped:
            storage.private_directory(destination)
            for name in NATIVE_FILES:
                member = zipped.getinfo('release/x64/'+name)
                if not 0 < member.file_size < 8*1024**2:
                    raise ValueError('x64dbg dependency exceeds size budget')
                raw = zipped.read(member)
                with os.fdopen(storage.open_file(destination/name,os.O_CREAT|os.O_EXCL|os.O_WRONLY),'wb') as output:
                    output.write(raw)
                    storage.flush_file(output)
                files[name] = hashlib.sha256(raw).hexdigest()
    return files


def verify_case(case, image_base, a, b):
    registers = case['registers']
    addresses = case['instruction_addresses']
    branch_taken = a < 7
    expected_rvas = [ENTRY,JCC,TAKEN if branch_taken else FALLTHROUGH]
    if (any(type(registers.get(r)) is not int or not 0 <= registers[r] < 2**64
            for r in ('rip','rsp','rax','rcx','rdx','flags'))
            or registers['rip'] != image_base+ENTRY or registers['rcx']&0xffffffff != a
            or registers['rdx']&0xffffffff != b or case['tid'] <= 0
            or case['input'] != [a,b] or case['result'] != expected(a,b)
            or case['hit_count'] != 1 or case['branch_taken'] is not branch_taken
            or addresses != [image_base+rva for rva in expected_rvas]
            or case['branch_rva'] != JCC or case['rvas'] != expected_rvas):
        raise ValueError('x64dbg breakpoint, input or instruction sequence does not match the fixture')
    flags = case['branch_flags']
    if type(flags) is not int or not 0 <= flags <= 0xffffffff:
        raise ValueError('x64dbg branch flags are missing or invalid')
    if (bool(flags&0x80) != bool(flags&0x800)) != branch_taken:
        raise ValueError('x64dbg flags disagree with signed branch direction')
    memory = case['memory']
    if (memory['address'] != registers['rsp'] or memory['bytes'] != 8 or memory['failed_reads'] != 0
            or type(memory['value']) is not int or not image_base+ENTRY <= memory['value'] < image_base+0x2000
            or not memory['region_base'] <= registers['rsp'] < registers['rsp']+8 <= memory['region_end']
            or memory['page'] != registers['rsp']&~4095 or registers['rsp']+8 > memory['page']+4096):
        raise ValueError('x64dbg stack memory read is incomplete or outside its approved region')


def verify_result(result, operation, runtime_files):
    cases = result['cases']
    runtime = result['runtime']
    if (result['schema']!='rea.x64dbg-owned-debug/1' or result['operation_id']!=operation
            or result['target_sha256']!=FIXTURE_SHA256 or result['module']['rva']!=ENTRY
            or result['module']['name']!='input.exe' or result['limits']!=LIMITS
            or runtime != dict(backend='x64dbg-headless', release=RELEASE, archive_sha256=ARCHIVE_SHA256,
                               files_sha256=fingerprint(runtime_files), debugger_sha256=runtime_files['headless.exe'],
                               plugins=[])
            or len(cases)!=2 or result['coverage']!=dict(truncated=False, timed_out=False, steps=4)
            or result['cleanup']!=dict(target_exit=0,debugger_exit=0,target_exit_verified=True,
                                       debugger_exit_verified=True)):
        raise ValueError('x64dbg runtime, scope, coverage or cleanup mismatch')
    base = result['module']['base']
    if type(base) is not int or not 0<base<2**63 or base&4095:
        raise ValueError('Invalid x64dbg module base')
    for case, (a,b) in zip(cases,CASES[:2]):
        verify_case(case,base,a,b)


def validate_receipt(caps, document, receipt, body, *, advanced=False):
    from rea_task_store import RecoveryRequired
    try:
        event, = body['observations']
        value = event['payload']['result']
        provider = caps['providers']
        execution = receipt['execution']
        service = execution['service']
        identity = dict(run=receipt['run_id'],task=receipt['task_id'],operation_id=receipt['operation_id'],
                        worker_session=receipt['worker_session'])
        digest,kind,operation,verify=FIXTURE_SHA256,KIND,OPERATION,verify_result
        if advanced:
            from rea_x64dbg_advanced import SHA256, KIND as ak, OPERATION as ao, verify_result as av
            digest,kind,operation,verify=SHA256,ak,ao,av
        if document.get('operation','analysis.'+operation)!='analysis.'+operation:
            raise ValueError('Debugger operation does not match verifier')
        verify(value,document['operation_id'],provider['x64dbg_files'])
        provenance = event['payload']['provenance']
        if (document['parameters'] or provider['target_sha256']!=digest
                or provider['x64dbg']!=value['runtime'] or event['kind']!=kind
                or event['payload']['engine']!='x64dbg' or event['payload']['operation']!=operation
                or body['result']!=dict(event['payload'],evidence_ref=event['id'])
                or provenance['operation_identity']!=identity or provenance['service']!=service
                or execution['code_identity']!=caps['execution']['code_identity']
                or execution['configuration_sha256']!=caps['execution']['configuration_sha256']
                or service!=caps['execution']['service'] or service['role']!='executor'
                or service['session_id']!=0):
            raise ValueError('x64dbg receipt provenance mismatch')
        debuggee, debugger = (value[name] for name in ('target','debugger'))
        for process, path in ((debuggee,provider['target_image_path_sha256']),
                              (debugger,provider['x64dbg_image_path_sha256'])):
            row = process['identity']
            if (row['schema']!='rea.windows-process/1' or row['session_id']!=0 or row['sid']!=service['sid']
                    or row['boot_guid']!=execution['process']['boot_guid'] or row['created_filetime']<=0
                    or row['image_path_sha256']!=path or row['pid']<=0):
                raise ValueError('x64dbg process generation or ownership mismatch')
        if (debugger['identity']['pid']==debuggee['identity']['pid'] or debugger['job_id']==debuggee['job_id']):
            raise ValueError('Debugger and target ownership are not independent')
    except (KeyError,TypeError,ValueError) as exc:
        raise RecoveryRequired('x64dbg receipt rejected: '+str(exc)) from exc
