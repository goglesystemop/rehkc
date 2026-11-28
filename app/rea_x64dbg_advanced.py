"""Portable contracts for the opt-in W5-B acceptance profile."""
from rea_operations import fingerprint
from rea_x64dbg import expected
from rea_x64dbg_trace import PEImage, parse_trace, verify_watchpoint_context

SHA256='b70fb917a54fdc1e39b12e8ec11d312b5527d312720900e6abda80ecccd69ffe'
OPERATION='x64dbg_behavior_trace'
KIND='x64dbg_behavior_observation'
ENTRY,A,B,CELL=0x1000,0x1010,0x1020,0x2000
LIMITS=dict(wall_seconds=65,max_steps=320,trace_bytes=1024**2,cpu_seconds=20,
            memory_bytes=512*1024**2,output_bytes=128*1024,max_processes=1)


def verify_result(value,operation,files):
    from rea_x64dbg import ARCHIVE_SHA256, RELEASE
    if (value['schema']!='rea.x64dbg-behavior/1' or value['operation_id']!=operation or value['target_sha256']!=SHA256
            or value['limits']!=LIMITS or value['runtime']['archive_sha256']!=ARCHIVE_SHA256
            or value['runtime']['release']!=RELEASE or value['runtime']['files_sha256']!=fingerprint(files)
            or value['module']['rva']!=ENTRY or value['runtime']['plugins']):raise ValueError('Extended debugger provenance differs')
    trace=value['trace']
    if (trace['artifact']['sha256']!=trace['artifact_sha256'] or trace['artifact']['bytes']!=trace['bytes']
            or trace['artifact']['store']!='lab-artifacts/1'):
        raise ValueError('Native trace artifact identity differs')
    for row,(a,b) in zip(value['cases'],((1,4),(7,3),(11,2))):
        if row['input']!=[a,b] or row['result']!=expected(a,b):raise ValueError('Independent arithmetic oracle disagrees')
    if len(value['cases'])!=3:raise ValueError('All reviewed call cases required')
    trace=value['trace']
    if not 260<=trace['count']<=320 or trace['coverage']['reason']!='function_return' or trace['coverage']['truncated']:
        raise ValueError('Incomplete or over-budget native trace')
    rvas=[r['rva'] for r in trace['instructions']]
    expected_rvas=[0x1000,0x1004,0x1010,0x1014,0x1020,0x1023,0x102c,0x102f,0x1031,0x1037,0x103d]+[0x1043,0x1046,0x1049,0x104c]*64+[0x104e,0x1019,0x101d,0x1009,0x100d]
    if rvas!=expected_rvas:raise ValueError('Native instruction order differs from reviewed fixture execution')
    watch=value['watchpoints'];base=value['module']['base']
    if len(watch)!=2:raise ValueError('Write and readwrite hit evidence required')
    for row,kind,source,pause in zip(watch,('write','readwrite'),(0x1031,0x1037),(0x1037,0x103d)):
        if kind=='readwrite' and row.get('status')=='not_observed':
            if (row['hits']!=0 or row['before']!=35 or row['after']!=35 or row['completed_call_result']!=35
                    or row['instruction_rva'] is not None or row['paused_rva'] is not None or row['thread_id'] is not None
                    or row['planned_instruction_rva']!=source or row['address']!=base+CELL or row['bytes']!=4):
                raise ValueError('Missing read/write hit cannot be represented as an observed event')
            continue
        if (row['kind']!=kind or row['address']!=base+CELL or row['bytes']!=4 or row['hits']!=1
                or row['instruction_rva']!=source or row['paused_rva']!=pause or not row['thread_id']
                or row['after']!=(24 if kind=='write' else 35) or row['before']!=(0xffffffff if kind=='write' else 35)):
            raise ValueError('Hardware watchpoint hit/value/address differs')
        if kind=='readwrite' or 'context_before' in row:
            verify_watchpoint_context(row,base,value['target']['identity'])
            if row['context_cleared']['windows']['dr7']&0xff:raise ValueError('Uncleared hardware slot')
    stack=value['stack']
    if stack['trusted_frames']!=3 or [f['metadata']['begin'] for f in stack['frames']]!=[B,A,ENTRY]:
        raise ValueError('Three metadata-and-call validated frames required')
    c=value['cleanup']
    if c!=dict(target_exit=0,debugger_exit=0,target_exit_verified=True,debugger_exit_verified=True,breakpoints_cleared=True,watchpoints_cleared=True):
        raise ValueError('Native cleanup unconfirmed')


def validate_receipt(caps,document,receipt,body):
    from rea_task_store import RecoveryRequired
    try:
        from rea_x64dbg import validate_receipt as old_validate
        # Reuse the process/service/receipt checks, with the operation-specific
        # result verifier supplied explicitly, not by changing any receipt data.
        old_validate(caps,document,receipt,body,advanced=True)
    except (ValueError,KeyError,TypeError) as exc:raise RecoveryRequired('Extended debugger evidence invalid') from exc
