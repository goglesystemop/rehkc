"""W3-D evidence contracts and a non-executable, bounded arithmetic DSL."""
import hashlib
import struct

from rea_lab_frida import FUNCTION, SCRIPT_V2_SHA256, verify_result
from rea_model_adapter import object_schema, validate
from rea_operations import fingerprint
from rea_semantic_fixture import MAX, MIN, SHA256, verify_holdout

STATIC='ghidra_fixture'
CANDIDATE='semantic_candidate'
SCOPE='ghidra_frida_semantic_fixture'
MASK=2**32-1
DSL='rea.affine-u32/1'
FIELDS=('a_factor','b_factor','constant')
EXPRESSION=object_schema({k:{'type':'integer','minimum':0,'maximum':MASK} for k in FIELDS})
ACTION=object_schema({'operation':{'type':'string','enum':[CANDIDATE]},**EXPRESSION['properties']})


def signed32(value):
    return (value + 2**31) % 2**32 - 2**31


def evaluate(expression, a, b):
    validate(expression,EXPRESSION)
    if any(type(x) is not int or not MIN<=x<=MAX for x in (a,b)):
        raise ValueError('Expected signed representations of 32-bit input words')
    return signed32(expression['a_factor']*a+expression['b_factor']*b+expression['constant'])


def differential(expression, rows):
    mismatches=[]
    for a,b,actual in rows:
        predicted=evaluate(expression,a,b)
        if predicted!=actual:
            mismatches.append(dict(inputs=[a,b],actual=actual,predicted=predicted))
    return dict(status='counterexample' if mismatches else 'tested_equivalent' if rows else 'insufficient',
                cases=len(rows),mismatches=mismatches)


def static_expression(code):
    # Exact admitted sequence: LEA EAX,[RCX+RCX*2]; ADD EAX,EDX; RET.
    # EAX writes and the ADD keep the low 32 bits regardless of signed display.
    if code != bytes.fromhex('8d044901d0c3'):
        raise ValueError('Unsupported fixture instruction sequence for the bounded DSL')
    return dict(a_factor=3,b_factor=1,constant=0)


def fixture_export(raw, *, branch=False, advanced=False):
    """Read the admitted PE export mapping directly from the immutable local copy."""
    from rea_x64dbg import FIXTURE_SHA256 as BRANCH_SHA256
    from rea_x64dbg_advanced import SHA256 as ADVANCED_SHA256
    if len(raw)>65536 or hashlib.sha256(raw).hexdigest()!=(ADVANCED_SHA256 if advanced else BRANCH_SHA256 if branch else SHA256):
        raise ValueError('Only the pinned fixture PE is admitted')
    pe,=struct.unpack_from('<I',raw,0x3c)
    machine,count,_,_,_,opt_size,_=struct.unpack_from('<HHIIIHH',raw,pe+4)
    opt=pe+24
    if (raw[:2]!=b'MZ' or raw[pe:pe+4]!=b'PE\0\0' or machine!=0x8664
            or struct.unpack_from('<H',raw,opt)[0]!=0x20b or not 1<=count<=16):
        raise ValueError('Expected an x64 PE32+ image')
    image_base,=struct.unpack_from('<Q',raw,opt+24)
    image_size,=struct.unpack_from('<I',raw,opt+56)
    export_rva,export_size=struct.unpack_from('<II',raw,opt+112)
    sections=[struct.unpack_from('<8sIIIIIIHHI',raw,opt+opt_size+i*40) for i in range(count)]

    def file_offset(rva, size, executable=False):
        offsets=[s[4]+rva-s[2] for s in sections
                 if s[2]<=rva and rva+size<=s[2]+s[3] and (not executable or s[-1]&0x20000000)]
        if len(offsets)!=1 or not 0<=offsets[0]<=len(raw)-size:
            raise ValueError('PE address lacks a unique source mapping')
        return offsets[0]

    export=struct.unpack_from('<IIHHIIIIIII',raw,file_offset(export_rva,40))
    ordinal_base,function_count,name_count,functions,names,ordinals=export[5:]
    if not 0<name_count<=function_count<=64:
        raise ValueError('Unsupported export inventory')
    matches=[]
    for index in range(name_count):
        name_rva,=struct.unpack_from('<I',raw,file_offset(names+index*4,4))
        name=FUNCTION.encode()+b'\0'
        offset=file_offset(name_rva,len(name))
        if raw[offset:offset+len(name)]!=name:
            continue
        ordinal,=struct.unpack_from('<H',raw,file_offset(ordinals+index*2,2))
        if ordinal>=function_count:
            raise ValueError('Invalid export ordinal')
        rva,=struct.unpack_from('<I',raw,file_offset(functions+ordinal*4,4))
        if export_rva<=rva<export_rva+export_size:
            raise ValueError('Forwarded export cannot be correlated as executable code')
        length=14 if advanced else 17 if branch else 6
        offset=file_offset(rva,length,True)
        matches.append(dict(symbol=FUNCTION,ordinal=ordinal_base+ordinal,rva=rva,
            preferred_base=image_base,image_size=image_size,entry_bytes=raw[offset:offset+length].hex()))
    if len(matches)!=1:
        raise ValueError('Expected one pinned export')
    return matches[0]


def correlate(static, dynamic, receipt, export, run_id):
    s=static['payload']['result']
    d=dynamic['payload']
    r=receipt['payload']['receipt']
    v=d['result']
    if s['result_sha256']!=fingerprint({k:v for k,v in s.items() if k!='result_sha256'}):
        raise ValueError('Static evidence digest mismatch')
    if (s['engine']!='ghidra' or s['target_sha256']!=SHA256 or s['export']!=export
            or s['run_id']!=run_id or s['rva']!=export['rva']
            or s['entry_va']-s['image_base']!=export['rva']):
        raise ValueError('Stale static function identity or target')
    if (r['target_sha256']!=SHA256 or r['run_id']!=run_id or r['state']!='completed'
            or r['operation']!='analysis.frida_attach_trace' or receipt['id'] not in dynamic['parents']
            or receipt['payload']['receipt_sha256']!=fingerprint(r)
            or d['provenance']['target_sha256']!=SHA256
            or d['provenance']['operation_identity']!=dict(run=run_id,task=r['task_id'],
                        operation_id=r['operation_id'],worker_session=r['worker_session'])
            or d['provenance']['service']!=r['execution']['service']):
        raise ValueError('Stale or foreign dynamic receipt')
    verify_result(v,r['operation_id'],SHA256)
    hook=v['hook']
    if hook['rva']!=export['rva'] or hook['symbol']!=export['symbol'] or v['script_sha256']!=SCRIPT_V2_SHA256:
        raise ValueError('Static export and runtime function mapping disagree')
    rows=[[e['data'][k] for k in ('a','b','result')] for e in v['trace']['events']]
    return dict(schema='rea.function-correlation/1',target_sha256=SHA256,export=export,
        environments_distinct=True,
        static=dict(ref=static['id'],provider='ghidra',version=s['version'],machine=s['machine'],
                    session=s['session'],entry_va=s['entry_va'],base=s['image_base'],
                    result_sha256=s['result_sha256'],toolchain=s['toolchain']),
        dynamic=dict(ref=dynamic['id'],receipt_ref=receipt['id'],receipt_sha256=receipt['payload']['receipt_sha256'],
                     provider='frida',version=v['frida_version'],machine=r['machine_id'],worker=r['worker_id'],
                     worker_session=r['worker_session'],session=v['job_id'],process=v['target'],
                     address=hook['address'],base=hook['base'],rva=hook['rva'],
                     rebased=int(hook['base'],16)!=export['preferred_base'],script_sha256=v['script_sha256'],
                     trace_sha256=v['trace_sha256']),
        discovery=rows,static_hypothesis=s['hypothesis'],
        static_discovery_comparison=differential(s['hypothesis'],rows),
        coverage='One PE export and three discovery calls. No equivalence proof.')
