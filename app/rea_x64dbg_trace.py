"""Bounded, independent x64dbg TRAC reader and conservative x64 PE unwind.

No executable decoder/plugin. Unknown opcodes retain bytes; only documented
relative branch encodings are classified. A partial/truncated file is rejected.
Source: x64dbg developers/tracefile and bridge REGISTERCONTEXT (x64).
"""
import hashlib
import json
import struct

REGISTERS=('rax','rcx','rdx','rbx','rsp','rbp','rsi','rdi','r8','r9','r10','r11','r12','r13','r14','r15','rip','eflags')


class PEImage:
    def __init__(self, raw):
        if len(raw)>1024**2 or raw[:2]!=b'MZ':raise ValueError('Bounded PE required')
        self.raw=raw
        pe,=struct.unpack_from('<I',raw,60)
        machine,count,_,_,_,size,_=struct.unpack_from('<HHIIIHH',raw,pe+4)
        opt=pe+24
        if raw[pe:pe+4]!=b'PE\0\0' or machine!=0x8664 or struct.unpack_from('<H',raw,opt)[0]!=0x20b or not 1<=count<=32:
            raise ValueError('x64 PE required')
        self.base,=struct.unpack_from('<Q',raw,opt+24)
        self.size,=struct.unpack_from('<I',raw,opt+56)
        self.directories=[struct.unpack_from('<II',raw,opt+112+8*i) for i in range(16)]
        self.sections=[struct.unpack_from('<8sIIIIIIHHI',raw,opt+size+40*i) for i in range(count)]

    def read(self,rva,size,execute=False):
        offsets=[s[4]+rva-s[2] for s in self.sections if s[2]<=rva and rva+size<=s[2]+s[3] and (not execute or s[-1]&0x20000000)]
        if len(offsets)!=1 or not 0<=offsets[0]<=len(self.raw)-size:raise ValueError('Invalid PE RVA or section access')
        return self.raw[offsets[0]:offsets[0]+size]

    def unwind_allocation(self,rva):
        start,size=self.directories[3]
        if size%12 or not 0<size<=12*1024:raise ValueError('No bounded x64 unwind directory')
        matches=[]
        for pos in range(start,start+size,12):
            begin,end,info=struct.unpack('<III',self.read(pos,12))
            if begin<=rva<end:matches.append((begin,end,info))
        if len(matches)!=1:raise ValueError('No unique runtime function/unwind metadata')
        begin,end,info=matches[0]
        version,prolog,count,frame=self.read(info,4)
        if version!=1 or frame or rva<begin+prolog:raise ValueError('Unsupported unwind flags, frame pointer or prologue')
        codes=self.read(info+4,count*2);allocation=0
        for index in range(count):
            offset,code=codes[2*index:2*index+2]
            if code&15!=2 or offset>prolog:raise ValueError('Unsupported unwind operation; do not guess frames')
            allocation+=(code>>4)*8+8
        return dict(begin=begin,end=end,unwind_rva=info,allocation=allocation)


def watchpoint(address,size,kind):
    if type(address) is not int or address<=0 or type(size) is not int or size not in (1,2,4,8) or address%size or kind not in ('w','r'):
        raise ValueError('x64 hardware watchpoint requires aligned 1/2/4/8 bytes and w or readwrite r')
    return dict(address=address,bytes=size,kind='write' if kind=='w' else 'readwrite')


def branch(opcode,ip,next_ip,registers):
    kind='linear';target=None;condition=None
    if opcode[:1] in (b'\xe8',b'\xe9') and len(opcode)==5:
        kind='call' if opcode[0]==0xe8 else 'jump';target=ip+5+struct.unpack('<i',opcode[1:])[0]
    elif len(opcode)==2 and (0x70<=opcode[0]<=0x7f or opcode[0]==0xeb):
        kind='jump' if opcode[0]==0xeb else 'conditional';target=ip+2+struct.unpack('<b',opcode[1:])[0]
    elif opcode==b'\xc3':kind='return';target=next_ip
    if kind=='conditional':condition=(next_ip==target) if next_ip is not None else None
    return dict(kind=kind,source=ip,target=target,taken=condition,observed_next=next_ip)


def parse_trace(raw,base,image,*,maximum=320,byte_limit=1024**2):
    if not 1<=maximum<=512 or len(raw)>byte_limit or raw[:4]!=b'TRAC' or len(raw)<8:raise ValueError('Trace header or quota invalid')
    length,=struct.unpack_from('<I',raw,4)
    if not 0<length<=16384 or 8+length>len(raw):raise ValueError('Trace JSON header truncated')
    header=json.loads(raw[8:8+length])
    if header.get('arch')!='x64' or header.get('compression')!='' or header.get('ver')!=1:raise ValueError('Unsupported native trace encoding')
    pos=8+length;registers={};tid=None;rows=[]
    def take(n):
        nonlocal pos
        if n<0 or pos+n>len(raw):raise ValueError('Truncated native trace block')
        out=raw[pos:pos+n];pos+=n;return out
    def words(n):return struct.unpack('<'+'Q'*n,take(8*n))
    while pos<len(raw):
        if len(rows)>=maximum:raise ValueError('Native trace instruction quota exceeded')
        typ,changes,memories,flags=take(4)
        if typ!=0 or flags&0x70 or not 1<=flags&15<=15 or memories>32:raise ValueError('Unsupported trace block')
        if flags&0x80:tid,=struct.unpack('<I',take(4))
        if not tid:raise ValueError('Trace thread identity missing')
        opcode=take(flags&15);positions=take(changes);values=words(changes);index=-1
        changed={}
        for delta,value in zip(positions,values):
            index+=1+delta
            if index>=172:raise ValueError('x64 REGDUMP register index out of range')
            registers[index]=value
            if index<len(REGISTERS):changed[REGISTERS[index]]=value
        if not all(i in registers for i in range(18)):raise ValueError('Trace initial register context incomplete')
        ip=registers[16];rva=ip-base
        if image.read(rva,len(opcode),True)!=opcode:raise ValueError('Trace opcode differs from pinned image/RVA')
        mf=take(memories)
        if any(f&~1 for f in mf):raise ValueError('Unsupported memory flags')
        addresses=words(memories);old=words(memories);new=iter(words(sum(not f&1 for f in mf)))
        accesses=[dict(address=a,before=b,after=b if f&1 else next(new),unchanged=bool(f&1)) for f,a,b in zip(mf,addresses,old)]
        rows.append(dict(index=len(rows),thread_id=tid,ip=ip,rva=rva,opcode=opcode.hex(),registers={REGISTERS[i]:registers[i] for i in range(18)},register_updates=changed,memory=accesses))
    if not rows:raise ValueError('Empty native trace')
    for index,row in enumerate(rows):
        row['disassembly']=disassembly(bytes.fromhex(row['opcode']),row['ip'])
        following=rows[index+1] if index+1<len(rows) else None
        row['register_changes']=({k:dict(before=v,after=following['registers'][k]) for k,v in row['registers'].items() if v!=following['registers'][k]} if following and following['thread_id']==row['thread_id'] else None)
        row['branch']=branch(bytes.fromhex(row['opcode']),row['ip'],following['ip'] if following else None,row['registers'])
    return dict(schema='rea.x64dbg-trace/1',header=header,artifact_sha256=hashlib.sha256(raw).hexdigest(),bytes=len(raw),count=len(rows),instructions=rows)


def unwind(image,base,ip,rsp,read_pointer,*,maximum=3):
    frames=[];unresolved=None
    for _ in range(maximum):
        try:
            meta=image.unwind_allocation(ip-base)
            slot=rsp+meta['allocation'];ret=read_pointer(slot)
            call=image.read(ret-base-5,5,True)
            if call[0]!=0xe8 or ret+struct.unpack('<i',call[1:])[0]!=base+meta['begin']:
                raise ValueError('Return slot is not a direct call to the active function')
            frames.append(dict(ip=ip,rva=ip-base,rsp=rsp,return_address=ret,return_rva=ret-base,return_slot=slot,metadata=meta,confidence='metadata_and_direct_call'))
            ip,rsp=ret,slot+8
        except (ValueError,struct.error) as exc:
            unresolved=str(exc);break
    return dict(method='PE x64 UNWIND_INFO v1, leaf/ALLOC_SMALL only; held process memory',frames=frames,trusted_frames=len(frames),unresolved=unresolved or 'Stopped at bounded frame limit; caller beyond scope',complete=False)


def disassembly(opcode,ip):
    """Conservative display for the admitted fixture ISA; opaque beyond it."""
    fixed={'4883ec28':'sub rsp, 0x28','4883c428':'add rsp, 0x28','83f907':'cmp ecx, 7',
        '8d0449':'lea eax, [rcx+rcx*2]','01d0':'add eax, edx','29d0':'sub eax, edx',
        '41b940000000':'mov r9d, 64','83c001':'add eax, 1','83e801':'sub eax, 1','41ffc9':'dec r9d','c3':'ret'}
    if opcode.hex() in fixed:return fixed[opcode.hex()]
    b=branch(opcode,ip,None,{})
    if b['kind'] in ('call','jump','conditional'):return ('call' if b['kind']=='call' else 'jl' if opcode[0]==0x7c else 'jne' if opcode[0]==0x75 else 'jmp')+' '+hex(b['target'])
    if len(opcode)==6 and opcode[:2] in (b'\x89\x05',b'\x8b\x05'):
        address=ip+6+struct.unpack('<i',opcode[2:])[0]
        return ('mov dword ['+hex(address)+'], eax') if opcode[0]==0x89 else 'mov eax, dword ['+hex(address)+']'
    return 'opaque '+opcode.hex()


def trace_document(trace,operation,target,identity,elapsed_ns):
    from rea_trace import VERSION,CATEGORIES,validate_trace
    coverage={c:dict(status='unavailable',reason='Not collected by scoped instruction debugger') for c in CATEGORIES}
    coverage['execution']=dict(status='partial',reason='First invocation only; batch collection time, not instruction timestamps')
    coverage['memory']=dict(status='partial',reason='Native pointer-sized operands; flags unchanged do not distinguish identical writes from reads')
    events=[]
    for row in trace['instructions']:
        events.append(dict(id='instruction-'+str(row['index']),time_ns=elapsed_ns,pid=identity['pid'],kind='execution',
            data={k:row[k] for k in ('index','thread_id','ip','rva','opcode','disassembly','register_updates','register_changes','branch','memory')}))
    result=dict(version=VERSION,job_id=operation,target_sha256=target,guest_os='windows',collector='x64dbg-trace64',coverage=coverage,events=events)
    validate_trace(result,job_id=operation,target_sha256=target,guest_os='windows')
    return result


def classify_coverage(count,limit,*,returned,closed=True):
    """A valid bounded prefix is partial; an unclosed/corrupt file is not one."""
    if not closed or type(count) is not int or not 0<count<=limit<=512:
        raise ValueError('Incomplete trace or invalid count/quota')
    if not returned and count!=limit:raise ValueError('Stopped before return or explicit instruction budget')
    return dict(reason='function_return' if returned else 'instruction_budget',truncated=not returned,dropped=0,maximum=limit)


def hardware_slot(context,address,size,kind):
    """Decode x86-64 DR7; a command acknowledgement is not an armed slot."""
    watchpoint(address,size,kind)
    slots=[]
    for slot in range(4):
        enabled=(context['dr7']>>(slot*2))&3
        access=(context['dr7']>>(16+4*slot))&3
        length={0:1,1:2,2:8,3:4}[(context['dr7']>>(18+4*slot))&3]
        if enabled:
            if (context['dr'+str(slot)]!=address or access!=(1 if kind=='w' else 3) or length!=size):
                raise ValueError('Unexpected active hardware slot/address/type/size')
            slots.append(slot)
    if len(slots)!=1:raise ValueError('One verified owned hardware slot required')
    return slots[0]


def verify_watchpoint_context(row,base,target):
    before,after=row['context_before'],row['context_after']
    for phase,snapshot in (('armed',before),('hit',after),('cleared',row['context_cleared'])):
        if snapshot['paused'] is not True:raise ValueError('Unpaused thread context is not a watchpoint proof')
        os_context=snapshot['windows'];debug=snapshot['debugger']
        if (os_context['schema']!='rea.windows-context-x64/1' or os_context['target']!=target
                or os_context['pid']!=target['pid'] or os_context['tid']!=row['thread_id']
                or os_context['thread_created_filetime']<=0 or any(debug[k]!=os_context[k] for k in debug)):
            raise ValueError('Watchpoint thread/process birth or independent context differs')
        if phase=='cleared':
            if os_context['dr7']&0xff:raise ValueError('Hardware slot not cleared')
        else:hardware_slot(os_context,row['address'],row['bytes'],'w' if row['kind']=='write' else 'r')
    if before['windows']['thread_created_filetime']!=after['windows']['thread_created_filetime']:
        raise ValueError('Watchpoint thread generation changed')
    if (after['windows']['rip']!=base+row['paused_rva'] or row['exception']['code']!=0x80000004
            or row['exception']['address']!=after['windows']['rip'] or row['exception']['first_chance']!=1):
        raise ValueError('Missing genuine post-instruction debug exception')
    for name in ('memory_before','memory_after'):
        cell=row[name]
        if (cell['target']!=target or cell['address']!=row['address'] or cell['bytes']!=4
                or cell['raw']!=cell['value'].to_bytes(4,'little').hex() or cell['value']!=row['before' if name=='memory_before' else 'after']):
            raise ValueError('Independent memory value differs')
    if row['kind']=='readwrite':
        opcode=bytes.fromhex(row['instruction_bytes'])
        if (len(opcode)!=6 or opcode[:2]!=b'\x8b\x05'
                or base+row['instruction_rva']+6+struct.unpack('<i',opcode[2:])[0]!=row['address']
                or before['windows']['eflags']&0x100 or before['windows']['rip']!=base+row['instruction_rva']
                or row['paused_rva']!=row['instruction_rva']+6
                or after['windows']['rax']&0xffffffff!=row['after'] or row['before']!=row['after']):
            raise ValueError('Read is not settled, pure memory-load or verified register result')
