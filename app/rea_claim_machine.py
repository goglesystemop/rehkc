"""Bounded ELF/x86 static evaluator. Target bytes are data, never executable code.

One SysV AMD64 int32 argument/result, a finite GPR/stack subset, no calls,
global memory, syscalls, floating point, or unknown-value guesses.
"""
import hashlib
import re
import struct

MAX_BYTES=16*1024**2
MAX_CODE=4096
MAX_STEPS=4096
MASK=2**32-1
REGS={'e'+r:r for r in ('ax','bx','cx','dx','si','di')}
REGS.update({f'r{i}d':f'r{i}' for i in range(8,16)})
ALIASES={'r'+r:r for r in ('ax','bx','cx','dx','si','di')}
ALIASES.update({f'r{i}':f'r{i}' for i in range(8,16)})


class Unsupported(ValueError):pass


def signed(value):return (value+2**31)%2**32-2**31


def elf_function(raw,procedure,check=lambda:None):
    if len(raw)>MAX_BYTES or len(raw)<64:raise Unsupported('ELF size/header outside supported scope')
    header=struct.unpack_from('<16sHHIQQQIHHHHHH',raw)
    if (header[0][:7]!=b'\x7fELF\x02\x01\x01' or header[1] not in (2,3)
            or header[2]!=62 or header[11]!=64 or not 0<header[12]<=8192):
        raise Unsupported('Only little-endian ELF64 x86-64 EXEC/DYN with ordinary section metadata')
    def span(offset,size):
        if offset<0 or size<0 or offset+size>len(raw):raise Unsupported('ELF extent outside file')
        return raw[offset:offset+size]
    sections=[struct.unpack('<IIQQQQIIQQ',span(header[6]+i*64,64)) for i in range(header[12])]
    if sum(s[5]//24 for s in sections if s[1] in (2,11))>100000:raise Unsupported('Symbol inventory budget exceeded')
    matches=[]
    for table in sections:
        check()
        if table[1] not in (2,11):continue
        if table[9]!=24 or table[5]%24 or table[6]>=len(sections):raise Unsupported('Invalid symbol metadata')
        names=sections[table[6]]
        if names[1]!=3:raise Unsupported('Symbol names lack string table')
        strings=span(names[4],names[5]);symbols=span(table[4],table[5])
        for offset in range(0,len(symbols),24):
            if offset%(24*128)==0:check()
            name,info,_,section,address,size=struct.unpack_from('<IBBHQQ',symbols,offset)
            if info&15!=2 or not 0<section<len(sections) or name>=len(strings):continue
            end=strings.find(b'\0',name)
            if end<0:raise Unsupported('Unterminated symbol')
            symbol=strings[name:end].decode('utf-8',errors='replace')
            if symbol!=procedure and not (re.fullmatch('0x[0-9a-fA-F]+',procedure) and int(procedure,16)==address):continue
            source=sections[section]
            if source[1]!=1 or not source[2]&4 or not 0<size<=MAX_CODE or not source[3]<=address<=address+size<=source[3]+source[5]:
                raise Unsupported('Function has no bounded executable source mapping')
            file_offset=source[4]+address-source[3]
            matches.append(dict(symbol=symbol,address=address,size=size,file_offset=file_offset,
                                body=span(file_offset,size)))
    unique={(r['address'],r['size'],r['file_offset']):r for r in matches}
    if len(unique)!=1:raise Unsupported('Function entry missing, stripped, or ambiguous')
    return next(iter(unique.values()))


def decode(text,function):
    instructions={};cursor=function['address'];body=function['body']
    for line in text.splitlines():
        match=re.fullmatch(r'\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s+)+)([a-z][a-z0-9.]*)\s*(.*?)\s*',line)
        if not match:continue
        address=int(match[1],16);code=bytes.fromhex(match[2]);mnemonic=match[3];operands=match[4].split('#',1)[0].strip()
        if address!=cursor or not 1<=len(code)<=15 or body[address-function['address']:address-function['address']+len(code)]!=code:
            raise Unsupported('Disassembler bytes/addresses do not match ELF function')
        instructions[address]=(cursor+len(code),mnemonic,operands)
        cursor+=len(code)
    if cursor!=function['address']+function['size'] or not 0<len(instructions)<=512:
        raise Unsupported('Incomplete or oversized instruction coverage')
    return instructions


def evaluate(instructions,entry,argument,check=lambda:None):
    registers={'di':argument&MASK};memory={};sp=0x10000;bp=None;frame=False;comparison=None;pc=entry;trace=[]
    def read(operand):
        operand=operand.strip()
        if operand in REGS:
            if REGS[operand] not in registers:raise Unsupported('Uninitialized register '+operand)
            return registers[REGS[operand]]
        if re.fullmatch(r'-?(?:0x[0-9a-f]+|[0-9]+)',operand):return int(operand,0)&MASK
        address=stack_address(operand)
        if any(address+i not in memory for i in range(4)):raise Unsupported('Uninitialized stack read')
        return int.from_bytes(bytes(memory[address+i] for i in range(4)),'little')
    def stack_address(operand):
        m=re.fullmatch(r'DWORD PTR \[(rbp|rsp)([+-]0x[0-9a-f]+)?\]',operand)
        if not m:raise Unsupported('Unsupported operand '+operand[:100])
        base=bp if m[1]=='rbp' else sp
        if base is None:raise Unsupported('Uninitialized frame')
        address=base+(int(m[2],16) if m[2] else 0)
        if not frame or not 0x10000-512<=address<=0x10000-12:
            raise Unsupported('Stack access outside private local frame')
        return address
    def write(operand,value):
        value&=MASK
        if operand in REGS:registers[REGS[operand]]=value;return
        address=stack_address(operand)
        for i,b in enumerate(value.to_bytes(4,'little')):memory[address+i]=b
    def lea(operand):
        if not operand.startswith('[') or not operand.endswith(']'):raise Unsupported('Unsupported LEA')
        expression=operand[1:-1];total=0;position=0
        for match in re.finditer(r'([+-]?)([a-z][a-z0-9]*|0x[0-9a-f]+|[0-9]+)(?:\*([1248]))?',expression):
            if match.start()!=position or (position and not match[1]):raise Unsupported('Unsupported address arithmetic')
            name=match[2];factor=int(match[3] or 1)
            if name in ALIASES:
                if ALIASES[name] not in registers:raise Unsupported('Uninitialized LEA register')
                value=registers[ALIASES[name]]
            elif re.fullmatch('0x[0-9a-f]+|[0-9]+',name):value=int(name,0)
            else:raise Unsupported('LEA outside low-word register arithmetic')
            total+=(-1 if match[1]=='-' else 1)*value*factor;position=match.end()
        if position!=len(expression):raise Unsupported('Unsupported address expression')
        return total&MASK
    for _ in range(MAX_STEPS):
        check()
        if pc not in instructions:raise Unsupported('Control flow outside decoded function')
        trace.append(pc);next_pc,op,text=instructions[pc];args=[a.strip() for a in text.split(',')] if text else []
        if op in ('endbr64','nop') and not args:pass
        elif op=='push' and args==['rbp'] and not frame and sp==0x10000:sp-=8;frame=True
        elif op=='mov' and args==['rbp','rsp'] and frame:bp=sp
        elif op=='pop' and args==['rbp'] and frame and sp==0x10000-8:sp+=8;bp=None;frame=False
        elif op=='leave' and not args and frame and bp==0x10000-8:sp=0x10000;bp=None;frame=False
        elif op in ('sub','add') and len(args)==2 and args[0]=='rsp':
            if not frame or not re.fullmatch('0x[0-9a-f]+',args[1]):raise Unsupported('Unsupported stack adjustment')
            sp+=(-1 if op=='sub' else 1)*int(args[1],16)
            if not 0x10000-512<=sp<=0x10000-8:raise Unsupported('Stack budget exceeded')
            comparison=None
        elif op=='mov' and len(args)==2:write(args[0],read(args[1]))
        elif op=='lea' and len(args)==2 and args[0] in REGS:write(args[0],lea(args[1]))
        elif op in ('add','sub','xor','and','or','imul') and len(args)==2:
            if op in ('xor','sub') and args[0]==args[1] and args[0] in REGS:a=b=0
            else:a,b=read(args[0]),read(args[1])
            value={'add':lambda:a+b,'sub':lambda:a-b,'xor':lambda:a^b,'and':lambda:a&b,'or':lambda:a|b,'imul':lambda:a*b}[op]()
            write(args[0],value);comparison=None
        elif op=='imul' and len(args)==3 and args[0] in REGS:
            write(args[0],read(args[1])*read(args[2]));comparison=None
        elif op in ('cmp','test') and len(args)==2:
            a,b=read(args[0]),read(args[1]);comparison=(a,b) if op=='cmp' else (a&b,0)
        elif op=='jmp' or op in ('je','jz','jne','jnz','jl','jle','jg','jge','jb','jbe','ja','jae'):
            m=re.fullmatch(r'([0-9a-f]+)(?: <[^\n]*>)?',text)
            if not m:raise Unsupported('Indirect/unknown control transfer')
            target=int(m[1],16)
            if target not in instructions:raise Unsupported('Branch outside function')
            if op=='jmp':taken=True
            else:
                if comparison is None:raise Unsupported('Unknown condition flags')
                a,b=comparison;sa,sb=signed(a),signed(b)
                taken={'je':a==b,'jz':a==b,'jne':a!=b,'jnz':a!=b,'jl':sa<sb,'jle':sa<=sb,
                       'jg':sa>sb,'jge':sa>=sb,'jb':a<b,'jbe':a<=b,'ja':a>b,'jae':a>=b}[op]
            if taken:next_pc=target
        elif op=='ret' and not args and not frame and sp==0x10000:
            return dict(observed_return=signed(read('eax')),steps=len(trace),trace_sha256=hashlib.sha256(
                ','.join(hex(x) for x in trace).encode()).hexdigest(),trace_addresses=[hex(x) for x in trace[:128]],
                trace_truncated=len(trace)>128)
        else:raise Unsupported('Unsupported instruction '+op+' '+text[:80])
        pc=next_pc
    raise Unsupported('Instruction step budget exhausted')


CALL_METHOD='elf-objdump-bounded-direct-call/2'
CALL_LIMITS=dict(depth=8,steps=8192,stack=4096,functions=6)


def evaluate_calls(functions,entry,argument,check=lambda:None,*,limits=None):
    """Opt-in exact-byte direct calls; /1 evaluate is intentionally unchanged.

    functions maps exact ELF entries to individually byte-checked decode maps.
    No external/indirect calls, recursion, memory outside private stack, guessed
    register values, or partial return values. Stack includes real return PCs.
    Caller-saved registers follow the actual decoded callee, not an ABI guess.
    """
    limits=dict(CALL_LIMITS if limits is None else limits)
    if (set(limits)!=set(CALL_LIMITS) or any(type(v) is not int or not 1<=v<=CALL_LIMITS[k] for k,v in limits.items())
            or entry not in functions or not 1<=len(functions)<=limits['functions']):
        raise Unsupported('Direct-call bounds/entry outside enrolled scope')
    top=0x100008;floor=top-limits['stack'];u64=2**64-1
    names=['rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp',*[f'r{i}' for i in range(8,16)]]
    unknown={n:object() for n in names};regs=dict(unknown,rsp=top,rdi=argument&MASK)
    aliases={**{'e'+n[1:]:n for n in names[:6]},'ebp':'rbp','esp':'rsp',**{f'r{i}d':f'r{i}' for i in range(8,16)}}
    mem={};comparison=None;trace=[];calls=[];max_depth=1
    preserved=('rbx','rbp','r12','r13','r14','r15')
    def addr(text,width):
        m=re.fullmatch(r'(?:DWORD|QWORD) PTR \[(rbp|rsp)([+-]0x[0-9a-f]+)?\]',text)
        if not m or type(regs[m[1]]) is not int:raise Unsupported('Unsupported/private memory operand '+text)
        a=regs[m[1]]+(int(m[2],16) if m[2] else 0)
        # Live stack plus SysV red zone, but never above the entry stack.
        if not max(floor,regs['rsp']-128)<=a or a+width>top:raise Unsupported('Private stack access limit')
        return a
    def load(a,width,opaque=False):
        if any(a+i not in mem for i in range(width)):raise Unsupported('Uninitialized stack read')
        v=[mem[a+i] for i in range(width)]
        if all(type(x) is int for x in v):return int.from_bytes(bytes(v),'little')
        if opaque and width==8 and all(isinstance(x,tuple) and x==(v[0][0],i) for i,x in enumerate(v)):return v[0][0]
        raise Unsupported('Unknown stack data')
    def save(a,width,value):
        data=list(value.to_bytes(width,'little')) if type(value) is int else [(value,i) for i in range(width)]
        for i,b in enumerate(data):mem[a+i]=b
    def read(text,opaque=False):
        if text in regs:
            v=regs[text]
            if type(v) is not int and not opaque:raise Unsupported('Uninitialized register '+text)
            return v
        if text in aliases:
            v=read(aliases[text])
            return v&MASK
        if re.fullmatch(r'-?(?:0x[0-9a-f]+|[0-9]+)',text):return int(text,0)&u64
        width=4 if text.startswith('DWORD PTR ') else 8 if text.startswith('QWORD PTR ') else 0
        if not width:raise Unsupported('Unsupported operand '+text)
        return load(addr(text,width),width,opaque)
    def write(text,value):
        if text in regs:regs[text]=value if type(value) is not int else value&u64;return
        if text in aliases:
            if type(value) is not int:raise Unsupported('Unknown low-word value')
            regs[aliases[text]]=value&MASK;return  # x86-64 zero-extends 32-bit writes
        width=4 if text.startswith('DWORD PTR ') else 8 if text.startswith('QWORD PTR ') else 0
        if not width or type(value) is not int:raise Unsupported('Unsupported memory write')
        save(addr(text,width),width,value&((1<<(8*width))-1))
    def push(v):
        sp=regs['rsp']-8
        if sp<floor:raise Unsupported('Stack budget exhausted')
        regs['rsp']=sp;save(sp,8,v)
    def pop():
        sp=regs['rsp']
        if sp+8>top:raise Unsupported('Stack underflow')
        v=load(sp,8,True)
        for i in range(8):del mem[sp+i]
        regs['rsp']+=8;return v
    frames=[dict(entry=entry,return_pc=None,sp=top,saved={n:regs[n] for n in preserved})]
    pc=entry
    for _ in range(limits['steps']):
        check();frame=frames[-1];instructions=functions[frame['entry']]
        if pc not in instructions:raise Unsupported('Control flow outside current function')
        trace.append(pc);next_pc,op,text=instructions[pc];a=[x.strip() for x in text.split(',')] if text else []
        if op in ('endbr64','nop') and not a:pass
        elif op=='push' and len(a)==1 and a[0] in regs and a[0]!='rsp':push(read(a[0],True))
        elif op=='pop' and len(a)==1 and a[0] in regs and a[0]!='rsp':write(a[0],pop())
        elif op=='leave' and not a:
            if type(regs['rbp']) is not int or not floor<=regs['rbp']<=frame['sp']-8:raise Unsupported('Invalid frame restoration')
            regs['rsp']=regs['rbp'];regs['rbp']=pop()
        elif op in ('add','sub') and len(a)==2 and a[0]=='rsp':
            if not re.fullmatch('0x[0-9a-f]+',a[1]):raise Unsupported('Unknown stack adjustment')
            sp=regs['rsp']+(-1 if op=='sub' else 1)*int(a[1],16)
            if not floor<=sp<=frame['sp']:raise Unsupported('Stack adjustment outside frame')
            regs['rsp']=sp;comparison=None
        elif op=='mov' and len(a)==2:write(a[0],read(a[1],a[0] in regs))
        elif op=='lea' and len(a)==2 and a[0] in aliases:
            expr=a[1];total=0;pos=0
            if not expr.startswith('[') or not expr.endswith(']'):raise Unsupported('Unknown LEA')
            expr=expr[1:-1]
            for m in re.finditer(r'([+-]?)([a-z][a-z0-9]*|0x[0-9a-f]+|[0-9]+)(?:\*([1248]))?',expr):
                if m.start()!=pos or (pos and not m[1]):raise Unsupported('Unknown LEA expression')
                v=read(m[2]);total+=(-1 if m[1]=='-' else 1)*v*int(m[3] or 1);pos=m.end()
            if pos!=len(expr):raise Unsupported('Unknown LEA tail')
            write(a[0],total);comparison=None
        elif op in ('add','sub','xor','and','or','imul') and len(a)==2 and (a[0] in aliases or a[0].startswith('DWORD PTR ')):
            if op in ('xor','sub') and a[0]==a[1] and a[0] in aliases:x=y=0
            else:x,y=read(a[0]),read(a[1])
            value={'add':lambda:x+y,'sub':lambda:x-y,'xor':lambda:x^y,'and':lambda:x&y,'or':lambda:x|y,'imul':lambda:x*y}[op]()
            write(a[0],value);comparison=None
        elif op=='imul' and len(a)==3 and a[0] in aliases:write(a[0],read(a[1])*read(a[2]));comparison=None
        elif op in ('shl','sal','shr','sar') and len(a)==2 and a[0] in aliases:
            value=read(a[0]);count=read(a[1])&31
            write(a[0],value<<count if op in ('shl','sal') else signed(value)>>count if op=='sar' else value>>count)
            comparison=None
        elif op in ('cmp','test') and len(a)==2:
            if any(x in regs for x in a):raise Unsupported('Only low-word comparison flags supported')
            x,y=read(a[0])&MASK,read(a[1])&MASK;comparison=(x,y) if op=='cmp' else (x&y,0)
        elif op=='call':
            m=re.fullmatch(r'([0-9a-f]+)(?: <[^\n]*>)?',text)
            if not m:raise Unsupported('Indirect call unsupported')
            target=int(m[1],16)
            if target not in functions:raise Unsupported('Call target not enrolled')
            if target in [f['entry'] for f in frames]:raise Unsupported('Recursion unsupported')
            if len(frames)>=limits['depth']:raise Unsupported('Call depth exhausted')
            if regs['rsp']%16:raise Unsupported('SysV call stack misaligned')
            if next_pc not in instructions:raise Unsupported('Return address outside caller')
            push(next_pc);frames.append(dict(entry=target,return_pc=next_pc,sp=regs['rsp'],saved={n:regs[n] for n in preserved}))
            calls.append(dict(caller=hex(frame['entry']),callee=hex(target),return_pc=hex(next_pc)))
            max_depth=max(max_depth,len(frames));next_pc=target;comparison=None
        elif op=='jmp' or op in ('je','jz','jne','jnz','jl','jle','jg','jge','jb','jbe','ja','jae','js','jns'):
            m=re.fullmatch(r'([0-9a-f]+)(?: <[^\n]*>)?',text)
            if not m or int(m[1],16) not in instructions:raise Unsupported('Indirect/out-of-function branch')
            taken=op=='jmp'
            if not taken:
                if comparison is None:raise Unsupported('Unknown flags')
                x,y=comparison;sx,sy=signed(x),signed(y)
                taken={'je':x==y,'jz':x==y,'jne':x!=y,'jnz':x!=y,'jl':sx<sy,'jle':sx<=sy,'jg':sx>sy,'jge':sx>=sy,
                    'jb':x<y,'jbe':x<=y,'ja':x>y,'jae':x>=y,'js':signed((x-y)&MASK)<0,'jns':signed((x-y)&MASK)>=0}[op]
            if taken:next_pc=int(m[1],16)
        elif op=='ret' and not a:
            if regs['rsp']!=frame['sp'] or any(regs[n]!=frame['saved'][n] for n in preserved):
                raise Unsupported('Callee-saved register or stack restoration violation')
            if len(frames)==1:
                return dict(observed_return=signed(read('eax')),steps=len(trace),call_trace=calls,max_depth=max_depth,
                    trace_sha256=hashlib.sha256(','.join(hex(x) for x in trace).encode()).hexdigest(),
                    trace_addresses=[hex(x) for x in trace[:128]],trace_truncated=len(trace)>128)
            ret=pop()
            if ret!=frame['return_pc']:raise Unsupported('Return address mismatch')
            frames.pop();next_pc=ret;comparison=None
        else:raise Unsupported('Unsupported direct-call instruction '+op+' '+text[:80])
        pc=next_pc
    raise Unsupported('Direct-call step budget exhausted')
