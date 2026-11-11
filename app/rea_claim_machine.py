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
