"""Bounded ELF64/PE32+ x86-64 static evaluator. Target bytes are data, never executable code.

Explicitly separates SysV AMD64 ELF64 (rdi/edi -> eax) and Win64 AMD64 PE32+
(rcx/ecx -> eax) single-int32-argument pure integer subsets. No calls, global
memory, syscalls, SEH handlers, floating point, or unknown-value guesses.
"""
import hashlib
import re
import struct

MAX_BYTES=16*1024**2
MAX_CODE=4096
MAX_STEPS=4096
MASK=2**32-1
SYSV_ABI='sysv_amd64_int32_1arg'
WIN64_ABI='win64_amd64_int32_1arg'
SUPPORTED_ABIS=(SYSV_ABI,WIN64_ABI)
PE_METHOD='pe-objdump-bounded-x86/1'
PE_MACHINE_AMD64=0x8664
PE32PLUS_MAGIC=0x020B
IMAGE_FILE_EXECUTABLE_IMAGE=0x0002
IMAGE_SCN_CNT_CODE=0x00000020
IMAGE_SCN_MEM_EXECUTE=0x20000000
UNW_FLAG_EHANDLER=0x01
UNW_FLAG_UHANDLER=0x02
UNW_FLAG_CHAININFO=0x04
REGS={'e'+r:r for r in ('ax','bx','cx','dx','si','di')}
REGS.update({f'r{i}d':f'r{i}' for i in range(8,16)})
ALIASES={'r'+r:r for r in ('ax','bx','cx','dx','si','di')}
ALIASES.update({f'r{i}':f'r{i}' for i in range(8,16)})
WIN64_CALLEE_SAVED_64={'rbx':'bx','rbp':'bp','rdi':'di','rsi':'si',**{f'r{i}':f'r{i}' for i in range(12,16)}}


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


def parse_pe32plus(raw,check=lambda:None):
    """Parse and bounds-check a little-endian PE32+ AMD64 executable image."""
    if len(raw)>MAX_BYTES or len(raw)<64:
        raise Unsupported('PE size/header outside supported scope')
    if raw[:2]!=b'MZ':
        raise Unsupported('Only little-endian PE32+ AMD64 executable with ordinary section/export metadata')
    e_lfanew=struct.unpack_from('<I',raw,0x3C)[0]
    if e_lfanew<64 or e_lfanew+24>len(raw) or raw[e_lfanew:e_lfanew+4]!=b'PE\x00\x00':
        raise Unsupported('Invalid or truncated PE header')
    machine,num_sections,_,_,_,opt_size,characteristics=struct.unpack_from('<HHIIIHH',raw,e_lfanew+4)
    if (machine!=PE_MACHINE_AMD64 or not 1<=num_sections<=96 or not 112<=opt_size<=4096
            or not (characteristics&IMAGE_FILE_EXECUTABLE_IMAGE)):
        raise Unsupported('Only little-endian PE32+ AMD64 executable with ordinary section/export metadata')
    opt_off=e_lfanew+24
    if opt_off+opt_size>len(raw):
        raise Unsupported('Truncated PE optional header')
    magic=struct.unpack_from('<H',raw,opt_off)[0]
    if magic!=PE32PLUS_MAGIC:
        raise Unsupported('Only PE32+ (0x020b) 64-bit images are supported')
    entry_point_rva=struct.unpack_from('<I',raw,opt_off+16)[0]
    image_base=struct.unpack_from('<Q',raw,opt_off+24)[0]
    section_align,file_align=struct.unpack_from('<II',raw,opt_off+32)
    size_of_image,size_of_headers=struct.unpack_from('<II',raw,opt_off+56)
    num_dirs=struct.unpack_from('<I',raw,opt_off+108)[0]
    if (image_base==0 or section_align==0 or file_align==0 or size_of_headers==0
            or size_of_image<=size_of_headers or num_dirs>64 or 112+num_dirs*8>opt_size):
        raise Unsupported('Invalid PE32+ optional header metadata')
    data_dirs=[struct.unpack_from('<II',raw,opt_off+112+i*8) for i in range(num_dirs)]
    sec_off=opt_off+opt_size
    sec_table_end=sec_off+num_sections*40
    if sec_table_end>len(raw) or sec_table_end>size_of_headers:
        raise Unsupported('Truncated or oversized PE section table')
    sections=[]
    for i in range(num_sections):
        check()
        name_b,vsz,va,rsz,rptr,_,_,_,_,schars=struct.unpack_from('<8sIIIIIIHHI',raw,sec_off+i*40)
        mapped=vsz if vsz>0 else rsz
        if va==0 or mapped==0 or va+mapped>size_of_image:
            raise Unsupported('PE section virtual extent outside image')
        if rsz>0:
            if rptr<sec_table_end or rptr+rsz>len(raw):
                raise Unsupported('PE section raw extent outside file')
        sections.append(dict(
            name=name_b.rstrip(b'\0').decode('latin1'),
            va=va,vsz=vsz,mapped=mapped,rsz=rsz,rptr=rptr,chars=schars,
            raw_mapped=min(mapped,rsz) if rsz>0 else 0,
        ))
    ordered=sorted(sections,key=lambda s:s['va'])
    for prev,cur in zip(ordered,ordered[1:]):
        if prev['va']+prev['mapped']>cur['va']:
            raise Unsupported('Overlapping PE sections')
    def rva_to_offset(rva,size=1):
        if rva<=0 or size<1:
            raise Unsupported('PE RVA outside mapped section')
        hits=[s for s in sections if s['va']<=rva and rva+size<=s['va']+s['raw_mapped']]
        if len(hits)!=1:
            raise Unsupported('PE RVA outside mapped raw section')
        sec=hits[0]
        off=sec['rptr']+(rva-sec['va'])
        if off+size>sec['rptr']+sec['rsz'] or off+size>len(raw):
            raise Unsupported('PE extent outside file')
        return off,sec
    pdata=[]
    if len(data_dirs)>3 and (data_dirs[3][0] or data_dirs[3][1]):
        prva,psz=data_dirs[3]
        if psz==0 or psz%12!=0 or psz//12>100000:
            raise Unsupported('Invalid PE exception directory (.pdata)')
        poff,_=rva_to_offset(prva,psz)
        for i in range(psz//12):
            if i%256==0:check()
            b,e,u=struct.unpack_from('<III',raw,poff+i*12)
            if b==0 and e==0 and u==0:continue
            if b==0 or e<=b or e>size_of_image:
                raise Unsupported('Invalid PE runtime function bounds')
            pdata.append((b,e,u))
    exports=[]
    if len(data_dirs)>0 and (data_dirs[0][0] or data_dirs[0][1]):
        erva,esz=data_dirs[0]
        if esz<40:
            raise Unsupported('Truncated PE export directory')
        eoff,_=rva_to_offset(erva,40)
        _,_,_,_,_,_,n_funcs,n_names,aof_rva,aon_rva,aono_rva=struct.unpack_from('<IIHHIIIIIII',raw,eoff)
        if n_funcs>100000 or n_names>100000:
            raise Unsupported('PE export inventory budget exceeded')
        aof_off=rva_to_offset(aof_rva,n_funcs*4)[0] if n_funcs else None
        aon_off=rva_to_offset(aon_rva,n_names*4)[0] if n_names else None
        aono_off=rva_to_offset(aono_rva,n_names*2)[0] if n_names else None
        for i in range(n_names):
            if i%128==0:check()
            name_rva=struct.unpack_from('<I',raw,aon_off+i*4)[0]
            ord_idx=struct.unpack_from('<H',raw,aono_off+i*2)[0]
            if ord_idx>=n_funcs:
                raise Unsupported('PE export ordinal out of bounds')
            noff,nsec=rva_to_offset(name_rva,1)
            sec_raw_end=nsec['rptr']+nsec['rsz']
            end=raw.find(b'\0',noff,min(sec_raw_end,noff+257))
            if end<0 or end==noff:
                raise Unsupported('Unterminated or empty PE export name')
            name=raw[noff:end].decode('utf-8',errors='replace')
            func_rva=struct.unpack_from('<I',raw,aof_off+ord_idx*4)[0]
            if func_rva==0:
                continue
            is_forwarder=erva<=func_rva<erva+esz
            exports.append(dict(name=name,rva=func_rva,forwarder=is_forwarder))
    return dict(image_base=image_base,entry_point_rva=entry_point_rva,size_of_image=size_of_image,
                sections=sections,pdata=pdata,exports=exports,rva_to_offset=rva_to_offset)


def is_supported_pe32plus_amd64(raw,check=lambda:None):
    try:
        parse_pe32plus(raw,check)
        return True
    except Unsupported:
        return False


def pe_function(raw,procedure,check=lambda:None):
    """Resolve one bounded executable PE32+ AMD64 function by export name or exact VA."""
    pe=parse_pe32plus(raw,check)
    rva_to_offset=pe['rva_to_offset']
    is_hex=bool(re.fullmatch(r'0x[0-9a-fA-F]{1,16}',procedure))
    want_va=int(procedure,16) if is_hex else None
    candidates=[]
    for exp in pe['exports']:
        check()
        if exp['name']==procedure or (is_hex and pe['image_base']+exp['rva']==want_va):
            if exp['forwarder']:
                raise Unsupported('PE export forwarder unsupported')
            candidates.append((exp['name'],exp['rva']))
    if not candidates and is_hex and want_va>=pe['image_base']:
        want_rva=want_va-pe['image_base']
        for b,_,_ in pe['pdata']:
            if b==want_rva:
                candidates.append((hex(want_va),b))
    if not candidates:
        raise Unsupported('PE function entry missing, unexported, or stripped')
    matches=[]
    for symbol,func_rva in candidates:
        check()
        off0,sec=rva_to_offset(func_rva,1)
        if not ((sec['chars']&IMAGE_SCN_CNT_CODE) and (sec['chars']&IMAGE_SCN_MEM_EXECUTE)):
            raise Unsupported('PE function target is not in an executable code section')
        for b,e,_ in pe['pdata']:
            if b<func_rva<e:
                raise Unsupported('PE function entry falls inside another runtime function')
        exact_pdata=[(b,e,u) for b,e,u in pe['pdata'] if b==func_rva]
        if len(exact_pdata)>1:
            raise Unsupported('Ambiguous PE runtime function metadata')
        if exact_pdata:
            _,end_rva,unwind_rva=exact_pdata[0]
            uoff,_=rva_to_offset(unwind_rva,4)
            ver_flags=raw[uoff]
            version=ver_flags&0x7
            flags=(ver_flags>>3)&0x1F
            if version not in (1,2) or (flags&(UNW_FLAG_EHANDLER|UNW_FLAG_UHANDLER|UNW_FLAG_CHAININFO)):
                raise Unsupported('SEH/unwind handler or chained unwind info unsupported')
            size=end_rva-func_rva
        else:
            sec_end_rva=sec['va']+sec['raw_mapped']
            bounds=[sec_end_rva,func_rva+MAX_CODE]
            for b,_,_ in pe['pdata']:
                if b>func_rva:bounds.append(b)
            for exp in pe['exports']:
                if not exp['forwarder'] and exp['rva']>func_rva:bounds.append(exp['rva'])
            if pe['entry_point_rva']>func_rva:
                bounds.append(pe['entry_point_rva'])
            size=min(bounds)-func_rva
        if not 0<size<=MAX_CODE:
            raise Unsupported('PE function has no bounded executable source mapping')
        file_offset,sec_end=rva_to_offset(func_rva,size)
        if sec_end is not sec or file_offset!=off0:
            raise Unsupported('PE function crosses section boundary')
        matches.append(dict(symbol=symbol,address=pe['image_base']+func_rva,rva=func_rva,size=size,
                            file_offset=file_offset,body=raw[file_offset:file_offset+size],format='pe32+'))
    unique={(r['address'],r['size'],r['file_offset']):r for r in matches}
    if len(unique)!=1:
        raise Unsupported('PE function entry missing, stripped, or ambiguous')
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


def evaluate(instructions,entry,argument,check=lambda:None,*,abi=SYSV_ABI):
    if abi==WIN64_ABI:
        return _evaluate_win64(instructions,entry,argument,check)
    if abi!=SYSV_ABI:
        raise Unsupported('Unsupported claim ABI: '+str(abi))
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


def _evaluate_win64(instructions,entry,argument,check=lambda:None):
    """Bounded Win64 AMD64 static evaluator: first int32 arg in ecx/rcx, int32 return in eax.

    Models Win64 32-byte caller shadow/home space [rsp+0x8..0x28) above the
    protected return address [0x10000..0x10008), private local frame below
    0x10000, and preservation of Win64 callee-saved registers
    (rbx, rbp, rdi, rsi, r12..r15). Fails closed on uninitialized reads
    (including edi/rdi), calls, syscalls, global/RIP memory, SIMD, and step bounds.
    """
    top=0x10000;floor=top-512;home_start=top+8;home_end=top+0x28
    saved_tokens={short:object() for short in WIN64_CALLEE_SAVED_64.values()}
    registers=dict(saved_tokens,cx=argument&MASK)
    memory={};sp=top;comparison=None;pc=entry;trace=[]

    def _check_slot(address,width):
        if top<=address<top+8 or top<address+width<=top+8:
            raise Unsupported('Stack access touches return address slot')
        in_local=sp<=address and address+width<=top
        in_home=home_start<=address and address+width<=home_end
        if not (in_local or in_home):
            raise Unsupported('Stack access outside private Win64 local/home frame')

    def _stack_address(operand,width=4):
        prefix='DWORD PTR ' if width==4 else 'QWORD PTR '
        m=re.fullmatch(prefix+r'\[(rbp|rsp)([+-]0x[0-9a-f]+)?\]',operand)
        if not m:raise Unsupported('Unsupported operand '+operand[:100])
        base=registers.get('bp') if m[1]=='rbp' else sp
        if type(base) is not int:raise Unsupported('Uninitialized frame register '+m[1])
        address=base+(int(m[2],16) if m[2] else 0)
        _check_slot(address,width)
        return address

    def _load_dword(address):
        if any(address+i not in memory for i in range(4)):
            raise Unsupported('Uninitialized stack read')
        raw_bytes=[memory[address+i] for i in range(4)]
        if not all(type(b) is int for b in raw_bytes):
            raise Unsupported('Opaque saved-register stack read')
        return int.from_bytes(bytes(raw_bytes),'little')

    def _store_dword(address,value):
        for i,b in enumerate((value&MASK).to_bytes(4,'little')):
            memory[address+i]=b

    def read(operand):
        operand=operand.strip()
        if operand in REGS:
            v=registers.get(REGS[operand])
            if type(v) is not int:raise Unsupported('Uninitialized register '+operand)
            return v
        if re.fullmatch(r'-?(?:0x[0-9a-f]+|[0-9]+)',operand):
            return int(operand,0)&MASK
        return _load_dword(_stack_address(operand,4))

    def write(operand,value):
        operand=operand.strip()
        value&=MASK
        if operand in REGS:
            registers[REGS[operand]]=value
            return
        _store_dword(_stack_address(operand,4),value)

    def lea(operand):
        if not operand.startswith('[') or not operand.endswith(']'):
            raise Unsupported('Unsupported LEA')
        expression=operand[1:-1];total=0;position=0
        for match in re.finditer(r'([+-]?)([a-z][a-z0-9]*|0x[0-9a-f]+|[0-9]+)(?:\*([1248]))?',expression):
            if match.start()!=position or (position and not match[1]):
                raise Unsupported('Unsupported address arithmetic')
            name=match[2];factor=int(match[3] or 1)
            if name in ALIASES:
                v=registers.get(ALIASES[name])
                if type(v) is not int:raise Unsupported('Uninitialized LEA register '+name)
                value=v
            elif re.fullmatch(r'0x[0-9a-f]+|[0-9]+',name):
                value=int(name,0)
            else:
                raise Unsupported('LEA outside low-word register arithmetic')
            total+=(-1 if match[1]=='-' else 1)*value*factor;position=match.end()
        if position!=len(expression):
            raise Unsupported('Unsupported address expression')
        return total&MASK

    def push_qword(val):
        nonlocal sp
        if sp-8<floor:raise Unsupported('Stack budget exceeded')
        sp-=8
        if type(val) is int:
            for i,b in enumerate((val&(2**64-1)).to_bytes(8,'little')):memory[sp+i]=b
        else:
            for i in range(8):memory[sp+i]=(val,i)

    def pop_qword():
        nonlocal sp
        if sp+8>top:raise Unsupported('Stack underflow')
        if any(sp+i not in memory for i in range(8)):raise Unsupported('Uninitialized stack pop')
        items=[memory.pop(sp+i) for i in range(8)]
        sp+=8
        if all(type(x) is int for x in items):
            return int.from_bytes(bytes(items),'little')
        if all(isinstance(x,tuple) and x==(items[0][0],i) for i,x in enumerate(items)):
            return items[0][0]
        raise Unsupported('Corrupted opaque stack slot')

    for _ in range(MAX_STEPS):
        check()
        if pc not in instructions:raise Unsupported('Control flow outside decoded function')
        trace.append(pc);next_pc,op,text=instructions[pc];args=[a.strip() for a in text.split(',')] if text else []
        if op=='nop' and not args:pass
        elif op=='push' and len(args)==1 and args[0] in WIN64_CALLEE_SAVED_64:
            push_qword(registers[WIN64_CALLEE_SAVED_64[args[0]]])
        elif op=='pop' and len(args)==1 and args[0] in WIN64_CALLEE_SAVED_64:
            registers[WIN64_CALLEE_SAVED_64[args[0]]]=pop_qword()
        elif op=='mov' and args==['rbp','rsp']:
            registers['bp']=sp
        elif op=='leave' and not args:
            bp_val=registers.get('bp')
            if type(bp_val) is not int or not floor<=bp_val<=top-8:
                raise Unsupported('Invalid Win64 frame restoration')
            sp=bp_val;registers['bp']=pop_qword()
        elif op in ('sub','add') and len(args)==2 and args[0]=='rsp':
            if not re.fullmatch(r'0x[0-9a-f]+|[0-9]+',args[1]):
                raise Unsupported('Unsupported stack adjustment')
            delta=int(args[1],0)
            new_sp=sp+(-delta if op=='sub' else delta)
            if not floor<=new_sp<=top:raise Unsupported('Stack budget exceeded')
            sp=new_sp;comparison=None
        elif op=='mov' and len(args)==2:
            write(args[0],read(args[1]))
        elif op=='lea' and len(args)==2 and args[0] in REGS:
            write(args[0],lea(args[1]))
        elif op in ('add','sub','xor','and','or','imul') and len(args)==2:
            if op in ('xor','sub') and args[0]==args[1] and args[0] in REGS:a=b=0
            else:a,b=read(args[0]),read(args[1])
            value={'add':lambda:a+b,'sub':lambda:a-b,'xor':lambda:a^b,'and':lambda:a&b,'or':lambda:a|b,'imul':lambda:a*b}[op]()
            write(args[0],value);comparison=None
        elif op=='imul' and len(args)==3 and args[0] in REGS:
            write(args[0],read(args[1])*read(args[2]));comparison=None
        elif op in ('shl','sal','shr','sar') and len(args)==2 and args[0] in REGS:
            a=read(args[0]);count=read(args[1])&31
            value=(a<<count) if op in ('shl','sal') else (signed(a)>>count if op=='sar' else a>>count)
            write(args[0],value);comparison=None
        elif op in ('neg','not') and len(args)==1 and args[0] in REGS:
            a=read(args[0])
            write(args[0],(-a) if op=='neg' else (~a));comparison=None
        elif op in ('cmp','test') and len(args)==2:
            a,b=read(args[0]),read(args[1]);comparison=(a,b) if op=='cmp' else (a&b,0)
        elif op=='jmp' or op in ('je','jz','jne','jnz','jl','jle','jg','jge','jb','jbe','ja','jae','js','jns'):
            m=re.fullmatch(r'(?:0x)?([0-9a-fA-F]+)(?: <[^\n]*>)?',text)
            if not m:raise Unsupported('Indirect/unknown control transfer')
            target=int(m[1],16)
            if target not in instructions:raise Unsupported('Branch outside function')
            if op=='jmp':taken=True
            else:
                if comparison is None:raise Unsupported('Unknown condition flags')
                a,b=comparison;sa,sb=signed(a),signed(b)
                taken={'je':a==b,'jz':a==b,'jne':a!=b,'jnz':a!=b,'jl':sa<sb,'jle':sa<=sb,
                       'jg':sa>sb,'jge':sa>=sb,'jb':a<b,'jbe':a<=b,'ja':a>b,'jae':a>=b,
                       'js':signed((a-b)&MASK)<0,'jns':signed((a-b)&MASK)>=0}[op]
            if taken:next_pc=target
        elif op=='ret' and not args:
            if sp!=top or any(registers.get(short) is not tok for short,tok in saved_tokens.items()):
                raise Unsupported('Win64 callee-saved register or stack restoration violation')
            return dict(observed_return=signed(read('eax')),steps=len(trace),trace_sha256=hashlib.sha256(
                ','.join(hex(x) for x in trace).encode()).hexdigest(),trace_addresses=[hex(x) for x in trace[:128]],
                trace_truncated=len(trace)>128)
        else:
            raise Unsupported('Unsupported Win64 instruction '+op+' '+text[:80])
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
