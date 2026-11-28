"""Offline typed evidence for a pinned, benign ELF and two bounded AMD64 slices."""
import hashlib
import json
import re
import struct

from rea_cli_behavior import TARGET
from rea_model_adapter import object_schema, validate
from rea_operations import canonical, fingerprint

SCHEMA = 'rea.static-evidence/1'
PROFILE = 'rea.static-evidence.sort-elf/1'
ABI = 'sysv-amd64'
GHIDRA_SHA = '3ae729fdc9c6a2b0cfd98e083f6d1a680e243f19c292b0d840b8f0c0bfd9ed77'
GHIDRA_BASE = 0x100000
RANGES = ((0x1120, 0x11df), (0x1360, 0x1453), (0x18b0, 0x18b4), (0x1b20, 0x1b24))
SOURCE_LIMITS = {'elf': 65536, 'objdump': 65536, 'ghidra': 131072}
SOURCE_VERSIONS = {'elf': 'ELF64 ET_DYN', 'objdump': 'GNU objdump (GNU Binutils for Ubuntu) 2.46',
                   'ghidra': '12.1.4'}
CARD_LIMIT, PROJECTION_LIMIT = 4096, 28672
LINE = re.compile(r'^\s*([0-9a-f]+):\s*((?:[0-9a-f]{2}[ \t]+)+)([a-z][a-z0-9]*)\s*(.*)$')
HEX_ADDRESS = {'type': 'string', 'pattern': r'0x(?:0|[1-9a-f][0-9a-f]{0,15})'}
DIGEST = {'type': 'string', 'pattern': r'[0-9a-f]{64}'}
TEXT = {'type': 'string', 'minLength': 1, 'maxLength': 240}


def literal(*values):
    return {'type': 'string', 'enum': list(values)}


def array(items, maximum, minimum=1):
    return {'type': 'array', 'items': items, 'minItems': minimum, 'maxItems': maximum}


NO = {'type': 'boolean', 'enum': [False]}
YES = {'type': 'boolean', 'enum': [True]}
VARIANTS = {
    'direct_call': ('observed', object_schema(dict(mnemonic=literal('call'), target=HEX_ADDRESS,
                    target_entry_reported=YES))),
    'indirect_transfer': ('observed', object_schema(dict(mnemonic=literal('jmp'), operand=literal('rax'),
                         flow=literal('tail_jump'), runtime_observed=NO))),
    'indirect_target_candidate': ('candidate', object_schema(dict(target=HEX_ADDRESS,
                                  basis=literal('ghidra_computed_jump_reference'),
                                  target_entry_reported=YES, runtime_observed=NO))),
    'verified_indirect_target': ('verified_static_conditional', object_schema(dict(target=HEX_ADDRESS,
        selector=object_schema(dict(register=literal('edi_at_entry'), relation=literal('eq_zero', 'ne_zero'))),
        guard=object_schema(dict(register=literal('rsi_at_entry'), type=literal('uint64'),
                                 relation=literal('gt'), value={'type': 'integer', 'enum': [1]})),
        transfer=literal('tail_jump'), scope=literal('dispatcher-entry-to-transfer'), runtime_observed=NO))),
    'abi_data_flow': ('verified_static', {'anyOf': [
        object_schema(dict(scope=literal('seed-to-rng-on-nonempty-path'),
                           argument_index={'type': 'integer', 'enum': [3]}, steps=array(array(TEXT, 4, 4), 12),
                           return_register=literal('eax'), guard=literal('generator_rdi_nonzero'))),
        object_schema(dict(scope=literal('rng-result-use-in-record-loop'), team_store=HEX_ADDRESS,
                           score_store=HEX_ADDRESS, team_bits=TEXT, score=TEXT, equivalence_claim=NO)),
    ]}),
    'decompiler_uncertainty': ('unresolved', object_schema(dict(message=TEXT,
                                origin=literal('decompiler_warning', 'cross_source_discrepancy')))),
}
ADDRESS_CONTEXT = object_schema(dict(target_sha256=literal(TARGET), machine=literal('x86_64'),
    abi=literal(ABI), address_space=literal('elf-link-va'), link_base=literal('0x0'),
    ghidra_image_base=literal('0x100000'), runtime_base=literal('not_observed')))
FACT_SCHEMA = {'anyOf': [
    object_schema(dict(schema=literal(SCHEMA), kind=literal(kind), certainty=literal(certainty),
        site=HEX_ADDRESS, context=ADDRESS_CONTEXT, instruction_refs=array(HEX_ADDRESS, 64),
        details=details, sources={'anyOf': [
            object_schema(dict(elf=DIGEST, objdump=DIGEST)),
            object_schema(dict(elf=DIGEST, objdump=DIGEST, ghidra=DIGEST)),
        ]}, model_transfer=literal('blocked')))
    for kind, (certainty, details) in VARIANTS.items()
]}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def address(value):
    require(type(value) is int and 0 <= value < 1 << 64, 'Invalid static address')
    return f'0x{value:x}'


def source(kind, data, version):
    require(kind in SOURCE_LIMITS and 0 < len(data) <= SOURCE_LIMITS[kind],
            'Static source size or kind differs')
    require(SOURCE_VERSIONS[kind] == version, 'Static source version is outside this profile')
    return dict(kind=kind, target_sha256=TARGET, version=version, raw_hex=data.hex(),
                sha256=sha(data))


def source_bytes(kind, payload):
    require(payload.get('kind') == kind and isinstance(payload.get('raw_hex'), str)
            and len(payload['raw_hex']) <= 2 * SOURCE_LIMITS[kind], 'Static source shape differs')
    raw = bytes.fromhex(payload['raw_hex'])
    require(source(kind, raw, payload['version']) == payload, 'Static source identity differs')
    return raw


def _segments(data):
    require(len(data) >= 64 and data[:7] == b'\x7fELF\x02\x01\x01' and
            struct.unpack_from('<HHI', data, 16) == (3, 62, 1), 'Expected ELF64 AMD64 PIE')
    start = struct.unpack_from('<Q', data, 32)[0]
    entsize, count = struct.unpack_from('<HH', data, 54)
    require(entsize == 56 and 0 < count <= 64 and start + entsize * count <= len(data),
            'Invalid ELF program headers')
    loads = [struct.unpack_from('<IIQQQQQQ', data, start + entsize * i) for i in range(count)]
    loads = [segment for segment in loads if segment[0] == 1]
    require(loads and min(segment[3] for segment in loads) == 0, 'ELF link base differs')
    return [(off, va, size) for _, flags, off, va, _, size, _, _ in loads if flags & 1]


def _disassembly(raw, binary):
    segments = _segments(binary)
    rows = {}
    for line in raw.decode('ascii').splitlines():
        match = LINE.fullmatch(line)
        if match is None:
            require(not re.match(r'^\s*[0-9a-f]+:', line), 'Unsupported instruction in captured slice')
            continue
        pc, encoded, mnemonic, operands = match.groups()
        pc = int(pc, 16)
        opbytes = bytes.fromhex(encoded)
        offsets = [off + pc - va for off, va, size in segments
                   if va <= pc and pc + len(opbytes) <= va + size]
        require(pc not in rows and len(offsets) == 1 and
                any(lo <= pc and pc + len(opbytes) <= hi for lo, hi in RANGES)
                and binary[offsets[0]:offsets[0] + len(opbytes)] == opbytes,
                'Instruction bytes or address differ from executable segment')
        operands = operands.split('#')[0].split('<')[0].strip().lower()
        rows[pc] = (''.join(encoded.split()), mnemonic, operands)
    return rows


def _insn(rows, pc, mnemonic, operand, encoded):
    require(rows.get(pc) == (encoded, mnemonic, operand),
            f'Unexpected {mnemonic} operands or machine encoding at {address(pc)}')
    return pc


def _relative(rows, pc, mnemonic, prefix, *, base_register=None, width=4):
    require(pc in rows, f'Missing relative instruction at {address(pc)}')
    encoded, actual, operand = rows[pc]
    raw = bytes.fromhex(encoded)
    opcode = bytes.fromhex(prefix)
    require(actual == mnemonic and raw[:-width] == opcode, 'Relative instruction encoding differs')
    delta = int.from_bytes(raw[-width:], 'little', signed=True)
    target = pc + len(raw) + delta
    if base_register:
        require(operand == f'{base_register},[rip+{address(delta)}]', 'RIP-relative operand differs')
    else:
        require(operand == f'{target:x}', 'Relative branch operand differs')
    return target


def _span(rows, begin, end):
    pcs = []
    while begin < end:
        require(begin in rows, f'Missing assembly anchor at {address(begin)}')
        encoded, _, _ = rows[begin]
        pcs.append(begin)
        begin += len(encoded) // 2
    require(begin == end, 'Instruction interval is not contiguous')
    return pcs


def derive(sources):
    """Produce a sealed set of facts and scoped deductions, never provider claims."""
    require(set(sources) == set(SOURCE_LIMITS), 'Static proof source is missing')
    binary, decoded, ghidra_raw = (source_bytes(key, sources[key]) for key in
                                   ('elf', 'objdump', 'ghidra'))
    require(sha(binary) == TARGET and sha(ghidra_raw) == GHIDRA_SHA, 'Unenrolled binary or static source')
    rows = _disassembly(decoded, binary)
    ghidra = json.loads(ghidra_raw)
    require(ghidra['target_sha256'] == TARGET and ghidra['image_base'] == '0x00100000' and
            ghidra['provider'] == 'ghidra-headless' and ghidra['version'] == sources['ghidra']['version']
            and ghidra['truncated'] is False, 'Ghidra source or address base differs')
    functions = {int(item['entry'], 16) - GHIDRA_BASE: item for item in ghidra['functions']}
    result = []

    def emit(kind, status, site, pcs, details, *, ghidra_source=False):
        keys = ['elf', 'objdump'] + (['ghidra'] if ghidra_source else [])
        record = dict(schema=SCHEMA, kind=kind, certainty=status, site=address(site),
                           context=dict(target_sha256=TARGET, machine='x86_64', abi=ABI,
                                        address_space='elf-link-va', link_base='0x0',
                                        ghidra_image_base=address(GHIDRA_BASE), runtime_base='not_observed'),
                           instruction_refs=[address(pc) for pc in pcs], details=details,
                           sources={key: sources[key]['sha256'] for key in keys},
                           model_transfer='blocked')
        validate(record, FACT_SCHEMA)
        result.append(record)

    for site, expected in ((0x11cd, 0x1370), (0x13a0, 0x1360), (0x13b9, 0x1360), (0x11da, 0x1430)):
        target = _relative(rows, site, 'call', 'e8')
        require(target == expected and target in functions, 'Direct call target differs')
        emit('direct_call', 'observed', site, [site], dict(mnemonic='call', target=address(target),
             target_entry_reported=True), ghidra_source=True)

    for pc, mnemonic, operand, code in (
        (0x1430, 'test', 'edi,edi', '85ff'),
        (0x1439, 'mov', 'rdi,rsi', '4889f7'),
        (0x143c, 'mov', 'rsi,rdx', '4889d6'),
        (0x1446, 'cmovne', 'rax,rdx', '480f45c2'),
        (0x144a, 'cmp', 'rdi,0x1', '4883ff01'),
        (0x1450, 'jmp', 'rax', 'ffe0'),
        (0x1452, 'ret', '', 'c3'),
        (0x11d2, 'mov', 'rdx,rbx', '4889da'),
        (0x11d5, 'mov', 'rsi,r14', '4c89f6'),
        (0x11d8, 'mov', 'edi,ebp', '89ef'),
    ):
        _insn(rows, pc, mnemonic, operand, code)
    require(_relative(rows, 0x144e, 'jbe', '76', width=1) == 0x1452, 'Count guard differs')
    default = _relative(rows, 0x1432, 'lea', '488d05', base_register='rax')
    alternate = _relative(rows, 0x143f, 'lea', '488d15', base_register='rdx')
    require((default, alternate) == (0x1b20, 0x18b0), 'Indirect branch alternatives differ')
    site = 0x1450
    dispatch = functions[0x1430]
    observed_candidates = sorted(int(edge['to'], 16) - GHIDRA_BASE for edge in dispatch['edges']
                                 if int(edge['from'], 16) - GHIDRA_BASE == site and edge['kind'] == 'jump'
                                 and edge['resolved_entry'])
    require(observed_candidates == sorted((default, alternate)) and
            [int(pc, 16) - GHIDRA_BASE for pc in dispatch['computed_flows']] == [site],
            'Historical computed jump candidates differ')
    emit('indirect_transfer', 'observed', site, [site],
         dict(mnemonic='jmp', operand='rax', flow='tail_jump', runtime_observed=False))
    for target, condition, load_pc in ((default, 'eq_zero', 0x1432),
                                       (alternate, 'ne_zero', 0x143f)):
        require(target in functions and target in rows, 'Candidate entry lacks dual evidence')
        _insn(rows, target, 'endbr64', '', 'f30f1efa')
        emit('indirect_target_candidate', 'candidate', site, [load_pc, site],
             dict(target=address(target), basis='ghidra_computed_jump_reference',
                  target_entry_reported=True, runtime_observed=False), ghidra_source=True)
        emit('verified_indirect_target', 'verified_static_conditional', site,
             _span(rows, 0x1430, 0x1453) + [target],
             dict(target=address(target), selector=dict(register='edi_at_entry', relation=condition),
                  guard=dict(register='rsi_at_entry', type='uint64', relation='gt', value=1),
                  transfer='tail_jump', scope='dispatcher-entry-to-transfer',
                  runtime_observed=False), ghidra_source=True)

    for pc, mnemonic, operand, code in (
        (0x11be, 'mov', 'edx,dword ptr [rsp+0x1c]', '8b54241c'),
        (0x11a3, 'mov', 'rdi,qword ptr [rbx+0x18]', '488b7b18'),
        (0x11a7, 'lea', 'rsi,[rsp+0x1c]', '488d74241c'),
        (0x11b5, 'test', 'eax,eax', '85c0'),
        (0x11b9, 'mov', 'r14d,dword ptr [rsp+0xc]', '448b74240c'),
        (0x11c2, 'lea', 'rbx,[rsp+0x20]', '488d5c2420'),
        (0x11c7, 'mov', 'rsi,rbx', '4889de'),
        (0x11ca, 'mov', 'rdi,r14', '4c89f7'),
        (0x1370, 'push', 'r12', '4154'),
        (0x1372, 'push', 'rbp', '55'),
        (0x1373, 'push', 'rbx', '53'),
        (0x1374, 'sub', 'rsp,0x8', '4883ec08'),
        (0x1378, 'mov', 'dword ptr [rsp+0x4],edx', '89542404'),
        (0x137c, 'test', 'rdi,rdi', '4885ff'),
        (0x1385, 'mov', 'rbp,rdi', '4889fd'),
        (0x1388, 'xor', 'r11d,r11d', '4531db'),
        (0x138b, 'lea', 'rdi,[rsp+0x4]', '488d7c2404'),
        (0x1360, 'imul', 'eax,dword ptr [rdi],0x19660d', '69070d661900'),
        (0x1366, 'add', 'eax,0x3c6ef35f', '055ff36e3c'),
        (0x136b, 'mov', 'dword ptr [rdi],eax', '8907'),
        (0x136d, 'ret', '', 'c3'),
        (0x13a8, 'shr', 'eax,0x17', 'c1e817'),
        (0x13ad, 'mov', 'ebx,eax', '89c3'),
        (0x13b2, 'and', 'ebx,0x3', '83e303'),
        (0x13be, 'shr', 'eax,0x10', 'c1e810'),
        (0x13a5, 'xor', 'r8d,r8d', '4531c0'),
        (0x13c1, 'movsxd', 'rdx,eax', '4863d0'),
        (0x13c4, 'imul', 'rdx,rdx,0x288df0cb', '4869d2cbf08d28'),
        (0x13cb, 'shr', 'rdx,0x24', '48c1ea24'),
        (0x13cf, 'imul', 'r12d,edx,0x65', '446be265'),
        (0x13d3, 'sub', 'eax,r12d', '4429e0'),
        (0x13d6, 'mov', 'edx,eax', '89c2'),
        (0x13de, 'mov', 'r12d,dword ptr [r10+rax*4]', '458b2482'),
        (0x13e2, 'imul', 'r12d,edx', '440fafe2'),
        (0x13e6, 'add', 'r8d,r12d', '4501e0'),
        (0x1402, 'add', 'rsi,0xc', '4883c60c'),
        (0x1406, 'mov', 'dword ptr [rsi-0xc],r8d', '448946f4'),
        (0x140a, 'mov', 'dword ptr [rsi-0x8],ebx', '895ef8'),
    ):
        _insn(rows, pc, mnemonic, operand, code)
    require(_relative(rows, 0x137f, 'je', '0f84') == 0x1412, 'Record loop entry guard differs')
    require(_relative(rows, 0x11b0, 'call', 'e8') == 0x1460
            and _relative(rows, 0x11b7, 'je', '74', width=1) == 0x1220, 'Caller parse path differs')
    emit('abi_data_flow', 'verified_static', 0x11cd,
         [0x11a3, 0x11a7, 0x11b0, 0x11b5, 0x11b7] + _span(rows, 0x11b9, 0x11d2)
         + _span(rows, 0x1370, 0x13a5) + _span(rows, 0x1360, 0x136e),
         dict(scope='seed-to-rng-on-nonempty-path', argument_index=3,
              steps=[['0x11be', 'value32', 'caller_rsp+0x1c', 'edx'],
                     ['0x11cd', 'value32', 'sysv_argument_3', 'edx'],
                     ['0x1378', 'value32', 'edx', 'generator_rsp+0x4'],
                     ['0x138b', 'address64', '&(generator_rsp+0x4)', 'rdi'],
                     ['0x13a0', 'address64', 'sysv_argument_1', 'rdi'],
                     ['0x1360', 'read32', '[rdi]', 'eax'],
                     ['0x1366', 'value32', 'eax+0x3c6ef35f', 'eax'],
                     ['0x136b', 'write32', 'eax', '[rdi]']],
              return_register='eax', guard='generator_rdi_nonzero'))
    emit('abi_data_flow', 'verified_static', 0x13a0,
         [0x13a0, 0x13a5, 0x13a8, 0x13ad, 0x13b2, 0x13b9, 0x13be, 0x13c1, 0x13c4, 0x13cb,
          0x13cf, 0x13d3, 0x13d6, 0x13de, 0x13e2, 0x13e6, 0x1402, 0x1406, 0x140a],
         dict(scope='rng-result-use-in-record-loop', team_store='0x140a', score_store='0x1406',
              team_bits='(eax >> 23) & 3', score='later RNG outputs feed score accumulation',
              equivalence_claim=False))
    for warning in re.findall(r'/\* (WARNING: .*?) \*/', dispatch['pseudocode']):
        emit('decompiler_uncertainty', 'unresolved', site, [site], dict(message=warning,
             origin='decompiler_warning'), ghidra_source=True)
    require(sum(row['kind'] == 'decompiler_uncertainty' for row in result) == 2,
            'Required Ghidra warnings are incomplete')
    gen = functions[0x1370]['pseudocode']
    rng = functions[0x1360]['pseudocode']
    require('FUN_00101370(long param_1,int *param_2)' in gen and 'FUN_00101360()' in gen
            and 'void FUN_00101360(int *param_1)' in rng, 'Decompiler ABI discrepancy differs')
    emit('decompiler_uncertainty', 'unresolved', 0x1370, [0x1378, 0x138b, 0x13a0, 0x136b],
         dict(origin='cross_source_discrepancy', message='Missing generator argument, RNG pointer and return in decompiler model'),
         ghidra_source=True)
    instructions = {address(pc): dict(bytes=row[0], mnemonic=row[1], operands=row[2])
                    for pc, row in rows.items()}
    return result, instructions


def _project(sources, source_rows, rows, *, card_limit=CARD_LIMIT, byte_limit=PROJECTION_LIMIT):
    """Allowlist cards; a caller must separately admit any provider transmission."""
    require(type(card_limit) is int and 0 < card_limit <= CARD_LIMIT and
            type(byte_limit) is int and 0 < byte_limit <= PROJECTION_LIMIT, 'Invalid static projection limits')
    facts, instructions = derive(sources)
    require([row['payload'] for row in rows] == facts, 'Static projection facts incomplete or inconsistent')
    require(set(source_rows) == set(sources) and all(source_rows[key]['payload'] == value
                    for key, value in sources.items()), 'Static projection source rows differ')
    cards = []
    for evidence in rows:
        fact = evidence['payload']
        # Preserve every required address, relation and warning. Never truncate a card.
        card = dict(schema='rea.static-evidence-card/1', evidence_ref=evidence['id'],
                    evidence_sha256=evidence['source_sha256'], kind=fact['kind'],
                    certainty=fact['certainty'], site=fact['site'], context=fact['context'],
                    details=fact['details'], anchors=[dict(address=pc, **instructions[pc])
                                                      for pc in fact['instruction_refs']],
                    sources=[dict(kind=key, tool_version=sources[key]['version'],
                                  ref=source_rows[key]['id'], payload_sha256=source_rows[key]['source_sha256'],
                                  artifact_sha256=digest)
                             for key, digest in fact['sources'].items()])
        require(len(canonical(card).encode()) <= card_limit, 'Static card exceeds byte limit')
        cards.append(card)
    manifest = dict(schema='rea.static-evidence-projection/1', transfer='blocked', cards=cards)
    require(len(canonical(manifest).encode()) <= byte_limit, 'Static projection exceeds byte limit')
    return manifest
