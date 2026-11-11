"""Typed claims and deterministic independent verdicts on the existing evidence journal."""
import hashlib
import os
from pathlib import Path
import re
import shutil

from rea_claim_machine import MAX_BYTES, Unsupported, decode, elf_function, evaluate
from rea_model_adapter import object_schema, validate
from rea_operations import fingerprint, Invocation
from rea_orchestrator import Context
from rea_task_store import RecoveryRequired

ABI='sysv_amd64_int32_1arg'
METHOD='elf-objdump-bounded-x86/1'
INTEGER={'type':'integer','minimum':-(2**31),'maximum':2**31-1}
CLAIM=object_schema(dict(kind={'type':'string','enum':['function_return']},
    abi={'type':'string','enum':[ABI]},procedure={'type':'string','minLength':1,'maxLength':256,
        'pattern':r'^(?:0x[0-9a-fA-F]{1,16}|[A-Za-z_?$@.][A-Za-z0-9_?$@.:]{0,255})$'},
    arguments={'type':'array','items':INTEGER,'minItems':1,'maxItems':1},expected_return=INTEGER,
    evidence_refs={'type':'array','items':{'type':'integer','minimum':1},'minItems':1,'maxItems':16}))
PARAMETERS=object_schema(dict(source_decision={'type':'integer','minimum':1},
    index={'type':'integer','minimum':0,'maximum':2},claim=CLAIM))
LIMITATIONS=['One declared SysV AMD64 int32 argument/result and one input only.',
    'Independent static instruction evaluation, not observed target execution or whole-function equivalence.',
    'No calls, syscalls, external/global memory, unknown registers, floating point or unbounded loops.',
    'Unstructured rationale/hypotheses remain unverified; a model sufficient assessment is not a verdict.']


def identity():
    binary=shutil.which('objdump') if os.name=='posix' else None
    path=Path(binary).resolve() if binary else None
    return dict(method=METHOD,decoder_path=str(path) if path else None,
                decoder_sha256=hashlib.sha256(path.read_bytes()).hexdigest() if path else None)


def verify(ctx,params,expected_identity=None):
    validate(params,PARAMETERS);ctx.check()
    evidence={e['id']:e for e in ctx.evidence()};source=evidence.get(params['source_decision'])
    claim=params['claim'];refs=claim['evidence_refs']
    if (source is None or source['kind']!='agent_decision'
            or source['payload']['decision'].get('claims',[])[params['index']:params['index']+1]!=[claim]
            or not set(refs)<=set(source['payload']['decision']['evidence_refs'])
            or any(ref not in evidence or ref>=source['id'] for ref in refs)):
        raise RecoveryRequired('Claim is missing, changed, or cites foreign/noncausal evidence')
    profile=expected_identity if expected_identity is not None else identity()
    verdict=dict(schema='rea.claim-verdict/1',target_sha256=ctx.master.digest,
        source_decision=source['id'],source_role=source['agent'],claim_index=params['index'],claim=claim,
        status='unsupported',reason=None,observed_return=None,method=METHOD,decoder=profile,
        scope='declared-ABI, single-input, bounded independent static evaluation',
        confidence='unsupported',limitations=LIMITATIONS)
    prior=[e for e in evidence.values() if e['kind']=='claim_verdict']
    try:
        if len(prior)>=16:raise Unsupported('Per-run claim evaluation budget exhausted (16)')
        if identity()!=profile:raise RecoveryRequired('Independent decoder identity changed')
        if not profile['decoder_path']:raise Unsupported('Independent objdump decoder unavailable on this host')
        with ctx.path.open('rb') as stream:raw=stream.read(MAX_BYTES+1)
        if len(raw)>MAX_BYTES:raise Unsupported('Target exceeds independent evaluator 16 MiB limit')
        if hashlib.sha256(raw).hexdigest()!=ctx.master.digest:raise RecoveryRequired('Claim target bytes changed')
        function=elf_function(raw,claim['procedure'],ctx.check)
        from rea_analysis import StaticAnalysis
        service=StaticAnalysis(ctx.path,ctx.check)
        environment=dict(os.environ,LC_ALL='C')
        disassembly=service.command([profile['decoder_path'],'-d','-z','-w','-Mintel',
            '--start-address='+hex(function['address']),
            '--stop-address='+hex(function['address']+function['size']),str(ctx.path)],
            timeout=5,env=environment,operation='Independent claim disassembly')
        instructions=decode(disassembly,function)
        result=evaluate(instructions,function['address'],claim['arguments'][0],ctx.check)
        ctx.check()
        if identity()!=profile:raise RecoveryRequired('Independent decoder changed during validation')
        verdict.update(result,status='verified' if result['observed_return']==claim['expected_return'] else 'refuted',
            confidence='bounded-static',reason='Independent machine-code result compared with typed claim',
            function=dict(symbol=function['symbol'],entry_address=hex(function['address']),
                file_offset=function['file_offset'],bytes=function['body'].hex(),
                code_sha256=hashlib.sha256(function['body']).hexdigest()),
            disassembly=disassembly,disassembly_sha256=hashlib.sha256(disassembly.encode()).hexdigest())
    except (Unsupported,OSError,TimeoutError,ValueError) as exc:
        ctx.check();verdict.update(status='unsupported',reason=str(exc)[:600],confidence='unsupported')
    ident=ctx.publish('claim_verdict',verdict,[source['id'],*refs])
    return dict(evidence_ref=ident,**verdict)


def collect(loop):
    """Existing coordinator receipts deduplicate each source/index across all resumes."""
    ctx=Context(loop.master,'independent-validator')
    for source in ctx.evidence('agent_decision'):
        for index,claim in enumerate(source['payload']['decision'].get('claims',[])):
            key=f"claim/{source['id']}/{index}"
            if key in loop.checked_claims:continue
            params=dict(source_decision=source['id'],index=index,claim=claim)
            if loop.coordinator:
                loop.coordinator.execute(key,Invocation('core.claim_verify',params,
                    evidence_refs=tuple(dict.fromkeys([source['id'],*claim['evidence_refs']]))))
            else:verify(ctx,params)
            loop.checked_claims.add(key)
    return summarize(ctx.evidence('claim_verdict'))


def summarize(rows):
    counts={s:sum(r['payload']['status']==s for r in rows) for s in ('verified','refuted','unsupported')}
    return dict(method=METHOD,**counts,verdicts=[dict(evidence_ref=r['id'],source_decision=r['payload']['source_decision'],
        source_role=r['payload']['source_role'],claim=r['payload']['claim'],status=r['payload']['status'],
        observed_return=r['payload']['observed_return'],reason=r['payload']['reason']) for r in rows],
        overall_goal_verified=False,unstructured_text_verified=False,limitations=LIMITATIONS)
