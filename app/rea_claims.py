"""Typed claims and deterministic independent verdicts on the existing evidence journal."""
import hashlib
import ntpath
import os
from pathlib import Path
import re
import shutil

from rea_claim_machine import (
    MAX_BYTES,
    PE_METHOD,
    SYSV_ABI,
    WIN64_ABI,
    Unsupported,
    decode,
    elf_function,
    evaluate,
    is_supported_pe32plus_amd64,
    pe_function,
)
from rea_model_adapter import object_schema, validate
from rea_operations import fingerprint, Invocation
from rea_orchestrator import Context
from rea_task_store import RecoveryRequired

ABI=SYSV_ABI
ABIS=(ABI,WIN64_ABI)
METHOD='elf-objdump-bounded-x86/1'
METHODS=(METHOD,PE_METHOD)
INTEGER={'type':'integer','minimum':-(2**31),'maximum':2**31-1}


def claim_schema(abis=ABIS):
    """Build a strict function_return claim JSON Schema scoped to explicit ABI(s)."""
    if isinstance(abis,(str,bytes)) or not isinstance(abis,(tuple,list)):
        raise ValueError('Claim schema ABIs must be a non-empty tuple or list')
    selected=list(abis)
    if not selected or len(set(selected))!=len(selected) or any(a not in ABIS for a in selected):
        raise ValueError('Unsupported or duplicate claim ABI selection')
    return object_schema(dict(kind={'type':'string','enum':['function_return']},
        abi={'type':'string','enum':selected},procedure={'type':'string','minLength':1,'maxLength':256,
            'pattern':r'^(?:0x[0-9a-fA-F]{1,16}|[A-Za-z_?$@.][A-Za-z0-9_?$@.:]{0,255})$'},
        arguments={'type':'array','items':INTEGER,'minItems':1,'maxItems':1},expected_return=INTEGER,
        evidence_refs={'type':'array','items':{'type':'integer','minimum':1},'minItems':1,'maxItems':16}))


def schema_claim_abis(schema):
    """Return the canonical tuple of allowed claim ABIs from a decision schema."""
    if not isinstance(schema,dict):
        raise ValueError('Invalid decision schema')
    claims=(schema.get('properties') or {}).get('claims')
    if not isinstance(claims,dict):
        raise ValueError('Decision schema missing claims property')
    items=claims.get('items')
    if not isinstance(items,dict):
        raise ValueError('Decision schema missing claims.items')
    branches=items['anyOf'] if 'anyOf' in items else [items]
    if not isinstance(branches,list) or not branches:
        raise ValueError('Decision schema claims.items branches invalid')
    collected=[]
    for branch in branches:
        if not isinstance(branch,dict):
            raise ValueError('Invalid claim schema branch')
        abi_spec=(branch.get('properties') or {}).get('abi')
        enum=abi_spec.get('enum') if isinstance(abi_spec,dict) else None
        if not isinstance(enum,list) or not enum or any(not isinstance(v,str) or v not in ABIS for v in enum):
            raise ValueError('Invalid or unsupported claim ABI enum in decision schema')
        for value in enum:
            if value not in collected:
                collected.append(value)
    return tuple(collected)


CLAIM=claim_schema(ABIS)
SYSV_CLAIM=claim_schema((SYSV_ABI,))
WIN64_CLAIM=claim_schema((WIN64_ABI,))
PARAMETERS=object_schema(dict(source_decision={'type':'integer','minimum':1},
    index={'type':'integer','minimum':0,'maximum':2},claim=CLAIM))
SUBJECT=object_schema({k:SYSV_CLAIM['properties'][k] for k in ('abi','procedure','arguments')})
OBS_PARAMETERS=object_schema(dict(subject=SUBJECT))
LIMITATIONS=['One declared SysV AMD64 int32 argument/result and one input only.',
    'Independent static instruction evaluation, not observed target execution or whole-function equivalence.',
    'No calls, syscalls, external/global memory, unknown registers, floating point or unbounded loops.',
    'Unstructured rationale/hypotheses remain unverified; a model sufficient assessment is not a verdict.']
PE_LIMITATIONS=['One declared Win64 AMD64 PE32+ int32 argument/result (ecx/rcx -> eax) and one input only.',
    'Independent static instruction evaluation on verified PE32+ bytes, not observed Windows execution or whole-function equivalence.',
    'No calls, IAT/imports, export forwarders, syscalls, SEH handlers, global/RIP memory, unknown registers, floating point/SIMD or unbounded loops.',
    'Unstructured rationale/hypotheses remain unverified; a model sufficient assessment is not a verdict.']


def identity(method=METHOD):
    if method not in METHODS:raise ValueError('Unsupported independent claim verifier method')
    binary=shutil.which('objdump') if os.name=='posix' else None
    path=Path(binary).resolve() if binary else None
    return dict(method=method,decoder_path=str(path) if path else None,
                decoder_sha256=hashlib.sha256(path.read_bytes()).hexdigest() if path else None)


def pe_identity():
    return identity(PE_METHOD)


def lab_ida_verified_claim_evidence(rows,master_digest,*,pinned_instance=None,pinned_database=None,
                                    pinned_machine=None,expected_contract_sha256=None,before_id=None):
    """Collect causal, digest-matched, instance-pinned LabIda observation evidence IDs.

    Returns dict(valid_refs=sorted_ids, by_procedure={proc: sorted_ids}, conflicts=[...]).
    Any missing/mismatched digest, wrong operation/instance/database/machine, tampered
    receipt hash, or conflicting/stale observation for a procedure is rejected fail-closed.
    """
    from rea_task_contract import procedure_identity
    scoped=[r for r in rows if before_id is None or r['id']<before_id]
    by_proc_refs={}
    by_proc_sig={}
    conflicting_procs=set()
    conflicts=[]

    def norm_win(path):
        return ntpath.normcase(ntpath.normpath(str(path or '')))

    def mark_conflict(procs,reason):
        for p in procs:
            conflicting_procs.add(p)
        conflicts.append(reason)

    # First scan static_provider_observation rows to detect any tainted/mismatched IDA rows.
    for row in scoped:
        if row['kind']!='static_provider_observation':continue
        op=row['payload']
        if not isinstance(op,dict) or op.get('engine')!='ida':continue
        res=op.get('result') if isinstance(op.get('result'),dict) else {}
        procs=set()
        if isinstance(res.get('name'),str) and res['name']:procs.add(procedure_identity(res['name']))
        if isinstance(op.get('address'),str) and op['address']:procs.add(procedure_identity(op['address']))
        val=op.get('validation') if isinstance(op.get('validation'),dict) else {}
        db=op.get('database') if isinstance(op.get('database'),dict) else {}
        prov=op.get('provenance') if isinstance(op.get('provenance'),dict) else {}
        if (op.get('operation')!='ida_pseudocode'
                or prov.get('target_sha256')!=master_digest
                or val.get('database_input_hash_matches') is not True
                or val.get('database_path_matches') is not True
                or val.get('instance_pin_matches') is not True
                or (pinned_instance is not None and db.get('instance_id')!=pinned_instance)
                or (pinned_database is not None and norm_win(db.get('path'))!=norm_win(pinned_database))):
            mark_conflict(procs or {'*'},f"Tainted/mismatched static_provider_observation #{row['id']}")

    for comp in scoped:
        if comp['kind']!='lab_ida_completion':continue
        cp=comp['payload']
        if not isinstance(cp,dict):
            mark_conflict({'*'},f"Malformed lab_ida_completion #{comp['id']}");continue
        ident=cp.get('identity')
        if not isinstance(ident,dict):
            mark_conflict({'*'},f"Missing identity in lab_ida_completion #{comp['id']}");continue
        raw_proc=ident.get('procedure')
        proc_set={procedure_identity(raw_proc)} if isinstance(raw_proc,str) and raw_proc else {'*'}
        db=ident.get('database') if isinstance(ident.get('database'),dict) else {}
        lab=ident.get('lab') if isinstance(ident.get('lab'),dict) else {}
        if (cp.get('operation_id')!=fingerprint(ident)
                or ident.get('target_sha256')!=master_digest
                or ident.get('operation')!='analysis.ida_pseudocode'
                or not isinstance(db.get('instance'),str) or not db.get('instance')
                or not isinstance(db.get('path'),str) or not db.get('path')
                or not isinstance(lab.get('machine_id'),str) or not lab.get('machine_id')
                or (pinned_instance is not None and db.get('instance')!=pinned_instance)
                or (pinned_database is not None and norm_win(db.get('path'))!=norm_win(pinned_database))
                or (pinned_machine is not None and lab.get('machine_id')!=pinned_machine)):
            mark_conflict(proc_set,f"Identity/digest/instance mismatch in lab_ida_completion #{comp['id']}");continue
        obs_rows=[r for r in scoped if r['kind']=='static_provider_observation' and r['parents']==[comp['id']]]
        if len(obs_rows)!=1:
            mark_conflict(proc_set,f"Missing or ambiguous observation for lab_ida_completion #{comp['id']}");continue
        obs=obs_rows[0];op=obs['payload']
        if (not isinstance(op,dict) or fingerprint(op)!=cp.get('result_sha256')
                or op.get('engine')!='ida' or op.get('operation')!='ida_pseudocode'
                or (op.get('provenance') or {}).get('target_sha256')!=master_digest
                or (op.get('database') or {}).get('instance_id')!=db['instance']
                or norm_win((op.get('database') or {}).get('path'))!=norm_win(db['path'])
                or (op.get('validation') or {}).get('database_input_hash_matches') is not True
                or (op.get('validation') or {}).get('database_path_matches') is not True
                or (op.get('validation') or {}).get('instance_pin_matches') is not True):
            mark_conflict(proc_set,f"Observation validation mismatch for #{obs['id']}");continue
        tool_rows=[r for r in scoped if r['kind']=='tool_result' and {comp['id'],obs['id']}<=set(r['parents'])]
        if len(tool_rows)!=1:
            mark_conflict(proc_set,f"Missing or ambiguous tool_result for lab_ida_completion #{comp['id']}");continue
        tool=tool_rows[0];tp=tool['payload']
        if (not isinstance(tp,dict) or tp.get('status')!='observed'
                or (tp.get('action') or {}).get('operation')!='ida_pseudocode'
                or procedure_identity((tp.get('action') or {}).get('procedure',''))!=procedure_identity(raw_proc)
                or (tp.get('result') or {}).get('evidence_ref')!=obs['id']
                or (tp.get('result') or {}).get('lab_operation')!=cp):
            mark_conflict(proc_set,f"Tool result mismatch for #{tool['id']}");continue
        if expected_contract_sha256 is not None:
            tb=tp.get('task_binding') if isinstance(tp.get('task_binding'),dict) else {}
            if tb.get('contract_sha256')!=expected_contract_sha256 or tb.get('target_sha256')!=master_digest:
                mark_conflict(proc_set,f"Contract binding mismatch on tool_result #{tool['id']}");continue
        res=op.get('result') if isinstance(op.get('result'),dict) else {}
        aliases=set(proc_set)
        if isinstance(res.get('name'),str) and res['name']:aliases.add(procedure_identity(res['name']))
        if isinstance(op.get('address'),str) and op['address']:aliases.add(procedure_identity(op['address']))
        sig=(db['instance'],norm_win(db['path']),lab['machine_id'],op.get('address'),res.get('text'))
        if any(a in conflicting_procs for a in aliases) or '*' in conflicting_procs:
            mark_conflict(aliases,f"Procedure {sorted(aliases)} tainted by earlier conflict");continue
        for a in aliases:
            prev=by_proc_sig.get(a)
            if prev is not None and prev!=sig:
                mark_conflict(aliases,f"Conflicting/stale LabIda observations for {a}")
                break
        else:
            for a in aliases:
                by_proc_sig[a]=sig
                by_proc_refs.setdefault(a,set()).update((obs['id'],tool['id']))

    if '*' in conflicting_procs:
        return dict(valid_refs=[],by_procedure={},conflicts=conflicts)
    tainted_refs={ref for p in conflicting_procs for ref in by_proc_refs.get(p,())}
    for p,refs in list(by_proc_refs.items()):
        if refs&tainted_refs:
            conflicting_procs.add(p)
    clean_by_proc={p:sorted(refs) for p,refs in by_proc_refs.items() if p not in conflicting_procs}
    valid_refs=sorted({ref for refs in clean_by_proc.values() for ref in refs})
    return dict(valid_refs=valid_refs,by_procedure=clean_by_proc,conflicts=conflicts)


def call_identity(procedures):
    from rea_claim_machine import CALL_METHOD,CALL_LIMITS
    if not 1<=len(procedures)<=6 or len(set(procedures))!=len(procedures):raise ValueError('Invalid direct-call enrollment')
    return dict(identity(),method=CALL_METHOD,procedures=list(procedures),limits=dict(CALL_LIMITS))


def adjudication_policy():
    return dict(schema='rea.numerical-adjudication-policy/1',max_evaluations=3,
        evaluator_sha256=hashlib.sha256(Path(__file__).with_name('rea_claim_machine.py').read_bytes()).hexdigest())


def adjudication_enabled(master):
    c=getattr(master,'coordinator',None)
    config=c.journal.run(c.run_id)['document']['configuration']['configuration'] if c else {}
    value=config.get('numerical_adjudication')
    if value is None:return False
    if value!=adjudication_policy():raise RecoveryRequired('Independent observation policy changed')
    return True


def observation_key(master,subject):
    validate(subject,SUBJECT)
    subject=observation_subject(subject)
    c=master.coordinator
    return fingerprint(dict(run=c.run_id,target=master.digest,contract=c.task_contract.digest,
        subject=subject,policy=adjudication_policy(),decoder=c.journal.run(c.run_id)['document']['configuration']['configuration']['claim_validator']))


def observation_subject(value):
    from rea_task_contract import procedure_identity
    return dict(abi=value['abi'],procedure=procedure_identity(value['procedure']),arguments=list(value['arguments']))


def observe(ctx,params,profile):
    """Opt-in bounded computation independent of any model expected_return."""
    if not adjudication_enabled(ctx.master):raise RecoveryRequired('Independent observation not enabled')
    validate(params,OBS_PARAMETERS);subject=observation_subject(params['subject']);c=ctx.master.coordinator
    if subject!=params['subject']:raise RecoveryRequired('Observation subject must use canonical identity')
    c.task_contract.function_input(subject['procedure'],subject['arguments'])
    obligations=c.task_contract.document['functions']
    if len(obligations)>3:raise RecoveryRequired('Independent evaluation ceiling exceeded')
    key=observation_key(ctx.master,subject)
    if ctx.agent!='binary-observe/'+key:raise RecoveryRequired('Observation operation identity differs')
    saved=c.journal.load_checkpoint(c.run_id,'binary-observation/'+key)
    if saved is not None:return saved['result']
    contract_ref=next(e['id'] for e in ctx.evidence('task_contract') if e['payload'].get('contract_sha256')==c.task_contract.digest)
    p=dict(schema='rea.binary-function-observation/1',run_id=c.run_id,target_sha256=ctx.master.digest,
        contract_sha256=c.task_contract.digest,subject=subject,evaluation_key=key,policy=adjudication_policy(),
        decoder=profile,status='unsupported',observed_return=None,reason=None,
        scope='declared-ABI, single-input, enrolled bounded static direct calls; not execution or whole-program proof')
    try:
        from rea_claim_machine import evaluate_calls
        if call_identity(profile['procedures'])!=profile:raise RecoveryRequired('Decoder identity changed')
        raw=ctx.path.read_bytes()
        if len(raw)>MAX_BYTES or hashlib.sha256(raw).hexdigest()!=ctx.master.digest:raise RecoveryRequired('Observation target changed/oversized')
        f=elf_function(raw,subject['procedure'],ctx.check)
        corpus=[c.execute('binary-decode/'+name,Invocation('core.claim_decode',dict(procedure=name))) for name in profile['procedures']]
        result=evaluate_calls({r['entry']:{int(k):v for k,v in r['instructions'].items()} for r in corpus},
            f['address'],subject['arguments'][0],ctx.check,limits=profile['limits'])
        ctx.check()
        if call_identity(profile['procedures'])!=profile:raise RecoveryRequired('Decoder changed during observation')
        p.update(result,status='observed',function=dict(symbol=f['symbol'],entry_address=hex(f['address']),
            file_offset=f['file_offset'],code_sha256=hashlib.sha256(f['body']).hexdigest()),
            corpus=[dict(procedure=name,receipt=c.journal.tasks(c.run_id)['binary-decode/'+name]['receipt'],
                result_sha256=fingerprint(value)) for name,value in zip(profile['procedures'],corpus)])
    except Unsupported as exc:p.update(reason=str(exc)[:600])
    def publish():
        ident=ctx.publish('binary_function_observation',p,[contract_ref])
        return dict(evidence_ref=ident,**p)
    return c.once('binary-observation/'+key,publish)


def recover_observation(master,invocation,row):
    c=master.coordinator;key=observation_key(master,invocation.parameters['subject'])
    saved=c.journal.load_checkpoint(c.run_id,'binary-observation/'+key)
    if saved is None:return dict(state='wait',reason='Independent outcome unknown; no automatic repeat')
    value=saved['result']
    # Only the owned, atomically committed checkpoint is reconciliation evidence.
    return dict(state='complete',result=value,evidence_refs=[value['evidence_ref']],reason='Durable independent observation recovered')


def independent_facts(master,rows=None):
    """One authoritative receipt validator shared by opt-in coverage/narrative.

    Receipt hashes establish journal integrity, not authenticity against a host
    administrator. Execution authority remains the pinned trusted core handler.
    """
    if not adjudication_enabled(master):raise RecoveryRequired('Independent observation path not enabled')
    c=master.coordinator;actual=master.store.read(c.run_id,master.digest,provenance=True);byid={r['id']:r for r in actual}
    if rows is not None:
        for r in rows:
            real=byid.get(r['id'])
            if (not real or any(r[k]!=real[k] for k in ('kind','agent','payload','parents')) or
                    r.get('run',c.run_id)!=c.run_id or r.get('target',master.digest)!=master.digest):
                raise RecoveryRequired('Foreign/changed observation evidence')
        actual=[byid[r['id']] for r in rows];byid={r['id']:r for r in actual}
    cfg=c.journal.run(c.run_id)['document']['configuration']['configuration'];profile=cfg['claim_validator']
    tasks=c.journal.tasks(c.run_id);records=[]
    contract_checkpoint=c.journal.load_checkpoint(c.run_id,'task-contract')
    contract_ref=contract_checkpoint['result'] if contract_checkpoint else None
    for row in actual:
        if row['kind']!='binary_function_observation':continue
        p=row['payload'];subject=p.get('subject');validate(subject,SUBJECT)
        c.task_contract.function_input(subject['procedure'],subject['arguments'])
        key=observation_key(master,subject);task='binary-observe/'+key;t=tasks.get(task)
        if (p.get('schema')!='rea.binary-function-observation/1' or p.get('evaluation_key')!=key or
                p.get('run_id')!=c.run_id or p.get('target_sha256')!=master.digest or
                p.get('contract_sha256')!=c.task_contract.digest or p.get('policy')!=adjudication_policy() or
                p.get('decoder')!=profile or row['agent']!=task or not t or
                t['spec']['invocation']['parameters']!={'subject':subject} or
                t['spec']['operation']['id']!='core.binary_observe' or t['spec']['operation']['version']!='1' or
                row['parents']!=[contract_ref] or contract_ref not in byid or byid[contract_ref]['payload']!={
                    'document':c.task_contract.document,'contract_sha256':c.task_contract.digest}):
            raise RecoveryRequired('Independent observation identity/provenance mismatch')
        if t['state']!='completed':continue  # Unsettled/orphan publication is not proof.
        if c.journal.receipt(c.run_id,task)!=dict(evidence_ref=row['id'],**p):raise RecoveryRequired('Observation receipt differs')
        if p['status']=='unsupported':
            if p.get('observed_return') is not None:raise RecoveryRequired('Unsupported observation has a value')
            continue
        if p['status']!='observed' or type(p.get('observed_return')) is not int:raise RecoveryRequired('Invalid observation outcome')
        validate(p['observed_return'],INTEGER)
        raw=master.path.read_bytes()
        if hashlib.sha256(raw).hexdigest()!=master.digest:raise RecoveryRequired('Observation target bytes changed')
        f=elf_function(raw,subject['procedure'],master.check)
        function=dict(symbol=f['symbol'],entry_address=hex(f['address']),file_offset=f['file_offset'],code_sha256=hashlib.sha256(f['body']).hexdigest())
        if p.get('function')!=function or len(p.get('corpus',[]))!=len(profile['procedures']):raise RecoveryRequired('Observation function/corpus differs')
        for name,link in zip(profile['procedures'],p['corpus']):
            decode_task='binary-decode/'+name;dt=tasks.get(decode_task)
            if not dt or link.get('procedure')!=name or dt['receipt']!=link.get('receipt'):raise RecoveryRequired('Missing decode receipt')
            result=c.journal.receipt(c.run_id,decode_task);df=elf_function(raw,name,master.check)
            if (fingerprint(result)!=link.get('result_sha256') or result['target_sha256']!=master.digest or result['decoder']!=profile
                    or result['entry']!=df['address'] or result['bytes']!=df['body'].hex()):raise RecoveryRequired('Decode corpus bytes/provenance differ')
        records.append(dict(abi=subject['abi'],entry_address=function['entry_address'],arguments=subject['arguments'],
            procedures=[subject['procedure']],proof_ids=[row['id']],value=p['observed_return'],
            identity=[function['code_sha256'],profile['decoder_sha256'],p['policy']['evaluator_sha256']],refuted_values=[],evaluation_key=key))
    facts,conflicts=merge_independent_facts(records)
    for row in actual:
        if row['kind']!='claim_verdict' or row['payload'].get('schema')!='rea.claim-verdict/3':continue
        p=row['payload'];source=byid.get(p['source_decision']);ref=byid.get(p['observation_ref'])
        if (not source or source['kind']!='agent_decision' or not ref or ref['kind']!='binary_function_observation' or
                source['payload'].get('task_contract_sha256')!=c.task_contract.digest or p.get('target_sha256')!=master.digest):
            raise RecoveryRequired('Foreign claim comparison')
        claim=p['claim'];validate(claim,CLAIM);c.task_contract.claim(claim)
        if (type(p.get('claim_index')) is not int or source['payload']['decision'].get('claims',[])[p['claim_index']:p['claim_index']+1]!=[claim] or
                observation_subject(claim)!=ref['payload']['subject']):raise RecoveryRequired('Comparison subject/source differs')
        task=f"claim/{source['id']}/{p['claim_index']}";t=tasks.get(task)
        if not t or t['state']!='completed':continue
        if c.journal.receipt(c.run_id,task)!=dict(evidence_ref=row['id'],**p):raise RecoveryRequired('Comparison receipt differs')
        matching=[f for f in facts if p['observation_ref'] in f['proof_ids']]
        if not matching:continue
        expected='verified' if matching[0]['value']==claim['expected_return'] else 'refuted'
        if p['status']!=expected or p['observed_return']!=matching[0]['value']:raise RecoveryRequired('Claim comparison disagrees with observation')
        if expected=='refuted':matching[0]['refuted_values']=sorted(set([*matching[0]['refuted_values'],claim['expected_return']]))
    return facts,conflicts


def recover_comparison(master,invocation,row):
    c=master.coordinator;saved=c.journal.load_checkpoint(c.run_id,'observation-claim/'+fingerprint(invocation.parameters))
    if saved is None:return dict(state='wait',reason='Comparison outcome unknown; no retry')
    ident=saved['result'];record=next(r for r in master.store.read(c.run_id,master.digest) if r['id']==ident)
    if record['kind']!='claim_verdict':raise RecoveryRequired('Comparison checkpoint source differs')
    return dict(state='complete',result=dict(evidence_ref=ident,**record['payload']),
        evidence_refs=[*record['parents'],ident],reason='Durable comparison checkpoint recovered')


def merge_independent_facts(records):
    groups={}
    for r in records:groups.setdefault((r['abi'],r['entry_address'],tuple(r['arguments'])),[]).append(r)
    facts=[];conflicts=[]
    for key,group in sorted(groups.items()):
        if len({fingerprint([r['value'],r['identity']]) for r in group})!=1:
            conflicts.append(dict(abi=key[0],entry_address=key[1],arguments=list(key[2]),proof_ids=sorted({i for r in group for i in r['proof_ids']}),reason='Independent observation conflict'));continue
        r=dict(group[0]);r['proof_ids']=sorted({i for x in group for i in x['proof_ids']});facts.append(r)
    return facts,conflicts


def decode_call_function(ctx,params,profile):
    """One immutable read-only decoder operation per enrolled function, no retry."""
    if params['procedure'] not in profile['procedures']:raise RecoveryRequired('Decoder outside enrolled scope')
    if call_identity(profile['procedures'])!=profile:raise RecoveryRequired('Direct-call decoder identity changed')
    raw=ctx.path.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=ctx.master.digest:raise RecoveryRequired('Decoder target changed')
    f=elf_function(raw,params['procedure'],ctx.check)
    from rea_analysis import StaticAnalysis
    text=StaticAnalysis(ctx.path,ctx.check).command([profile['decoder_path'],'-d','-z','-w','-Mintel',
        '--start-address='+hex(f['address']),'--stop-address='+hex(f['address']+f['size']),str(ctx.path)],
        timeout=5,env=dict(os.environ,LC_ALL='C'),operation='Enrolled direct-call decode')
    instructions=decode(text,f)
    result=dict(procedure=params['procedure'],entry=f['address'],size=f['size'],file_offset=f['file_offset'],
        bytes=f['body'].hex(),instructions={str(k):v for k,v in instructions.items()},disassembly=text,
        decoder=profile,target_sha256=ctx.master.digest)
    ctx.publish('binary_function_decode',result)
    return result


def verify(ctx,params,expected_identity=None):
    validate(params,PARAMETERS);ctx.check()
    from rea_task_contract import bound_contract
    contract=bound_contract(ctx.master)
    if contract:contract.claim(params['claim'])
    evidence={e['id']:e for e in ctx.evidence()};source=evidence.get(params['source_decision'])
    claim=params['claim'];refs=claim['evidence_refs']
    if (source is None or source['kind']!='agent_decision'
            or source['payload']['decision'].get('claims',[])[params['index']:params['index']+1]!=[claim]
            or not set(refs)<=set(source['payload']['decision']['evidence_refs'])
            or any(ref not in evidence or ref>=source['id'] for ref in refs)):
        raise RecoveryRequired('Claim is missing, changed, or cites foreign/noncausal evidence')
    # Defense-in-depth LabIda provenance gate: remote LabIda claims require
    # explicit TaskContract.functions, analyst-review/critic role, and causal
    # digest-matched/instance-pinned static_provider_observation/tool_result refs.
    lab_ctx=source['payload'].get('lab_context')
    c_pin=getattr(ctx.master,'coordinator',None)
    run_cfg=(c_pin.journal.run(c_pin.run_id)['document']['configuration']['configuration']
             if c_pin is not None else {})
    ida_sidecar=(run_cfg.get('lab_worker') or {}).get('ida_sidecar') if isinstance(run_cfg.get('lab_worker'),dict) else None
    is_lab_ida_run=bool(
        (isinstance(lab_ctx,dict) and 'analysis.ida_pseudocode' in (lab_ctx.get('operations') or ()))
        or isinstance(ida_sidecar,dict)
    )
    if is_lab_ida_run:
        from rea_task_contract import procedure_identity
        role=source['payload'].get('role',source['agent'])
        if role not in ('analyst-review','critic'):
            raise RecoveryRequired('LabIda claims are restricted to analyst-review and critic roles')
        if contract is None or not contract.document.get('functions'):
            raise RecoveryRequired('LabIda claims require an explicit TaskContract with non-empty functions')
        if claim['abi']!=WIN64_ABI:
            raise RecoveryRequired('LabIda claims require win64_amd64_int32_1arg ABI')
        pinned_inst=(ida_sidecar.get('instances') or {}).get(ctx.master.digest) if isinstance(ida_sidecar,dict) else None
        pinned_db=(ida_sidecar.get('databases') or {}).get(ctx.master.digest) if isinstance(ida_sidecar,dict) else None
        pinned_machine=(lab_ctx.get('machine_id') if isinstance(lab_ctx,dict) else None) or (
            (run_cfg.get('lab_worker') or {}).get('machine_id') if isinstance(run_cfg.get('lab_worker'),dict) else None)
        prov_check=lab_ida_verified_claim_evidence(
            list(evidence.values()),
            ctx.master.digest,
            pinned_instance=pinned_inst,
            pinned_database=pinned_db,
            pinned_machine=pinned_machine,
            expected_contract_sha256=contract.digest,
            before_id=source['id'],
        )
        proc_refs=set(prov_check['by_procedure'].get(procedure_identity(claim['procedure']),()))
        if not proc_refs or not set(refs)<=set(prov_check['valid_refs']) or not (set(refs)&proc_refs):
            raise RecoveryRequired('LabIda claim lacks verified digest/instance-matched remote IDA observation provenance')
    profile=expected_identity if expected_identity is not None else identity()
    if adjudication_enabled(ctx.master):
        if claim['abi']!=SYSV_ABI:
            raise RecoveryRequired('Independent observation comparison supports only SysV AMD64 ABI')
        subject=observation_subject(claim);c=ctx.master.coordinator
        key=observation_key(ctx.master,subject);task='binary-observe/'+key
        if task not in c.journal.tasks(c.run_id):raise RecoveryRequired('Independent observation must precede comparison')
        value=c.journal.receipt(c.run_id,task)
        independent_facts(ctx.master)  # Full authoritative receipt/corpus check, no evaluation.
        status=('verified' if value['observed_return']==claim['expected_return'] else 'refuted') if value['status']=='observed' else 'unsupported'
        verdict=dict(schema='rea.claim-verdict/3',target_sha256=ctx.master.digest,source_decision=source['id'],
            source_role=source['agent'],claim_index=params['index'],claim=claim,status=status,
            observed_return=value['observed_return'],observation_ref=value['evidence_ref'],
            method=profile['method'],reason='Compared with independent observation; no repeated evaluation',
            scope=value['scope'],confidence='bounded-static' if status!='unsupported' else 'unsupported')
        def publish_comparison():return ctx.publish('claim_verdict',verdict,[source['id'],*refs,value['evidence_ref']])
        ident=c.once('observation-claim/'+fingerprint(params),publish_comparison)
        return dict(evidence_ref=ident,**verdict)
    is_win64=claim['abi']==WIN64_ABI
    active_method=PE_METHOD if is_win64 else METHOD
    active_decoder=dict(profile,method=active_method) if profile.get('method') in METHODS else profile
    verdict=dict(schema='rea.claim-verdict/1',target_sha256=ctx.master.digest,
        source_decision=source['id'],source_role=source['agent'],claim_index=params['index'],claim=claim,
        status='unsupported',reason=None,observed_return=None,method=active_method,decoder=active_decoder,
        scope='declared-ABI, single-input, bounded independent static evaluation',
        confidence='unsupported',limitations=PE_LIMITATIONS if is_win64 else LIMITATIONS)
    prior=[e for e in evidence.values() if e['kind']=='claim_verdict']
    from rea_claim_machine import CALL_METHOD
    if profile.get('method')==CALL_METHOD:
        verdict.update(schema='rea.claim-verdict/2',method=CALL_METHOD,
            scope='declared-ABI, single-input, enrolled bounded direct calls',
            limitations=[x for x in LIMITATIONS if not x.startswith('No calls')]+[
                'Only enrolled direct calls; no recursion, indirect calls, syscall or global memory.'])
    try:
        if len(prior)>=16:raise Unsupported('Per-run claim evaluation budget exhausted (16)')
        from rea_claim_machine import CALL_METHOD,evaluate_calls
        interprocedural=profile.get('method')==CALL_METHOD
        if interprocedural:
            if is_win64:raise Unsupported('Direct-call /2 verifier supports only SysV AMD64 ELF')
            if call_identity(profile['procedures'])!=profile:raise RecoveryRequired('Independent decoder identity changed')
        else:
            if profile.get('method') not in METHODS:
                raise RecoveryRequired('Independent decoder identity changed')
            if profile.get('method')==PE_METHOD and not is_win64:
                raise Unsupported('Configured PE verifier rejects non-Win64 ABI')
            expected_base=identity(profile['method'])
            if expected_base!=profile:raise RecoveryRequired('Independent decoder identity changed')
            active_decoder=identity(active_method)
            verdict['decoder']=active_decoder
        if not active_decoder['decoder_path']:raise Unsupported('Independent objdump decoder unavailable on this host')
        with ctx.path.open('rb') as stream:raw=stream.read(MAX_BYTES+1)
        if len(raw)>MAX_BYTES:raise Unsupported('Target exceeds independent evaluator 16 MiB limit')
        if hashlib.sha256(raw).hexdigest()!=ctx.master.digest:raise RecoveryRequired('Claim target bytes changed')
        if is_win64:
            function=pe_function(raw,claim['procedure'],ctx.check)
            from rea_analysis import StaticAnalysis
            service=StaticAnalysis(ctx.path,ctx.check)
            environment=dict(os.environ,LC_ALL='C')
            disassembly=service.command([active_decoder['decoder_path'],'-d','-z','-w','-Mintel',
                '--start-address='+hex(function['address']),
                '--stop-address='+hex(function['address']+function['size']),str(ctx.path)],
                timeout=5,env=environment,operation='Independent PE claim disassembly')
            instructions=decode(disassembly,function)
            result=evaluate(instructions,function['address'],claim['arguments'][0],ctx.check,abi=WIN64_ABI)
        else:
            function=elf_function(raw,claim['procedure'],ctx.check)
            if interprocedural:
                c=getattr(ctx.master,'coordinator',None)
                if c is None:raise RecoveryRequired('Direct-call validation requires pinned coordinator')
                if c.journal.run(c.run_id)['document']['configuration']['configuration'].get('claim_validator')!=profile:
                    raise RecoveryRequired('Direct-call verifier not pinned')
                corpus=[c.execute('binary-decode/'+p,Invocation('core.claim_decode',dict(procedure=p))) for p in profile['procedures']]
                functions={r['entry']:{int(k):v for k,v in r['instructions'].items()} for r in corpus}
                disassembly='\n'.join(r['disassembly'] for r in corpus)
                result=evaluate_calls(functions,function['address'],claim['arguments'][0],ctx.check,limits=profile['limits'])
                verdict.update(schema='rea.claim-verdict/2',method=CALL_METHOD,scope='declared-ABI, single-input, enrolled bounded direct calls',
                    limitations=[x for x in LIMITATIONS if not x.startswith('No calls')]+[
                        'Only enrolled direct calls; no recursion, indirect calls, syscall or global memory.'],
                    decoded_function_refs=[c.journal.tasks(c.run_id)['binary-decode/'+p]['receipt'] for p in profile['procedures']])
            else:
                from rea_analysis import StaticAnalysis
                service=StaticAnalysis(ctx.path,ctx.check)
                environment=dict(os.environ,LC_ALL='C')
                disassembly=service.command([active_decoder['decoder_path'],'-d','-z','-w','-Mintel',
                    '--start-address='+hex(function['address']),
                    '--stop-address='+hex(function['address']+function['size']),str(ctx.path)],
                    timeout=5,env=environment,operation='Independent claim disassembly')
                instructions=decode(disassembly,function)
                result=evaluate(instructions,function['address'],claim['arguments'][0],ctx.check,abi=ABI)
        ctx.check()
        if (call_identity(profile['procedures']) if interprocedural else identity(active_method))!=active_decoder:
            raise RecoveryRequired('Independent decoder changed during validation')
        verdict.update(result,status='verified' if result['observed_return']==claim['expected_return'] else 'refuted',
            confidence='bounded-static',reason='Independent machine-code result compared with typed claim',
            function=dict(symbol=function['symbol'],entry_address=hex(function['address']),
                file_offset=function['file_offset'],bytes=function['body'].hex(),
                code_sha256=hashlib.sha256(function['body']).hexdigest()),
            disassembly=disassembly,disassembly_sha256=hashlib.sha256(disassembly.encode()).hexdigest())
    except (Unsupported,OSError,TimeoutError,ValueError) as exc:
        ctx.check();verdict.update(status='unsupported',reason=str(exc)[:600],confidence='unsupported')
    def publish():return ctx.publish('claim_verdict',verdict,[source['id'],*refs])
    c=getattr(ctx.master,'coordinator',None)
    # New /2 only: publication and checkpoint commit in the existing SQLite
    # transaction. A crash before the enclosing operation receipt must not
    # append the same verdict again. Historical /1 publication is unchanged.
    if c is not None and profile.get('method')==CALL_METHOD:
        ident=c.once('direct-claim-verdict/'+fingerprint(params),publish)
    else:ident=publish()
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
    result=dict(method=METHOD,**counts,verdicts=[dict(evidence_ref=r['id'],source_decision=r['payload']['source_decision'],
        source_role=r['payload']['source_role'],claim=r['payload']['claim'],status=r['payload']['status'],
        observed_return=r['payload']['observed_return'],reason=r['payload']['reason']) for r in rows],
        overall_goal_verified=False,unstructured_text_verified=False,limitations=LIMITATIONS)
    from rea_claim_machine import CALL_METHOD
    methods=sorted({r['payload'].get('method',METHOD) for r in rows})
    if CALL_METHOD in methods:
        result.update(method=methods[0] if len(methods)==1 else 'multiple-independent-methods',methods=methods,
            limitations=[s for s in LIMITATIONS if not s.startswith('No calls')]+[
                'Direct-call /2 permits only enrolled bounded calls; no recursion, indirect calls or external memory.'])
        for item,row in zip(result['verdicts'],rows):item['method']=row['payload']['method']
    elif PE_METHOD in methods:
        result.update(method=methods[0] if len(methods)==1 else 'multiple-independent-methods',methods=methods,
            limitations=PE_LIMITATIONS if methods==[PE_METHOD] else LIMITATIONS+PE_LIMITATIONS)
        for item,row in zip(result['verdicts'],rows):item['method']=row['payload'].get('method',METHOD)
    return result
