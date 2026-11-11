"""Conservative prose diagnostics and evidence-only narrative projection.

Diagnostics are deliberately incomplete. Passing a regex audit NEVER certifies
free text. Only deterministic templates populated by independent verdicts form
the approved explanation; original model output remains immutable evidence.
"""
import ast
import json
import re

from rea_claims import CLAIM, METHOD
from rea_model_adapter import validate
from rea_operations import fingerprint
from rea_orchestrator import Context
from rea_task_store import RecoveryRequired

REVISION='rea.narrative/1'
NUMBER=r'(?<![\w.,])-?\d+(?!\w|[.,]\d)'
QUALIFIED=re.compile(r'\b(previous|earlier|hypothe[st]|refut\w*|false|incorrect claim|claimed|rejected)\b|'
    r'önceki|çürüt\w*|redded\w*|yanlış iddia',re.I)
NO_BLAME=re.compile(r'no evidence|not evidence|not as proof|not proof|not as evidence|does not|did not|is not|cannot|not (?:a |an )?(?:established|proven|confirmed)|'
    r'unproven|unverified|unsupported|without evidence|kanıtlanma\w*|göstermez|kanıt yok|doğrulanma\w*|kanıtsız|'
    r'kanıtlanmış değil|çözmedi|hatalı değildir|yanlış değildir',re.I)
TOOL=re.compile(r'\b(ghidra|ida|radare2|retdec|decompiler)\b',re.I)
DEFECT=re.compile(r'\b(bugs?|defects?|inaccura\w*|misdecompil\w*)\b|'
    r'yanlış (?:çöz|decompil)\w*|hatalı (?:çöz|decompil)\w*|\bkusur\w*|ghidra (?:kaynaklı|hatası)',re.I)
SENTENCE=re.compile(r'[^.!?\n]+(?:[.!?]|$)')
RESULT_PATTERNS=[
    (re.compile(r'\b(?:for|with)\s+(?:the\s+)?input\s+('+NUMBER+r')[^.!?;\n]{0,100}?'
        r'\b(?:returns?|yields?|result(?:\s+is)?|sum(?:\s+is)?)\s*(?:is|of|=|:)?\s*('+NUMBER+r')',re.I),1,2),
    (re.compile(r'\b(?:returns?|yields?|result(?:\s+is)?|sum(?:\s+is)?)\s*(?:is|of|=|:)?\s*('+NUMBER+r')'
        r'\s+(?:for|with)\s+(?:the\s+)?input\s+('+NUMBER+r')',re.I),2,1),
    (re.compile(r'\bgirdi\s*('+NUMBER+r')[^.!?;\n]{0,60}?(?:sonuç|dönüş|döner)\s*(?:=|:)?\s*('+NUMBER+r')',re.I),1,2),
    (re.compile(r'('+NUMBER+r')\s+girdisi[^.!?;\n]{0,60}?(?:sonuç|dönüş|döner)\s*(?:=|:)?\s*('+NUMBER+r')',re.I),1,2),
]


def constant_value(expression):
    """Small integer AST interpreter, never eval/exec or generated code."""
    if len(expression)>180:raise ValueError('Arithmetic length limit')
    tree=ast.parse(expression.strip(),mode='eval')
    if sum(1 for _ in ast.walk(tree))>64:raise ValueError('Arithmetic node limit')
    def read(node):
        if isinstance(node,ast.Constant) and type(node.value) is int:value=node.value
        elif isinstance(node,ast.UnaryOp) and isinstance(node.op,(ast.UAdd,ast.USub)):
            value=read(node.operand)*(1 if isinstance(node.op,ast.UAdd) else -1)
        elif isinstance(node,ast.BinOp) and isinstance(node.op,(ast.Add,ast.Sub,ast.Mult)):
            a,b=read(node.left),read(node.right)
            value=a+b if isinstance(node.op,ast.Add) else a-b if isinstance(node.op,ast.Sub) else a*b
        else:raise ValueError('Unsupported arithmetic')
        if value.bit_length()>63:raise ValueError('Arithmetic integer limit')
        return value
    return read(tree.body)


def facts_from(rows,target):
    groups={}
    for row in rows:
        p=row['payload']
        if p.get('schema')!='rea.claim-verdict/1' or p.get('status') not in ('verified','refuted'):continue
        if p.get('method')!=METHOD or p.get('target_sha256')!=target:raise RecoveryRequired('Foreign narrative proof')
        validate(p['claim'],CLAIM)
        value=p.get('observed_return');function=p.get('function',{});decoder=p.get('decoder',{})
        if (type(value) is not int or not -(2**31)<=value<2**31
                or not re.fullmatch('0x[0-9a-f]+',function.get('entry_address',''))
                or not re.fullmatch('[0-9a-f]{64}',function.get('code_sha256',''))
                or not re.fullmatch('[0-9a-f]{64}',decoder.get('decoder_sha256',''))
                or (p['status']=='verified')!=(value==p['claim']['expected_return'])):
            raise RecoveryRequired('Malformed independent narrative proof')
        key=(p['claim']['abi'],int(function['entry_address'],16),tuple(p['claim']['arguments']))
        g=groups.setdefault(key,dict(procedures=set(),values=set(),identities=set(),proof_ids=[],refuted_values=set()))
        g['procedures'].add(p['claim']['procedure']);g['values'].add(value)
        g['identities'].add((function['code_sha256'],decoder['decoder_sha256']))
        g['proof_ids'].append(row['id'])
        if p['status']=='refuted':g['refuted_values'].add(p['claim']['expected_return'])
    facts=[];conflicts=[]
    for key,g in sorted(groups.items()):
        item=dict(abi=key[0],entry_address=hex(key[1]),arguments=list(key[2]),procedures=sorted(g['procedures']),
            proof_ids=sorted(g['proof_ids']),refuted_values=sorted(g['refuted_values']))
        if len(g['values'])!=1 or len(g['identities'])!=1:
            conflicts.append(dict(item,reason='Independent verifier results/identities disagree'));continue
        facts.append(dict(item,value=next(iter(g['values'])),identity=list(next(iter(g['identities'])))))
    return facts,conflicts


def audit(source,facts):
    decision=source['payload']['decision'];findings=[]
    fields=[('rationale',decision.get('rationale','')),*[(f'hypotheses/{i}',s) for i,s in enumerate(decision.get('hypotheses',[]))]]
    declared={c['procedure'] for c in decision.get('claims',[])}
    def add(kind,field,match,text,**details):
        item=dict(kind=kind,field=field,span=list(match),excerpt=text[match[0]:match[1]][:240],**details)
        if item not in findings:findings.append(item)
    for field,text in fields:
        if not isinstance(text,str):continue
        for sentence_match in SENTENCE.finditer(text):
            sentence=sentence_match[0];offset=sentence_match.start();qualified=bool(QUALIFIED.search(sentence))
            if TOOL.search(sentence) and DEFECT.search(sentence) and not NO_BLAME.search(sentence) and not qualified:
                add('unsupported_tool_attribution',field,(offset,sentence_match.end()),text,
                    tool=TOOL.search(sentence)[0],proof_ids=[],reason='Numeric disagreement is not causal proof of a tool defect')
            if qualified:continue
            candidates=[]
            for pattern,arg_group,value_group in RESULT_PATTERNS:
                for m in pattern.finditer(sentence):
                    # "the result is 8 + 9 = 17" states a calculation, not return 8.
                    if sentence[m.end(value_group):].lstrip().startswith(('+','-','*','/','=','<','>')):continue
                    candidates.append((int(m[arg_group]),int(m[value_group]),m.span(),None))
            for f in facts:
                for procedure in f['procedures']:
                    pattern=re.compile(re.escape(procedure)+r'\s*\(\s*('+NUMBER+r')\s*\)\s*'
                        r'(?:=|(?:should\s+)?returns?|yields?|döner)\s*('+NUMBER+r')',re.I)
                    for m in pattern.finditer(sentence):
                        if sentence[m.end(2):].lstrip().startswith(('+','-','*','/','=','<','>')):continue
                        candidates.append((int(m[1]),int(m[2]),m.span(),procedure))
            mentioned={p for f in facts for p in f['procedures'] if re.search(r'(?<![\w])'+re.escape(p)+r'(?![\w])',text)}
            for argument,expected,span,explicit in candidates:
                scoped=[f for f in facts if f['arguments']==[argument]
                    and (explicit in f['procedures'] if explicit else bool(set(f['procedures'])&(declared or mentioned)))]
                if len(scoped)==1 and scoped[0]['value']!=expected:
                    f=scoped[0]
                    add('numeric_conflict',field,(offset+span[0],offset+span[1]),text,
                        procedure=explicit or f['procedures'][0],arguments=[argument],stated=expected,
                        evaluated=f['value'],proof_ids=f['proof_ids'])
            for m in re.finditer(r'(?<![\w.])([()+\-0-9][0-9()\s+*\-=]{0,240})',sentence):
                expressions=[part.strip() for part in m[1].split('=')]
                if not 2<=len(expressions)<=4 or any(not part for part in expressions):continue
                expression=expressions[0]
                prefix=sentence[:m.start()].rstrip()
                # Do not turn the numeric suffix of an expression containing a
                # variable (x*3+7, x + 7, etc.) into a standalone constant claim.
                if prefix and (prefix[-1] in '+-*/%.(' or
                        (expression.startswith(('+','-')) and re.search(r'[\w)]$',prefix))):continue
                try:values=[constant_value(part) for part in expressions]
                except (ValueError,SyntaxError,RecursionError):continue
                mismatch=next((i for i in range(len(values)-1) if values[i]!=values[i+1]),None)
                if mismatch is not None:add('arithmetic_conflict',field,(offset+m.start(),offset+m.end()),text,
                    expression=expressions[mismatch],stated=values[mismatch+1],evaluated=values[mismatch],proof_ids=[])
    return dict(schema=REVISION,target_source=source['id'],source_role=source['agent'],
        raw_text_verified=False,status='conflict_or_unsupported' if findings else 'unchecked_free_text',
        findings=findings,coverage='Bounded EN/TR explicit numeric/calculation/tool-attribution patterns; incomplete. No findings is not proof.')


def collect(loop):
    ctx=Context(loop.master,'narrative-validator');rows=ctx.evidence();proof=[r for r in rows if r['kind']=='claim_verdict']
    facts,conflicts=facts_from(proof,loop.master.digest)
    basis=fingerprint([dict(abi=f['abi'],entry=f['entry_address'],arguments=f['arguments'],value=f['value'],identity=f['identity']) for f in facts]+conflicts)
    audits=[]
    for source in (r for r in rows if r['kind']=='agent_decision'):
        result=audit(source,facts)
        if not facts and not result['findings']:continue
        key=f"narrative-audit/{source['id']}/{basis}"
        def publish(result=result,source=source):
            parents=list(dict.fromkeys([source['id'],*[ref for f in facts for ref in f['proof_ids']]]))
            ident=ctx.publish('narrative_audit',dict(result,proof_basis=basis),parents)
            return dict(result,evidence_ref=ident)
        if loop.coordinator:value=loop.coordinator.once(key,publish)
        else:
            cache=getattr(loop,'narrative_cache',None)
            if cache is None:cache={};loop.narrative_cache=cache
            if key not in cache:cache[key]=publish()
            value=cache[key]
        audits.append(value)
    return dict(facts=facts,verifier_conflicts=conflicts,audits=audits,
        issue_refs=[a['evidence_ref'] for a in audits if a['findings']])


def build(loop,critic_id=None):
    state=collect(loop);ctx=Context(loop.master,'narrative-validator');facts=state['facts']
    sentences=[]
    for fact in facts:
        name=next((p for p in fact['procedures'] if not p.startswith('0x')),fact['procedures'][0])
        refs=', '.join('#'+str(i) for i in fact['proof_ids'])
        sentences.append(f"{name}({', '.join(map(str,fact['arguments']))}): sınırlı bağımsız statik sonuç {fact['value']}. Kanıt: {refs}.")
        if fact['refuted_values']:sentences.append('Çürütülen model değerleri: '+', '.join(map(str,fact['refuted_values']))+'.')
    if not facts:sentences.append('Bu kapsamda bağımsız olarak doğrulanmış sayısal sonuç yok.')
    if state['verifier_conflicts']:sentences.append('Bağımsız doğrulama kanıtları çelişiyor; etkilenen sonuç yayımlanmadı.')
    findings=[f for a in state['audits'] for f in a['findings']]
    if any(f['kind'] in ('numeric_conflict','arithmetic_conflict') for f in findings):
        sentences.append('Model açıklamasında sayı/hesap çelişkisi saptandı; ana açıklama bağımsız sonuçları kullanır.')
    if any(f['kind']=='unsupported_tool_attribution' for f in findings):
        sentences.append('Analiz motoruna kusur atfı bağımsız nedensel kanıtla desteklenmiyor; hata nedeni belirlenmiş sayılmaz.')
    sentences.append('Kapsam: beyan edilen ABI ve tekil girdiler; genel eşdeğerlik veya serbest metin doğrulaması değildir.')
    current=[a for a in state['audits'] if a['target_source']==critic_id and a['findings']]
    result=dict(schema=REVISION,text='\n'.join(sentences),facts=facts,verifier_conflicts=state['verifier_conflicts'],
        audit_refs=[a['evidence_ref'] for a in state['audits']],issue_refs=state['issue_refs'],
        raw_model_notes_verified=False,approved_text_origin='deterministic evidence-only templates',
        escalation=dict(needed=bool(current),reason='Final model narrative remains inconsistent/unsupported' if current else None,
            current_model=getattr(loop.model,'identity',None),executed=False,
            policy='Use another explicitly configured local model or consented cloud transport in a versioned/new run; never reinterpret OAuth as an API key or change a pinned run identity.',
            model_independent=True))
    def publish():
        if current:
            ctx.publish('model_quality_issue',dict(source_decision=critic_id,
                model=result['escalation']['current_model'],audit_refs=[a['evidence_ref'] for a in current],
                reason='Final free-text narrative remains inconsistent/unsupported',
                escalation_needed=True,escalation_executed=False),[a['evidence_ref'] for a in current])
        ident=ctx.publish('narrative_report',result,list(dict.fromkeys([*result['audit_refs'],*[r for f in facts for r in f['proof_ids']]])))
        return dict(result,evidence_ref=ident)
    return loop.coordinator.once('narrative-report/'+fingerprint(result),publish) if loop.coordinator else publish()


def render_report(report):
    narrative=report.get('narrative')
    raw=json.dumps(report,ensure_ascii=False,indent=2)
    if not narrative:return raw
    return narrative['text']+'\n\nHAM MODEL KAYITLARI VE TEKNİK RAPOR — serbest yorumlar doğrulanmış açıklama değildir:\n'+raw
