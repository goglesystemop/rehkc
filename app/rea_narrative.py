"""Conservative prose diagnostics and evidence-only narrative projection.

Diagnostics are deliberately incomplete. Passing a regex audit NEVER certifies
free text. Only deterministic templates populated by independent verdicts form
the approved explanation; original model output remains immutable evidence.
"""
import ast
import hashlib
import json
from pathlib import Path
import re

from rea_claims import ABI, CLAIM, METHOD, PE_METHOD, WIN64_ABI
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
SENTENCE=re.compile(r'(?:[^.!?\n]|!(?==))+(?:[.!?]|$)')
SYMBOL_PUNCTUATION=r'(?<=[\w$@])[.?](?=[\w$@])'
SUBJECT_SENTENCE=re.compile(r'(?:[^.!?\n]|!(?==)|'+SYMBOL_PUNCTUATION+r')+(?:[.!?]|$)')


def result_patterns(between):
    return [
        (re.compile(r'\b(?:for|with)\s+(?:the\s+)?input\s+('+NUMBER+r')'+between+r'{0,100}?'
            r'\b(?:returns?|yields?|result(?:\s+is)?|sum(?:\s+is)?)\s*(?:is|of|=|:)?\s*('+NUMBER+r')',re.I),1,2),
        (re.compile(r'\b(?:returns?|yields?|result(?:\s+is)?|sum(?:\s+is)?)\s*(?:is|of|=|:)?\s*('+NUMBER+r')'
            r'\s+(?:for|with)\s+(?:the\s+)?input\s+('+NUMBER+r')',re.I),2,1),
        (re.compile(r'\bgirdi\s*('+NUMBER+r')'+between+r'{0,60}?(?:sonuç|dönüş|döner)\s*(?:=|:)?\s*('+NUMBER+r')',re.I),1,2),
        (re.compile(r'('+NUMBER+r')\s+girdisi'+between+r'{0,60}?(?:sonuç|dönüş|döner)\s*(?:=|:)?\s*('+NUMBER+r')',re.I),1,2),
    ]


RESULT_PATTERNS=result_patterns(r'[^.!?;\n]')
SUBJECT_RESULT_PATTERNS=result_patterns(r'(?:[^.!?;\n]|'+SYMBOL_PUNCTUATION+r')')

# These are local attribution frames, not sentence-wide exemption words. A
# quotation/report is retained as a mention, never promoted to a verified fact.
ATTRIBUTION='rea.numeric-attribution/1'
ATTRIBUTION_V2='rea.numeric-attribution/2'
SUBJECT_NAME=CLAIM['properties']['procedure']['pattern'][1:-1]
SUBJECT_ARGUMENT=r'(?:\s*\(\s*'+NUMBER+r'\s*\))?'
SUBJECT_BOUNDARY=r'(?<![\w.@$?:\x60])'
LOCAL_SUBJECT=re.compile(SUBJECT_BOUNDARY+r'(?:the\s+)?'
    r'(?P<subject>\x60'+SUBJECT_NAME+SUBJECT_ARGUMENT+r'\x60|'
    r'\x60'+SUBJECT_NAME+r'\x60'+SUBJECT_ARGUMENT+r'|'+SUBJECT_NAME+SUBJECT_ARGUMENT+r')'
    r'(?:\s+(?:function|fonksiyonu))?\s*$',re.I)
RESULT_PREDICATE=re.compile(
    r'\b(?:(?:does\s+not|doesn\'t|should\s+not)\s+)?'
    r'(?:returns?|yields?|result(?:\s+is)?|sum(?:\s+is)?|sonuç|dönüş|döner)'
    r'\s*(?:(?:is|of|=|:)\s*)?$',re.I)
ANONYMOUS_SUBJECTS=frozenset(('the','a','an','it','this','that','function','procedure',
    'value','output','result','sum','fonksiyon','fonksiyonu','bu','değer','sonuç'))
SUBJECT_COORDINATION=re.compile(r'\b(?:and|or|ve|veya|ile)\s*$',re.I)
SUBJECT_ALTERNATIVE=re.compile(r'\b(?:or|veya)\s*$',re.I)
CLAUSE_BREAK=re.compile(r';|\b(?:but|however|yet|whereas|ama|ancak|fakat)\b',re.I)
QUOTE=r'[\s\"\'“”‘’`]*'
REPORT_FRAME=re.compile(
    r'(?:\b(?:the\s+)?(?:(?:previous|earlier|quoted)\s+)?'
    r'(?:claim|candidate|model|hypothesis|report|output|statement)'
    r'(?:\s+(?:asserts?|claims?|states?|says?|said|reported|that|reads?))?'
    r'|\baccording\s+to\s+(?:the\s+)?(?:candidate|model|report)'
    r'|(?:önceki|alıntılanan)\s+iddia|(?:aday|model)\s+(?:diyor|dedi|iddia ediyor))'
    r'\s*[:,]?'+QUOTE+r'$',re.I)
REJECT_FRAME=re.compile(
    r'(?:\b(?:i|we)\s+(?:reject|refute|deny|dispute)(?:\s+the\s+claim\s+that)?'
    r'|\bit\s+is\s+(?:false|wrong|incorrect)\s+that'
    r'|\b(?:rejected|refuted|false|incorrect)\s+(?:claim|statement)(?:\s+that)?)'
    r'\s*[:,]?'+QUOTE+r'$',re.I)
ENDORSE_FRAME=re.compile(
    r'(?:\b(?:i|we)\s+(?:confirm|assert|maintain|conclude)(?:\s+the\s+claim\s+that)?'
    r'|\b(?:i|we)\s+agree\s+(?:that|with\s+(?:the\s+)?(?:claim|candidate|model)(?:\s+that)?)'
    r'|\b(?:claim|candidate|model)\s+correctly\s+(?:asserts?|claims?|states?|says?)'
    r'|\b(?:my|our)\s+(?:claim|statement|report)(?:\s+(?:is|that|asserts?|states?|says?))?'
    r'|\b(?:confirmed|verified|correct)\s+(?:claim|result)(?:\s+that)?)'
    r'\s*[:,]?'+QUOTE+r'$',re.I)
PREDICATE_START=QUOTE+r'(?:,\s*(?:which|that)\s+)?(?:(?:claim|statement|assertion|iddiası)\s+)?'
REJECT_TAIL=re.compile(PREDICATE_START+
    r'(?:(?:is|was|has\s+been)\s+)?(?:false|wrong|incorrect|refuted|rejected|'
    r'not\s+(?:true|correct)|yanlış(?:tır)?\b(?!\s+değil)|doğru\s+değil(?:dir)?|reddedildi|çürütüldü)\b',re.I)
ENDORSE_TAIL=re.compile(PREDICATE_START+
    r'(?:(?:is|was|has\s+been)\s+)?(?:true|correct|verified|confirmed|'
    r'not\s+(?:false|wrong|incorrect)|doğru(?:dur)?\b(?!\s+değil)|yanlış\s+değil(?:dir)?)\b',re.I)
UNCERTAIN_FRAME=re.compile(
    r'\b(?:maybe|perhaps|possibly|uncertain\s+whether|not\s+sure\s+whether|'
    r'cannot\s+determine\s+whether|belki)\s*[:,]?'+QUOTE+r'$',re.I)
UNCERTAIN_TAIL=re.compile(PREDICATE_START+
    r'(?:(?:may|might|could)\s+be\b|(?:is\s+)?(?:uncertain|unverified|unresolved)\b)',re.I)


AGREEMENT=re.compile(QUOTE+r'[,;]?\s*(?:(?:and|but|however|yet)\s*[,;]?\s*)?'
    r'(?:(?:i|we)\s+(?:agree|confirm)(?:\s+(?:this|that|it))?'
    r'|(?:this|that|it)\s+is\s+(?:correct|true)|bu\s+doğru(?:dur)?)\s*[.!]?\s*$',re.I)


def numeric_stance(sentence,span,spans,following_text=''):
    """Bounded proposition attribution; no claim about arbitrary prose/NLI.

    Adjacent numeric assertions and contrast clauses fence the context. In
    particular, rejecting A cannot exempt an authored assertion B later on.
    Bare quotation marks are ambiguous; backticks alone are only formatting.
    """
    start,end=span
    left=max([0,*[b for a,b in spans if b<=start]])
    right=min([len(sentence),*[a for a,b in spans if a>=end]])
    breaks=list(CLAUSE_BREAK.finditer(sentence,left,start))
    if breaks:left=breaks[-1].end()
    following=CLAUSE_BREAK.search(sentence,end,right)
    if following:right=following.start()
    prefix=sentence[left:start];suffix=sentence[end:right]
    rejected=REJECT_TAIL.match(suffix);endorsed=ENDORSE_TAIL.match(suffix)
    reject=bool(REJECT_FRAME.search(prefix) or rejected)
    endorse=bool(ENDORSE_FRAME.search(prefix) or endorsed)
    # An adjacent explicit "I agree" refers back to this reported proposition.
    # Never scan arbitrary later text for a magic endorsement/rejection word.
    tail=sentence[end:min([len(sentence),*[a for a,b in spans if a>=end]])]
    if AGREEMENT.fullmatch(tail):endorse=True
    if right==len(sentence) and re.fullmatch(QUOTE+r'[.!?]?\s*',suffix) and following_text:
        next_sentence=SENTENCE.match(following_text.lstrip())
        if next_sentence and AGREEMENT.fullmatch(next_sentence[0]):endorse=True
    if rejected and re.match(r'\s+(?:and|but)\s+(?:true|correct)\b',suffix[rejected.end():],re.I):
        endorse=True
    if endorsed and re.match(r'\s+(?:and|but)\s+(?:false|incorrect|wrong)\b',suffix[endorsed.end():],re.I):
        reject=True
    if reject and endorse:return 'uncertain','Conflicting local rejection and endorsement'
    if UNCERTAIN_FRAME.search(prefix) or UNCERTAIN_TAIL.match(suffix):
        return 'uncertain','Explicit uncertainty; not an established result'
    if reject:return 'rejected','Explicit local rejection of this proposition'
    if endorse:return 'asserted','Explicit local endorsement of this proposition'
    if REPORT_FRAME.search(prefix):return 'reported','Attributed to a candidate/claim, not an authored conclusion'
    if re.search(r'[\"\'“‘]\s*$',prefix) and re.match(r'\s*[\"\'”’]',suffix):
        return 'uncertain','Unattributed quotation; endorsement is unresolved'
    return 'asserted','Unqualified numeric assertion'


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
        if p.get('schema') not in ('rea.claim-verdict/1','rea.claim-verdict/2') or p.get('status') not in ('verified','refuted'):continue
        from rea_claim_machine import CALL_METHOD,CALL_LIMITS
        validate(p['claim'],CLAIM)
        if p['schema']=='rea.claim-verdict/2':
            method=CALL_METHOD
            if p['claim']['abi']!=ABI:raise RecoveryRequired('Foreign narrative proof')
        else:
            method=PE_METHOD if p['claim']['abi']==WIN64_ABI else METHOD
        if p.get('method')!=method or p.get('target_sha256')!=target:raise RecoveryRequired('Foreign narrative proof')
        if p['schema']=='rea.claim-verdict/2':
            decoder=p.get('decoder',{})
            if (decoder.get('method')!=CALL_METHOD or decoder.get('limits')!=CALL_LIMITS
                    or p.get('claim',{}).get('procedure') not in decoder.get('procedures',[])
                    or not 1<=len(decoder.get('procedures',[]))<=6 or not p.get('decoded_function_refs')):
                raise RecoveryRequired('Malformed direct-call proof scope')
        elif p.get('decoder',{}).get('method')!=method:
            raise RecoveryRequired('Foreign narrative proof')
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


def attribution_pin():
    return dict(version=ATTRIBUTION_V2,implementation_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())


def attribution_version(case):
    if 'numeric_attribution' not in case:return ATTRIBUTION
    if case['numeric_attribution']!=attribution_pin():raise RecoveryRequired('Numeric attribution pin missing or changed')
    return ATTRIBUTION_V2


def local_result_subject(sentence, match, arg_group, value_group):
    """Return the local subject and span. False means unresolved, None is unnamed."""
    predicate=RESULT_PREDICATE.search(sentence[:match.start(value_group)])
    if predicate is None:return False,match.span()
    if match.start(arg_group)<match.start(value_group):
        start=match.end(arg_group)
        fragment=sentence[start:predicate.start()]
        fragment=re.sub(r'^\s*(?:girdisi\b\s*)?[:,]?\s*(?:için\b\s*[:,]?\s*)?', '', fragment, flags=re.I)
        if fragment:
            return subject_identity(LOCAL_SUBJECT.fullmatch(fragment),match[arg_group]),match.span()
        prefix=sentence[:match.start()]
        if any(frame.search(prefix) for frame in (REPORT_FRAME,REJECT_FRAME,ENDORSE_FRAME,UNCERTAIN_FRAME)):
            return None,match.span()
    else:
        prefix=sentence[:predicate.start()]
    subject=LOCAL_SUBJECT.search(prefix)
    if subject is None:
        return (False if re.search(r'[\w\x60)]\s*$',prefix) else None),match.span()
    if SUBJECT_COORDINATION.search(prefix[:subject.start()]):return False,match.span()
    return subject_identity(subject,match[arg_group]),(subject.start(),match.end())


def subject_identity(subject, argument):
    if subject is None:return False
    text=subject['subject']
    if text.lower() in ANONYMOUS_SUBJECTS:return None
    callee,_,call_input=text.replace('\x60','').partition('(')
    if call_input and int(call_input[:-1])!=int(argument):return False
    return callee.rstrip()


def audit(source,facts,*,extended=False,attribution=ATTRIBUTION):
    if attribution not in (ATTRIBUTION,ATTRIBUTION_V2):raise RecoveryRequired('Unsupported numeric attribution version')
    subject_aware=attribution==ATTRIBUTION_V2
    sentences=SUBJECT_SENTENCE if subject_aware else SENTENCE
    result_expressions=SUBJECT_RESULT_PATTERNS if subject_aware else RESULT_PATTERNS
    decision=source['payload']['decision'];findings=[];mentions=[]
    fields=[('rationale',decision.get('rationale','')),*[(f'hypotheses/{i}',s) for i,s in enumerate(decision.get('hypotheses',[]))]]
    declared={c['procedure'] for c in decision.get('claims',[])}
    def add(kind,field,match,text,**details):
        item=dict(kind=kind,field=field,span=list(match),excerpt=text[match[0]:match[1]][:240],**details)
        if item not in findings:findings.append(item)
    for field,text in fields:
        if not isinstance(text,str):continue
        for sentence_match in sentences.finditer(text):
            sentence=sentence_match[0];offset=sentence_match.start();qualified=bool(QUALIFIED.search(sentence))
            if TOOL.search(sentence) and DEFECT.search(sentence) and not NO_BLAME.search(sentence) and not qualified:
                add('unsupported_tool_attribution',field,(offset,sentence_match.end()),text,
                    tool=TOOL.search(sentence)[0],proof_ids=[],reason='Numeric disagreement is not causal proof of a tool defect')
            candidates=[]
            for pattern,arg_group,value_group in result_expressions:
                for m in pattern.finditer(sentence):
                    # "the result is 8 + 9 = 17" states a calculation, not return 8.
                    if sentence[m.end(value_group):].lstrip().startswith(('+','-','*','/','=','<','>')):continue
                    negative=bool(re.search(r'(?:does\s+not|doesn\'t|should\s+not)\s+(?:returns?|yields?)\s*$',
                        sentence[:m.start(value_group)],re.I))
                    subject,span=(local_result_subject(sentence,m,arg_group,value_group)
                        if subject_aware else (None,m.span()))
                    candidates.append((int(m[arg_group]),int(m[value_group]),span,subject,negative))
            for f in facts:
                for procedure in f['procedures']:
                    name=re.escape(procedure)
                    subject=(SUBJECT_BOUNDARY+r'(?:\x60'+name+r'\x60|\x60?'+name+r')'
                        if subject_aware else r'(?<!\w)'+name)
                    pattern=re.compile(subject+r'\s*\(\s*('+NUMBER+r')\s*\)\s*'
                        r'(!=|==|=|(?:(?:does\s+not|doesn\'t|should\s+not)\s+)?returns?|'
                        r'(?:should\s+)?returns?|yields?|döner|dönmez'+(r'|results?\s+in' if extended else '')+r')\s*('+NUMBER+r')',re.I)
                    for m in pattern.finditer(sentence):
                        if subject_aware and (m[0].lstrip('\x60')[:len(procedure)]!=procedure or
                                SUBJECT_ALTERNATIVE.search(sentence[:m.start()])):continue
                        if sentence[m.end(3):].lstrip().startswith(('+','-','*','/','=','<','>')):continue
                        negative=bool(re.search(r'!=|\bnot\b|doesn\'t|dönmez',m[2],re.I))
                        candidates.append((int(m[1]),int(m[3]),m.span(),procedure,negative))
            # "checksum(3) returns 15 for input 3" matches both grammars.
            # Preserve its complete attribution span instead of reinterpreting
            # the embedded "returns 15 for input 3" as an authored conclusion.
            merged=[]
            for argument,expected,span,explicit,negative in sorted(candidates,key=lambda c:c[2]):
                for i,(arg,val,previous,name,neg) in enumerate(merged):
                    if ((arg,val,neg)==(argument,expected,negative) and
                            (name is None or explicit is None or name==explicit) and
                            name is not False and explicit is not False and
                            max(previous[0],span[0])<min(previous[1],span[1])):
                        merged[i]=(argument,expected,(min(previous[0],span[0]),max(previous[1],span[1])),
                            explicit or name,negative)
                        break
                else:merged.append((argument,expected,span,explicit,negative))
            candidates=merged
            mentioned={p for f in facts for p in f['procedures'] if re.search(r'(?<![\w])'+re.escape(p)+r'(?![\w])',text)}
            spans=[c[2] for c in candidates]
            for argument,expected,span,explicit,negative in candidates:
                if explicit is False:continue
                if subject_aware and explicit is None and len(declared or mentioned)!=1:continue
                scoped=[f for f in facts if f['arguments']==[argument]
                    and (explicit in f['procedures'] if explicit else bool(set(f['procedures'])&(declared or mentioned)))]
                if len(scoped)!=1:continue
                f=scoped[0];stance,reason=numeric_stance(sentence,span,spans,text[sentence_match.end():])
                details=dict(procedure=explicit or f['procedures'][0],arguments=[argument],stated=expected,
                    evaluated=f['value'],proof_ids=f['proof_ids'],relation='not_equals' if negative else 'equals',
                    stance=stance,attribution_reason=reason)
                mentions.append(dict(field=field,span=[offset+span[0],offset+span[1]],**details))
                true=(f['value']!=expected) if negative else (f['value']==expected)
                if stance=='uncertain':
                    add('unresolved_numeric_attribution',field,(offset+span[0],offset+span[1]),text,**details)
                elif stance!='reported' and (true if stance=='rejected' else not true):
                    add('numeric_conflict',field,(offset+span[0],offset+span[1]),text,
                        **details)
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
                # A rejected/attributed calculation is not the author's result.
                # Trim whitespace so a closing quotation remains in the tail.
                span=(m.start(),m.start()+len(m[0].rstrip()))
                stance,reason=numeric_stance(sentence,span,spans,text[sentence_match.end():])
                if stance=='uncertain' or (stance!='reported' and
                        (mismatch is None if stance=='rejected' else mismatch is not None)):
                    index=0 if mismatch is None else mismatch
                    add('unresolved_numeric_attribution' if stance=='uncertain' else 'arithmetic_conflict',
                        field,(offset+span[0],offset+span[1]),text,expression=expressions[index],
                        stated=values[index+1],evaluated=values[index],proof_ids=[],
                        stance=stance,attribution_reason=reason)
    return dict(schema='rea.narrative/2' if extended else REVISION,target_source=source['id'],source_role=source['agent'],
        raw_text_verified=False,status='conflict_or_unsupported' if findings else 'unchecked_free_text',
        findings=findings,numeric_mentions=mentions,attribution_method=attribution,
        coverage='Bounded EN/TR explicit numeric/calculation/tool-attribution and local stance patterns; incomplete. No findings is not proof.')


def collect(loop):
    ctx=Context(loop.master,'narrative-validator');rows=ctx.evidence();proof=[r for r in rows if r['kind']=='claim_verdict']
    from rea_claims import adjudication_enabled,independent_facts
    independent=adjudication_enabled(loop.master)
    facts,conflicts=independent_facts(loop.master,rows) if independent else facts_from(proof,loop.master.digest)
    basis=fingerprint([dict(abi=f['abi'],entry=f['entry_address'],arguments=f['arguments'],value=f['value'],identity=f['identity']) for f in facts]+conflicts)
    attribution=getattr(loop,'numeric_attribution',ATTRIBUTION)
    audits=[]
    for source in (r for r in rows if r['kind']=='agent_decision'):
        result=audit(source,facts,extended=independent,attribution=attribution)
        if not facts and not result['findings']:continue
        version='-v2' if independent else ''
        if attribution==ATTRIBUTION_V2:version=f'-v2/{ATTRIBUTION_V2}'
        key=f"narrative-audit{version}/{source['id']}/{basis}"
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
    if any(f['kind']=='unresolved_numeric_attribution' for f in findings):
        sentences.append('Sayısal ifadeye ilişkin alıntı veya tutum belirsiz; modelin vardığı sonuç doğrulanmış sayılmaz.')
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
    from rea_claims import adjudication_enabled
    if adjudication_enabled(loop.master):
        result.update(schema='rea.narrative/2',evidence_basis='independent_observations/1',
            audit_triggered=bool(current),raw_text_state='conflict_detected' if current else 'unchecked')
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
