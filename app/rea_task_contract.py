"""Immutable operator intent shared by decision validation and operation admission.

This narrows existing authority; it never grants an operation or runs a tool.
Free-form goals are not parsed into authority by a model or heuristic.
"""
from dataclasses import dataclass
import copy
import json

from rea_model_adapter import object_schema, validate
from rea_operations import canonical, fingerprint
from rea_task_store import RecoveryRequired

SCHEMA='rea.analysis-task-contract/1'
MULTI_SCHEMA='rea.analysis-task-contract/2'
OPERATION_ENGINES={'ghidra_decompile':'ghidra','ida_functions':'ida','ida_disassemble':'ida',
    'ida_pseudocode':'ida','ida_xrefs':'ida','radare_disassemble':'radare2',
    'radare_decompile':'radare2','retdec_decompile':'retdec'}
DISCOVERY={'headers','strings','functions','ida_functions'}
ENGINES=('ghidra','ida','radare2','retdec')


class ContractViolation(RecoveryRequired):
    def __init__(self,code,repairable=False):
        super().__init__(code)
        self.code,self.repairable=code,repairable


def procedure_identity(value):
    # Hex spelling is identity normalization, never a rewritten model decision.
    return hex(int(value,16)) if value.lower().startswith('0x') else value


@dataclass(frozen=True)
class TaskContract:
    serialized: str

    @classmethod
    def parse(cls,value,target=None):
        from rea_claims import CLAIM,INTEGER
        modern=isinstance(value,dict) and value.get('schema')==MULTI_SCHEMA
        schema=object_schema(dict(schema={'type':'string','enum':[MULTI_SCHEMA if modern else SCHEMA]},
            target_sha256={'type':'string','pattern':'[0-9a-f]{64}'},
            functions={'type':'array','minItems':0,'maxItems':16,'items':object_schema(dict(
                procedure=CLAIM['properties']['procedure'],
                arguments={'type':'array','items':INTEGER,'minItems':0,'maxItems':16}))},
            required_engine={'type':'string','enum':['',*ENGINES]},
            alternative_engines={'type':'array','items':{'type':'string','enum':list(ENGINES)},'maxItems':3}))
        if modern:
            schema['properties']['observation_procedures']={'type':'array','minItems':1,'maxItems':16,
                'items':CLAIM['properties']['procedure']}
            schema['required'].append('observation_procedures')
        validate(value,schema)
        value=json.loads(canonical(value))
        if target is not None and value['target_sha256']!=target:
            raise ContractViolation('task_contract_target_mismatch')
        for row in value['functions']:row['procedure']=procedure_identity(row['procedure'])
        if modern:
            value['observation_procedures']=[procedure_identity(x) for x in value['observation_procedures']]
            if (len(set(value['observation_procedures']))!=len(value['observation_procedures']) or
                    not {f['procedure'] for f in value['functions']}<=set(value['observation_procedures'])):
                raise ValueError('Observation scope must be distinct and include numeric obligations')
        if len({canonical(r) for r in value['functions']})!=len(value['functions']):
            raise ValueError('Duplicate required function/input')
        alternatives=value['alternative_engines']
        if (len(set(alternatives))!=len(alternatives) or value['required_engine'] in alternatives
                or (alternatives and not value['required_engine'])):
            raise ValueError('Alternatives require a primary engine and distinct explicit entries')
        return cls(canonical(value))

    @classmethod
    def create(cls,target,functions=(),required_engine='',alternatives=()):
        return cls.parse(dict(schema=SCHEMA,target_sha256=target,functions=list(functions),
            required_engine=required_engine,alternative_engines=list(alternatives)),target)

    @property
    def document(self):return json.loads(self.serialized)

    @property
    def digest(self):return fingerprint(self.document)

    @property
    def procedures(self):
        d=self.document
        return d.get('observation_procedures',[f['procedure'] for f in d['functions']])

    def check_target(self,target):
        if self.document['target_sha256']!=target:raise ContractViolation('task_contract_target_mismatch')

    def claim(self,claim):
        self.function_input(claim['procedure'],claim['arguments'])

    def function_input(self,procedure,arguments):
        functions=self.document['functions']
        if (functions or self.document['schema']==MULTI_SCHEMA) and not any(procedure_identity(procedure)==f['procedure'] and
                canonical(arguments)==canonical(f['arguments']) for f in functions):
            raise ContractViolation('task_contract_function_arguments_mismatch',True)

    def action(self,action):
        doc=self.document;op=action['operation']
        if op in DISCOVERY or (isinstance(op,str) and op.startswith('lab.guest.')):return  # Discovery and guest ops cannot satisfy an engine/procedure contract.
        if self.procedures and (not isinstance(action.get('procedure'),str) or
                procedure_identity(action['procedure']) not in set(self.procedures)):
            raise ContractViolation('task_contract_procedure_mismatch',True)
        if doc['required_engine'] and OPERATION_ENGINES.get(op) not in (
                doc['required_engine'],*doc['alternative_engines']):
            raise ContractViolation('task_contract_engine_mismatch',True)

    def decision(self,value):
        # Validate the entire decision before any one action/claim is admitted.
        for claim in value.get('claims',[]):self.claim(claim)
        for action in value['actions']:self.action(action)

    def decision_schema(self,schema):
        """Project the SAME intent into generation constraints; never edit output.

        Runtime admission remains authoritative. Intersect existing restrictions
        so frozen/router schemas cannot be widened by this projection.
        """
        schema=copy.deepcopy(schema);functions=self.document['functions']
        if not functions and self.document['schema']==SCHEMA:return schema
        items=schema['properties']['claims']['items'];branches=[]
        for base in items.get('anyOf',[items]):
            for function in functions:
                branch=copy.deepcopy(base);props=branch['properties']
                proc=props['procedure'];args=props['arguments']
                if ('enum' in proc and function['procedure'] not in proc['enum'] or
                        'enum' in args and function['arguments'] not in args['enum'] or
                        not args.get('minItems',0)<=len(function['arguments'])<=args.get('maxItems',100)):continue
                proc['enum']=[function['procedure']];args['enum']=[function['arguments']]
                if branch not in branches:branches.append(branch)
        if self.document['schema']==MULTI_SCHEMA:
            # Lossless union factoring: identical procedure branches differ only
            # in allowed argument tuples. Local admission still checks each pair.
            groups={}
            for b in branches:
                key=copy.deepcopy(b);key['properties']['arguments'].pop('enum')
                groups.setdefault(canonical(key),[]).extend(b['properties']['arguments']['enum'])
            branches=[]
            for key,arguments in groups.items():
                b=json.loads(key);b['properties']['arguments']['enum']=arguments;branches.append(b)
        if branches:schema['properties']['claims']['items']={'anyOf':branches}
        else:schema['properties']['claims']['maxItems']=0
        actions=schema['properties']['actions'];projected=[]
        for base in actions['items'].get('anyOf',[actions['items']]):
            branch=copy.deepcopy(base);props=branch['properties']
            names=props['operation']['enum']
            if 'procedure' in props and not set(names)<=DISCOVERY:
                allowed=set(self.procedures)
                if 'enum' in props['procedure']:allowed&=set(props['procedure']['enum'])
                if not allowed:continue
                props['procedure']['enum']=sorted(allowed)
            projected.append(branch)
        if projected:actions['items']={'anyOf':projected}
        else:actions['maxItems']=0
        return schema

    def invocation(self,invocation,target):
        self.check_target(target)
        if invocation.operation.startswith('analysis.'):
            self.action(dict(operation=invocation.operation.removeprefix('analysis.'),**invocation.parameters))
        elif invocation.operation=='core.claim_verify':self.claim(invocation.parameters['claim'])
        elif invocation.operation=='core.binary_observe':
            subject=invocation.parameters['subject'];self.function_input(subject['procedure'],subject['arguments'])

    def observation(self,action,result,target):
        op=action.get('operation') if isinstance(action,dict) else None
        if isinstance(op,str) and op.startswith('lab.guest.'):
            raise ContractViolation('task_contract_guest_op_cannot_satisfy_contract')
        self.check_target(target);self.action(action)
        if not isinstance(result,dict):raise ContractViolation('task_contract_unidentified_result')
        expected=OPERATION_ENGINES.get(action['operation'])
        if expected and action['operation'] not in DISCOVERY and result.get('engine')!=expected:
            raise ContractViolation('task_contract_observed_engine_mismatch')
        for data in (result,result.get('provenance',{}),result.get('result',{})):
            if isinstance(data,dict) and data.get('target_sha256',target)!=target:
                raise ContractViolation('task_contract_observed_target_mismatch')
            if not isinstance(data,dict):continue
            subject=data.get('subject',{})
            if isinstance(subject,dict) and isinstance(subject.get('digest'),dict) and subject['digest'].get('sha256',target)!=target:
                raise ContractViolation('task_contract_observed_target_mismatch')
            provider=data.get('provider',{})
            declared=provider.get('id') if isinstance(provider,dict) else provider
            if expected and action['operation'] not in DISCOVERY and (
                    data.get('engine',expected)!=expected or (declared in ENGINES and declared!=expected)):
                raise ContractViolation('task_contract_observed_engine_mismatch')
            parameters=data.get('parameters',{})
            if isinstance(parameters,dict) and 'procedure' in parameters and (
                    not isinstance(parameters['procedure'],str) or
                    procedure_identity(parameters['procedure'])!=procedure_identity(action.get('procedure',''))):
                raise ContractViolation('task_contract_observed_procedure_mismatch')

    def binding(self,action,result,target):
        self.observation(action,result,target)
        return dict(contract_sha256=self.digest,target_sha256=target,
            action=action,actual_engine=result.get('engine'),required_engine=self.document['required_engine'],
            authorized_alternative=result.get('engine') in self.document['alternative_engines'])

    def coverage(self,rows,target,*,independent_master=None):
        """Finite intent coverage only, never a whole-program/goal proof."""
        self.check_target(target)
        doc=self.document;observed=[];verdicts=[];by_id={r['id']:r for r in rows}
        for row in rows:
            # EvidenceStore.read already scopes and integrity-checks (run,target).
            # Raw SQL rows may additionally expose their target column.
            if row.get('target',target)!=target:raise ContractViolation('task_contract_foreign_evidence')
            p=row['payload']
            if row['kind']=='tool_result' and p.get('task_binding',{}).get('contract_sha256')==self.digest:
                if p['task_binding']['target_sha256']!=target:raise ContractViolation('task_contract_foreign_evidence')
                self.observation(p['action'],p['result'],target)
                if p['action']['operation'] not in DISCOVERY and not str(p['action']['operation']).startswith('lab.guest.'):
                    observed.append(dict(evidence_ref=row['id'],action=p['action'],engine=p['result'].get('engine')))
            if row['kind']=='claim_verdict' and p.get('status')=='verified':
                self.check_target(p['target_sha256']);self.claim(p['claim'])
                source=by_id.get(p['source_decision'],{})
                if source.get('kind')=='agent_decision' and source['payload'].get('task_contract_sha256')==self.digest:
                    verdicts.append(row)
        from rea_narrative import facts_from
        facts=None
        if independent_master is not None:
            from rea_claims import independent_facts
            facts,conflicts=independent_facts(independent_master,rows)
        else:_,conflicts=facts_from(verdicts,target)
        missing=[]
        if conflicts:missing.append('independent_verifier_conflict')
        if doc['required_engine'] and not observed:missing.append('required_engine_observation')
        functions=[]
        for f in doc['functions']:
            proof=[r['id'] for r in verdicts if procedure_identity(r['payload']['claim']['procedure'])==f['procedure']
                and canonical(r['payload']['claim']['arguments'])==canonical(f['arguments'])]
            if facts is not None:
                proof=[ref for item in facts if f['procedure'] in item['procedures'] and item['arguments']==f['arguments'] for ref in item['proof_ids']]
            tools=[r['evidence_ref'] for r in observed if procedure_identity(r['action'].get('procedure',''))==f['procedure']]
            if not proof:missing.append('function_input_proof:'+canonical(f))
            if doc['required_engine'] and not tools:missing.append('function_engine_observation:'+f['procedure'])
            functions.append(dict(**f,proof_refs=proof,tool_refs=tools))
        if doc['schema']==MULTI_SCHEMA:
            for proc in self.procedures:
                if not any(procedure_identity(r['action'].get('procedure',''))==proc for r in observed):
                    missing.append('required_observation:'+proc)
        result=dict(contract_sha256=self.digest,satisfied=not missing,missing=missing,
            functions=functions,observations=observed,goal_verified=False,
            scope='Requested function/inputs and explicit engine policy only; no whole-program proof')
        if facts is not None:result.update(schema='rea.finite-coverage/2',proof_basis='independent_observations/1')
        return result


def bound_contract(master,requested=None):
    """A durable coordinator owns the pin; non-durable callers bind once."""
    coordinator=getattr(master,'coordinator',None)
    pinned=coordinator.task_contract if coordinator else getattr(master,'task_contract',None)
    proposed=TaskContract.parse(requested,master.digest) if requested is not None else None
    if coordinator and proposed is not None and (pinned is None or proposed.digest!=pinned.digest):
        raise ContractViolation('task_contract_changed_after_run_creation')
    if pinned is not None and proposed is not None and pinned.digest!=proposed.digest:
        raise ContractViolation('task_contract_changed_after_binding')
    contract=pinned or proposed
    if contract:
        contract.check_target(master.digest)
        if not coordinator:master.task_contract=contract
    return contract
