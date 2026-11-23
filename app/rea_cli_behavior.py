"""Explicit, local-only CLI behavior profile. No model tools are registered here."""
import hashlib
from pathlib import Path
import sys

import rea_cli_execution as execution
import rea_cli_sort_oracle as oracle
from rea_model_adapter import object_schema, validate
from rea_operations import Authority, Invocation, Operation, OperationRegistry, fingerprint
from rea_orchestrator import Context
from rea_task_store import RecoveryRequired

OP = 'core.cli_oracle'
CONFIG_KEY = 'cli_behavior'
SCHEMA = 'rea.cli-behavior-contract/1'
RECEIPT = 'rea.cli-oracle-receipt/1'
TARGET = '23aed31b2b61bf027b3c1c915eb14de1af7db62e00c6b8182e34097cd09aef79'
COHORT = '21a1c7f3f97046ea819350e1b29394acf809a74e44a37d272e21ccbca7616b03'
SHA = {'type':'string','pattern':'[0-9a-f]{64}'}
ARGV = {'type':'array','minItems':0,'maxItems':8,
        'items':{'type':'string','maxLength':32,'pattern':r'[\x20-\x7e]*'}}
CASE = object_schema(dict(argv=ARGV, holdout={'type':'boolean'},
                          input_kind={'type':'string','enum':['valid','negative_control']}))
PARAMETERS = object_schema(dict(argv=ARGV, case_id=SHA, contract_sha256=SHA,
                                input_kind=CASE['properties']['input_kind']))
LIMITS = dict(timeout_seconds=4, stdout_bytes=16384, stderr_bytes=4096)
PHASES = ('dispatch_intent', 'started', 'observation', 'verdict')


def require(test, reason):
    if not test:
        raise RecoveryRequired(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def oracle_identity():
    return dict(schema=oracle.ORACLE, implementation_sha256=sha(Path(oracle.__file__).read_bytes()))


def case_identity(argv):
    # An argv spelling ('007' vs '7') is part of the case, even with equal semantics.
    return fingerprint(dict(profile=SCHEMA, target_sha256=TARGET, argv=argv))


def contract_for(vectors):
    """Only the audited fixture cohort can be enabled by this profile version."""
    require(isinstance(vectors,list) and len(vectors)==24 and fingerprint(vectors)==COHORT,
            'CLI fixture cohort is not enrolled')
    cases = {}
    for case in vectors:
        validate(case, CASE)
        parsed = oracle.parse_argv(case['argv'])
        require((parsed is None) == (case['input_kind']=='negative_control')
                and not (parsed is None and case['holdout']), 'CLI input policy differs')
        key = case_identity(case['argv'])
        require(key not in cases, 'Duplicate CLI case')
        cases[key] = dict(holdout=case['holdout'], input_kind=case['input_kind'])
    return dict(schema=SCHEMA, target=dict(sha256=TARGET, platform='linux', architecture='x86_64',
                executable=execution.ISOLATION), oracle=oracle_identity(), cohort_sha256=COHORT, cases=cases,
                argv_policy=dict(encoding='ascii-original', fields=['sort_mode','count','seed'],
                unsigned_max=list(oracle.LIMITS), negative_controls='enrolled-exact-argv-only'),
                output_policy=dict(encoding='ascii', framing='LF, no normalization', exact_bytes=True,
                                   format='id:score:team', compare_membership_order_and_fields=True),
                limits=dict(LIMITS), model_transfer='blocked', capacity='not_certified')


def invocation_for(contract, case):
    key = case_identity(case['argv'])
    return Invocation(OP, dict(argv=list(case['argv']), case_id=key, contract_sha256=fingerprint(contract),
                               input_kind=case['input_kind']), idempotency_key='cli/'+key)


def _binding(run, target, contract, task, params):
    validate(params, PARAMETERS)
    require(target==TARGET and contract['target']['sha256']==target, 'CLI target identity differs')
    require(contract['oracle']==oracle_identity() and fingerprint(contract)==params['contract_sha256'],
            'CLI contract or oracle identity differs')
    key = case_identity(params['argv'])
    entry = contract['cases'].get(key)
    require(key==params['case_id'] and task=='cli/'+key and entry is not None, 'Unknown CLI case or task identity')
    require(entry['input_kind']==params['input_kind'] and
            (oracle.parse_argv(params['argv']) is None)==(entry['input_kind']=='negative_control'),
            'CLI argv failed enrolled input policy')
    return dict(run_id=run, task_id=task, target_sha256=target, contract_sha256=params['contract_sha256'],
                oracle=contract['oracle'], case_id=key, argv_sha256=fingerprint(params['argv']),
                holdout=entry['holdout'])


def _stream(raw):
    return dict(length=len(raw), sha256=sha(raw), bytes_hex=raw.hex())


def _read_stream(value, limit):
    require(type(value['length']) is int and 0 <= value['length'] <= limit and
            len(value['bytes_hex']) == 2*value['length'], 'CLI stream bounds differ')
    data = bytes.fromhex(value['bytes_hex'])
    require(_stream(data)==value, 'CLI stream digest or encoding differs')
    return data


def _classification(status, code, out, err):
    if status!='exited':
        return status
    if code==0:
        return 'success'
    if code==2 and not out and err==oracle.ERROR:
        return 'invalid_arguments'
    return 'unexpected_exit'


def _adjudicate(argv, observation):
    raw_out = _read_stream(observation['stdout'], LIMITS['stdout_bytes'])
    raw_err = _read_stream(observation['stderr'], LIMITS['stderr_bytes'])
    status, code, sig = (observation[k] for k in ('status','exit_code','signal'))
    require(observation['cleanup_verified'] is True and status in ('exited','signalled','timeout','output_limit')
            and ((type(code) is int and 0<=code<=255 and sig is None)
                 or (code is None and type(sig) is int and 0<sig<128))
            and (status!='exited' or code is not None)
            and (status!='signalled' or sig is not None), 'CLI terminal or cleanup is unverified')
    actual_class = _classification(status, code, raw_out, raw_err)
    require(observation['error_class']==actual_class, 'CLI error classification differs')
    expected_code, rows, expected_err = oracle.expected(argv)
    expected_out = oracle.encode(rows)
    expected_class = 'success' if expected_code==0 else 'invalid_arguments'
    semantic = oracle.compare_rows(raw_out, rows)
    checks = dict(exit=status=='exited' and code==expected_code and sig is None,
                  stdout=raw_out==expected_out, stderr=raw_err==expected_err, error_class=actual_class==expected_class,
                  **semantic)
    verdict = 'verified' if all(checks.values()) else ('unresolved' if status in ('timeout','output_limit') else 'refuted')
    return dict(expected=dict(exit_code=expected_code, signal=None, error_class=expected_class,
                             stdout_sha256=sha(expected_out), stdout_length=len(expected_out),
                             stderr_sha256=sha(expected_err), stderr_length=len(expected_err),
                             stderr_exact_hex=expected_err.hex(), rows=len(rows)),
                observed=dict(status=status, exit_code=code, signal=sig, error_class=actual_class),
                checks=checks, verdict=verdict)


def _stage(ctx, binding, phase, payload, parents=()):
    c = ctx.master.coordinator
    value = dict(binding=binding, **payload)
    def publish():
        ref = ctx.publish('cli_'+phase, value, parents)
        row = next(e for e in ctx.master.store.read(c.run_id, ctx.master.digest, provenance=True) if e['id']==ref)
        return dict(ref=ref, source_sha256=row['source_sha256'], payload=value)
    saved = c.once(f"{binding['task_id']}/{phase}", publish)
    require(saved['payload']==value, 'CLI checkpoint changed')
    return saved


def _witnesses(checkpoints, evidence, binding, phases):
    task = binding['task_id']
    chain, previous = {}, None
    for phase in phases:
        saved = checkpoints(f'{task}/{phase}')
        require(saved is not None, f'Missing CLI {phase} checkpoint')
        witness = saved['result']
        row = evidence.get(witness['ref'])
        require(row is not None and row['kind']=='cli_'+phase and row['run']==binding['run_id']
                and row['target']==binding['target_sha256'] and row['agent']==task
                and row['source_sha256']==witness['source_sha256'] and row['payload']==witness['payload']
                and row['payload']['binding']==binding
                and row['parents']==([previous] if previous else []), f'Invalid CLI {phase} witness')
        chain[phase] = witness
        previous = witness['ref']
    return chain


def _make_receipt(binding, chain):
    return dict(schema=RECEIPT, binding=binding, verdict=chain['verdict']['payload']['verdict'],
                evidence={key:dict(ref=entry['ref'],source_sha256=entry['source_sha256'])
                          for key,entry in chain.items()})


def _finish(ctx, params, binding):
    c = ctx.master.coordinator
    def witnesses(phases):
        rows = {e['id']:e for e in ctx.master.store.read(c.run_id,ctx.master.digest,provenance=True)}
        return _witnesses(lambda key:c.journal.load_checkpoint(c.run_id,key),rows,binding,phases)
    chain = witnesses(PHASES[:-1])
    observation = chain['observation']
    verdict = _adjudicate(params['argv'], observation['payload'])
    _stage(ctx,binding,'verdict',verdict,[observation['ref']])
    return _make_receipt(binding,witnesses(PHASES))


def registry_for(vectors):
    """Return a dedicated registry, authority and immutable configuration."""
    contract = contract_for(vectors)
    def bind(master, task, params):
        c = master.coordinator
        stored = c.journal.run(c.run_id)
        require(stored['document']['configuration']['configuration']=={CONFIG_KEY:contract}
                and stored['budgets']['model_calls']==0 and stored['budgets']['tokens']==0,
                'CLI oracle must use its private, model-free run configuration')
        return _binding(c.run_id, master.digest, contract, task, params)

    def discover(master, inv):
        bind(master, inv.idempotency_key, inv.parameters)
        require(sys.platform=='linux' and inv.machine=='local', 'CLI oracle requires local Linux')
        execution.image(master.path, TARGET)
        return dict(ready=True, target_sha256=TARGET, contract_sha256=fingerprint(contract))

    def handler(ctx, params):
        binding = bind(ctx.master, ctx.agent, params)
        data = execution.image(ctx.path, TARGET)
        intent = _stage(ctx,binding,'dispatch_intent',dict(mode='local-only'))
        def started(payload):
            _stage(ctx,binding,'started',payload,[intent['ref']])
        actual = execution.execute(data, params['argv'], LIMITS, started, ctx.check)
        c = ctx.master.coordinator
        start = c.journal.load_checkpoint(c.run_id,ctx.agent+'/started')['result']
        out, err = actual.pop('stdout'), actual.pop('stderr')
        observation = dict(actual, stdout=_stream(out), stderr=_stream(err),
                           error_class=_classification(actual['status'],actual['exit_code'],out,err))
        _stage(ctx,binding,'observation',observation,[start['ref']])
        return _finish(ctx,params,binding)

    def recover(master, inv, row):
        binding = bind(master,row['id'],inv.parameters)
        c = master.coordinator
        if c.journal.load_checkpoint(c.run_id,row['id']+'/observation') is None:
            return dict(state='wait',reason='No durable CLI terminal observation; execution will not be repeated')
        result = _finish(Context(master,row['id']),inv.parameters,binding)
        refs = [value['ref'] for value in result['evidence'].values()]
        return dict(state='complete',result=result,evidence_refs=refs,reason='Reconciled sealed CLI terminal without redispatch')

    registry = OperationRegistry()
    implementation = fingerprint({module.__name__:sha(Path(module.__file__).read_bytes())
                                 for module in (sys.modules[__name__], oracle, execution)})
    registry.register(Operation(OP,'1',PARAMETERS,handler,effect='temporary',resource='cli_oracle',max_attempts=1,
                                implementation=implementation,discover=discover,recover=recover))
    authority = Authority('local-cli-oracle',{'local':dict(operations=[OP],privileges=['user'])})
    return registry,authority,{CONFIG_KEY:contract}
