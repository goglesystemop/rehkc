"""Read-only verification for a sealed local CLI oracle run."""
import json

from rea_cli_behavior import (CONFIG_KEY, COHORT, OP, PHASES, SHA, TARGET, _adjudicate, _binding,
                              _make_receipt, _witnesses, require)
from rea_cli_execution import ISOLATION
from rea_completed_replay import (_JournalReader, _checked_checkpoints, _checked_evidence,
                                  _checked_tasks, _snapshot)
from rea_operations import fingerprint, canonical
from rea_model_adapter import object_schema, validate
from rea_task_store import JOURNAL_TABLES


def read_cli_completed(path, run_id, *, configuration, database_sha256):
    """Reuse the shared snapshot, journal integrity and receipt/provenance checks."""
    require(isinstance(database_sha256,str) and len(database_sha256)==64,
            'CLI replay requires a trusted database SHA256')
    with _snapshot(path,database_sha256) as (db,digest):
        require(db.execute('PRAGMA integrity_check').fetchone()==('ok',),'SQLite integrity check failed')
        journal = _JournalReader(db)
        run = journal.run(run_id)
        require(run['target']==TARGET and run['state']=='completed' and run['owner'] is None
                and run['heartbeat'] is None and run['config']==fingerprint(configuration)
                and run['document']['configuration']==configuration,
                'CLI run is unsettled or its immutable identity changed')
        last = db.execute('SELECT event,payload FROM durable_events WHERE run=? ORDER BY seq DESC LIMIT 1',
                          (run_id,)).fetchone()
        require(last is not None and last[0]=='released' and json.loads(last[1])['fence']==run['fence'],
                'CLI run lacks matching release event')
        contract = configuration['configuration'][CONFIG_KEY]
        require(contract['cohort_sha256']==COHORT and
                run['consumed']['model_calls']==run['consumed']['tokens']==0,
                'CLI run or model budget identity differs')
        entries = _checked_evidence(journal,run)
        tasks = _checked_tasks(journal,run,entries,allow_reconciled=True)
        checkpoints = _checked_checkpoints(db,run)
        require(len(tasks)==24 and len(entries)==len(tasks)*5 and len(checkpoints)==len(tasks)*4
                and run['consumed']['attempts']==len(tasks),
                'CLI cohort, dispatch or evidence count differs')
        cases = {}
        for task, item in tasks.items():
            inv = item['spec']['invocation']
            require(item['attempts']==1 and inv['operation']==OP and inv['machine']=='local'
                    and inv['idempotency_key']==task and item['spec']['operation']==configuration['registry'][OP],
                    'Unexpected CLI operation or repeated attempt')
            params = inv['parameters']
            binding = _binding(run_id,TARGET,contract,task,params)
            chain = _witnesses(checkpoints.get,entries,binding,PHASES)
            start = chain['started']['payload']
            require(type(start['pid']) is int and start['pid']>0 and start['process_group']==start['pid']
                    and type(start['start_ticks']) is int and start['start_ticks']>0
                    and start['isolation']==ISOLATION
                    and chain['dispatch_intent']['payload']['mode']=='local-only',
                    'CLI dispatch or owning process witness differs')
            observation = chain['observation']['payload']
            verdict = _adjudicate(params['argv'],observation)
            result = _make_receipt(binding,chain)
            receipt = entries[item['receipt']]
            require(chain['verdict']['payload']==dict(binding=binding,**verdict)
                    and receipt['payload']['result']==result
                    and receipt['parents']==[value['ref'] for value in chain.values()]
                    and receipt['id']>chain['verdict']['ref'], 'CLI oracle receipt/verdict differs')
            if binding['case_id'] in cases:
                raise ValueError('Duplicate CLI case in replay')
            cases[binding['case_id']] = dict(result, receipt_ref=item['receipt'],
                                             receipt_sha256=receipt['source_sha256'])
        require(set(cases)==set(contract['cases']), 'CLI replay omitted an enrolled case')
        tables = {}
        for table in sorted(JOURNAL_TABLES | {'evidence'}):
            column = 'id' if table=='durable_runs' else 'run'
            rows = db.execute(f'SELECT * FROM {table} WHERE {column}=? ORDER BY rowid',(run_id,)).fetchall()
            tables[table] = dict(count=len(rows),sha256=fingerprint(rows))
        return dict(schema='rea.cli-oracle-replay/1',run_id=run_id, database_sha256=digest,
                    config_sha256=run['config'],run_state='completed',tables=tables,cases=cases,
                    usage=run['consumed'],all_verified=all(value['verdict']=='verified' for value in cases.values()),
                    model_transfer='blocked',goal_verified=False)


def preview_card(replay, case_id, *, byte_limit=1024):
    """Build a bounded local draft for future explicit admission, never a send grant."""
    require(replay['schema']=='rea.cli-oracle-replay/1' and replay['run_state']=='completed',
            'CLI preview requires a verified completed replay')
    value = replay['cases'].get(case_id)
    require(value is not None and value['binding']['holdout'] is False,
            'Holdout and unknown CLI cases cannot be projected')
    binding = value['binding']
    validate(case_id,SHA)
    validate(binding['target_sha256'],SHA)
    validate(binding['contract_sha256'],SHA)
    validate(value['receipt_sha256'],SHA)
    validate(binding['run_id'],{'type':'string','pattern':'[0-9a-f]{32}'})
    ref_type = {'type':'integer','minimum':1,'maximum':2**63-1}
    validate(value['receipt_ref'],ref_type)
    validate(value['evidence'],object_schema({phase:object_schema(dict(ref=ref_type,source_sha256=SHA))
                                             for phase in PHASES}))
    require(binding['target_sha256']==TARGET and binding['case_id']==case_id
            and binding['run_id']==replay['run_id'] and value['verdict'] in ('verified','refuted','unresolved'),
            'CLI preview identity differs')
    card = dict(schema='rea.cli-oracle-card-preview/1', mode='local-only', run_id=binding['run_id'],
                target_sha256=binding['target_sha256'], contract_sha256=binding['contract_sha256'],
                case_id=case_id, verdict=value['verdict'], receipt_ref=value['receipt_ref'],
                receipt_sha256=value['receipt_sha256'],
                sources=value['evidence'])
    require(type(byte_limit) is int and 0<byte_limit<=1024 and len(canonical(card).encode())<=byte_limit,
            'CLI proof preview exceeds byte budget')
    return card
