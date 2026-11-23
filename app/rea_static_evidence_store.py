"""Register an offline evidence operation and verify its existing durable journal."""
import json
from pathlib import Path

import rea_static_evidence as proof
from rea_cli_behavior import TARGET
from rea_completed_replay import (_JournalReader, _checked_checkpoints, _checked_evidence,
                                  _checked_tasks, _snapshot)
from rea_model_adapter import object_schema
from rea_operations import Authority, Invocation, Operation, OperationRegistry, canonical, fingerprint

OP = 'core.static_evidence'
TASK = 'static-evidence/verify-sort-elf'
CHECKPOINT = TASK + '/materialized'
CONFIG_KEY = 'static_evidence'


def _policy(sources):
    return dict(profile=proof.PROFILE, target_sha256=TARGET, model_transfer='blocked',
                sources={key: dict(sha256=value['sha256'], version=value['version'])
                         for key, value in sources.items()},
                card_limit=proof.CARD_LIMIT, projection_limit=proof.PROJECTION_LIMIT)


def registry_for(sources):
    # Freeze a JSON copy before constructing the registry and persistent run.
    sources = json.loads(canonical(sources))
    proof.derive(sources)
    policy = _policy(sources)

    def discover(master, invocation):
        proof.require(master.digest == TARGET and invocation.machine == 'local',
                      'Static evidence operation target differs')
        return dict(ready=True, target_sha256=master.digest)

    def handler(ctx, _parameters):
        coordinator = ctx.master.coordinator
        run = coordinator.journal.run(coordinator.run_id)
        proof.require(run['document']['configuration']['configuration'] == {CONFIG_KEY: policy}
                      and run['budgets']['model_calls'] == run['budgets']['tokens'] == 0,
                      'Static evidence requires its offline-only authority and configuration')
        facts, _ = proof.derive(sources)

        def publish():
            refs = {kind: ctx.publish('static_source', sources[kind]) for kind in sorted(sources)}
            facts_refs = [ctx.publish('static_fact', fact, [refs[key] for key in fact['sources']])
                          for fact in facts]
            return dict(schema=proof.PROFILE, source_refs=refs, fact_refs=facts_refs,
                        facts_sha256=fingerprint(facts))

        # The transaction contains local evidence and its identity only. Decoding happened outside it.
        return coordinator.once(CHECKPOINT, publish)

    identity = fingerprint({path.name: proof.sha(path.read_bytes())
                            for path in (Path(__file__), Path(proof.__file__))})
    registry = OperationRegistry()
    registry.register(Operation(OP, '1', object_schema({}), handler, effect='compute', max_attempts=1,
                                discover=discover, implementation=identity))
    authority = Authority('offline-static-evidence', {'local': dict(operations=[OP], privileges=['user'])})
    return registry, authority, {CONFIG_KEY: policy}


def invocation():
    return Invocation(OP, {}, idempotency_key=TASK)


def admit_claim(assertion, *, run_id, target_sha256, evidence):
    """Check an exact typed assertion against a trusted, admitted journal observation."""
    proof.require(evidence['run'] == run_id and evidence['target'] == target_sha256 == TARGET
                  and evidence['kind'] == 'static_fact' and assertion == evidence['payload'],
                  'Static assertion differs from the admitted typed evidence or provenance')


def check_materialized(result, evidence, configuration, run_id):
    """Re-derive every fact from saved bytes before trusting stored claims or cards."""
    refs = result['source_refs']
    proof.require(result['schema'] == proof.PROFILE and set(refs) == set(proof.SOURCE_LIMITS),
                  'Static source provenance is incomplete')
    source_rows = {key: evidence[ref] for key, ref in refs.items() if ref in evidence}
    proof.require(set(source_rows) == set(refs) and all(row['kind'] == 'static_source'
                  and row['agent'] == TASK and row['parents'] == [] and row['run'] == run_id
                  and row['target'] == TARGET for row in source_rows.values()), 'Static source provenance differs')
    sources = {key: row['payload'] for key, row in source_rows.items()}
    policy = configuration['configuration'][CONFIG_KEY]
    proof.require(policy == _policy(sources), 'Immutable static source configuration differs')
    facts, _ = proof.derive(sources)
    ids = result['fact_refs']
    proof.require(len(ids) == len(facts) and len(set(ids)) == len(ids)
                  and len(set(refs.values())) == len(refs) and result['facts_sha256'] == fingerprint(facts),
                  'Static fact set is incomplete or changed')
    rows = []
    for key, fact in zip(ids, facts):
        proof.require(key in evidence, 'Missing typed static evidence')
        row = evidence[key]
        admit_claim(fact, run_id=run_id, target_sha256=TARGET, evidence=row)
        proof.require(row['agent'] == TASK and row['parents'] == [refs[key] for key in fact['sources']],
                      'Static fact parent provenance differs')
        rows.append(row)
    return proof._project(sources, source_rows, rows)


def replay(path, run_id, *, configuration, database_sha256):
    proof.require(isinstance(database_sha256, str) and len(database_sha256) == 64,
                  'Static replay requires a trusted SQLite SHA256')
    with _snapshot(path, database_sha256) as (db, digest):
        proof.require(db.execute('PRAGMA integrity_check').fetchone() == ('ok',), 'SQLite integrity differs')
        reader = _JournalReader(db)
        run = reader.run(run_id)
        proof.require(run['state'] == 'completed' and run['target'] == TARGET and run['owner'] is None
                      and run['heartbeat'] is None and run['config'] == fingerprint(configuration)
                      and run['document']['configuration'] == configuration
                      and run['consumed']['model_calls'] == run['consumed']['tokens'] == 0
                      and run['consumed']['attempts'] == 1, 'Static replay run is not sealed')
        evidence = _checked_evidence(reader, run)
        tasks = _checked_tasks(reader, run, evidence)
        checkpoints = _checked_checkpoints(db, run)
        proof.require(set(tasks) == {TASK} and set(checkpoints) == {CHECKPOINT},
                      'Static task or checkpoint identity differs')
        task = tasks[TASK]
        receipt = evidence[task['receipt']]
        result = checkpoints[CHECKPOINT]['result']
        ordered_sources = [result['source_refs'][kind] for kind in sorted(result['source_refs'])]
        proof.require(task['attempts'] == 1 and task['spec']['invocation'] == invocation().document()
                      and task['spec']['operation'] == configuration['registry'][OP]
                      and receipt['payload']['result'] == result
                      and receipt['parents'] == ordered_sources + result['fact_refs']
                      and set(evidence) == set(receipt['parents']) | {receipt['id']},
                      'Static operation receipt or coverage differs')
        projection = check_materialized(result, evidence, configuration, run_id)
        events = db.execute('SELECT * FROM durable_events WHERE run=? ORDER BY seq', (run_id,)).fetchall()
        proof.require(events and events[-1][3] == 'released'
                      and json.loads(events[-1][4])['fence'] == run['fence'], 'Missing static fence release')
        return dict(schema='rea.static-evidence-replay/1', run_id=run_id, database_sha256=digest,
                    journal_sha256=fingerprint(events), config_sha256=run['config'],
                    evidence_count=len(evidence), receipt_ref=receipt['id'], usage=run['consumed'],
                    projection=projection)
