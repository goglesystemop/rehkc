"""Read-only goal workflow view, separate from the fixture reference schema."""
import json
import re
import sqlite3
from pathlib import Path
from rea_operations import fingerprint
from rehkc_reference_state import _reader, _transient, _evidence

SCHEMA = 'rea.goal-static/1'


def read_state(path, *, with_report=True):
    try:
        with _reader(path) as db:
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if 'durable_runs' not in tables:
                if tables <= {'evidence'}:return None
                raise ValueError('Not a goal journal')
            rows = db.execute('SELECT * FROM durable_runs').fetchall()
            if not rows:return None
            roots=[r for r in rows if json.loads(r['document'])['configuration']['configuration'].get('workflow')==SCHEMA]
            if len(roots)!=1:raise ValueError('One goal root required')
            run=roots[0];doc=json.loads(run['document']);config=doc['configuration']
            workflow=config['configuration']
            if (workflow.get('workflow')!=SCHEMA or fingerprint(config)!=run['config']
                    or not re.fullmatch('[a-f0-9]{32}',run['id'])
                    or not re.fullmatch('[a-f0-9]{64}',run['target'])
                    or not Path(doc['path']).is_absolute()):
                raise ValueError('Invalid goal workflow identity')
            tasks={r['id']:{k:r[k] for k in ('state','attempts','receipt','error')}
                   for r in db.execute('SELECT * FROM durable_tasks WHERE run=?',(run['id'],))}
            evidence=[_evidence(db,run,r[0]) for r in db.execute('SELECT id FROM evidence WHERE run=? ORDER BY id',(run['id'],))]
            visible={r['id'] for r in evidence}
            if any(set(r['parents'])-visible for r in evidence):raise ValueError('Missing evidence parent')
            linked=[]
            for child in rows:
                if child['id']==run['id']:continue
                document=json.loads(child['document']);cc=document['configuration'];wc=cc['configuration']
                if (fingerprint(cc)!=child['config'] or child['target']!=run['target'] or document['path']!=doc['path']
                        or wc.get('parent_run')!=run['id'] or wc.get('workflow')!='rea.decision-routing/1'
                        or not re.fullmatch('[a-f0-9]{32}',child['id'])):raise ValueError('Unrelated model child')
                admitted=False
                for cp in db.execute("SELECT * FROM durable_checkpoints WHERE run=? AND key LIKE 'stage/assignment/%'",(run['id'],)):
                    value=json.loads(cp['payload'])
                    if fingerprint(value)!=cp['digest'] or value['config']!=run['config'] or value['run']!=run['id'] or value['key']!=cp['key'] or value['revision']!=cp['revision'] or value['target']!=run['target']:raise ValueError('Invalid child assignment')
                    result=value['state']['result']
                    if result.get('child_run')==child['id'] and result.get('accepted'):
                        identity=wc['model'];expected=result['identity']
                        if any(identity.get(k)!=expected[k] for k in ('provider','origin','model')):raise ValueError('Child model mismatch')
                        if cp['key']!='stage/assignment/'+wc['logical_decision']+'/'+result['profile']['id']:raise ValueError('Child decision mismatch')
                        admitted=True
                if not admitted:raise ValueError('Child has no parent assignment')
                ce=[_evidence(db,child,r[0]) for r in db.execute('SELECT id FROM evidence WHERE run=? ORDER BY id',(child['id'],))]
                ids={e['id'] for e in ce}
                if any(set(e['parents'])-ids for e in ce):raise ValueError('Missing child evidence parent')
                for e in ce:e['run_id']=child['id']
                evidence.extend(ce)
                linked.append(dict(run_id=child['id'],state=child['state'],model=wc['model'],decision=wc['logical_decision']))
                for t in db.execute('SELECT * FROM durable_tasks WHERE run=?',(child['id'],)):
                    tasks['child/'+child['id']+'/'+t['id']]={k:t[k] for k in ('state','attempts','receipt','error')}
            report=None
            row=db.execute('SELECT * FROM durable_checkpoints WHERE run=? AND key=?',(run['id'],'llm-final')).fetchone()
            if row:
                value=json.loads(row['payload'])
                expected=dict(run=run['id'],target=run['target'],config=run['config'],key='llm-final',revision=row['revision'])
                if fingerprint(value)!=row['digest'] or any(value.get(k)!=v for k,v in expected.items()):
                    raise ValueError('Goal checkpoint integrity mismatch')
                report=value['state']
                if report.get('run_id')!=run['id'] or report.get('target_sha256')!=run['target']:
                    raise ValueError('Foreign goal report')
                if not any(r['kind']=='llm_run_finished' and r['payload']==report for r in evidence):
                    raise ValueError('Goal report has no matching evidence')
            elif run['state']=='completed':raise ValueError('Completed goal has no checkpoint')
            return dict(run_id=run['id'],target_path=doc['path'],target_sha256=run['target'],
                        configuration=workflow,linked_runs=linked,consumed=json.loads(run['consumed']),state=run['state'],tasks=tasks,evidence=evidence,report=report)
    except FileNotFoundError:return None
    except sqlite3.Error as exc:
        if _transient(exc):return None
        raise ValueError('Invalid goal journal') from exc
    except (KeyError,TypeError,OSError) as exc:raise ValueError('Invalid goal metadata') from exc
