"""Inspect or pause opt-in durable jobs. No machine/VM operation is executed here."""
import argparse
import json
from pathlib import Path
from rea_orchestrator import EvidenceStore
from rea_task_store import TaskStore


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--state',type=Path,required=True)
    p.add_argument('--run',help='Omit with status to list the latest 20 durable jobs')
    sub=p.add_subparsers(dest='command',required=True)
    sub.add_parser('status');sub.add_parser('pause')
    approve=sub.add_parser('approve');approve.add_argument('--task',required=True)
    approve.add_argument('--digest',required=True);approve.add_argument('--reason',required=True)
    budget=sub.add_parser('extend-budget');budget.add_argument('--reason',required=True)
    budget.add_argument('--add',type=json.loads,required=True,help='JSON integer increments; does not reset consumption')
    a=p.parse_args(argv)
    if not a.state.is_file():raise ValueError('Existing private state database required')
    store=EvidenceStore(a.state)
    try:
        journal=TaskStore(store)
        if a.run is None:
            if a.command!='status':raise ValueError('--run required for an operator action')
            rows=store.db.execute('SELECT id,state,target,created FROM durable_runs ORDER BY created DESC LIMIT 20').fetchall()
            print(json.dumps([dict(run_id=r[0],state=r[1],target_sha256=r[2],created_utc_epoch=r[3]) for r in rows],indent=2))
            return
        run=journal.run(a.run)
        if a.command=='pause':
            if run['state']=='completed':raise ValueError('Completed run cannot be paused')
            journal.set_state(a.run,'paused','Explicit operator pause')
        elif a.command=='approve':
            task=journal.tasks(a.run)[a.task]
            if task['digest'] != a.digest:raise ValueError('Approval digest does not match concrete task')
            if task['attempts'] or task['state'] != 'approval_required':
                raise ValueError('Approval cannot resolve an uncertain attempt; independent reconciliation required')
            journal.approve(a.run,a.task,a.reason)
        elif a.command=='extend-budget':journal.extend_budget(a.run,a.add,a.reason)
        run=journal.run(a.run)
        print(json.dumps(dict(run_id=a.run,state=run['state'],target_sha256=run['target'],
            budgets=run['budgets'],reserved=run['consumed'],deadline_utc_epoch=run['deadline'],
            owner=run['owner'],fence=run['fence'],tasks=journal.tasks(a.run)),ensure_ascii=False,indent=2))
    finally:store.close()


if __name__=='__main__':main()
