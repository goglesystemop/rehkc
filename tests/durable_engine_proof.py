"""Fail-closed proof extraction for real live probe logs; does not infer sufficiency."""
from collections import Counter


def recovery_proof(delivery):
    before=delivery.get('tasks_before',{})
    after=delivery.get('tasks_after',{})
    rows=delivery.get('resume_report',{}).get('evidence',[])
    byid={e['id']:e for e in rows}
    starts=[e for e in delivery.get('analysis_calls',[]) if e['event']=='analysis_started']
    run_id=delivery.get('run_id')
    continuity=bool(run_id and delivery.get('resume_report',{}).get('run_id')==run_id
        and all(e['identity'].get('run')==run_id and e['identity']['task'] in after for e in starts))
    counts=Counter(e['identity']['task'] for e in starts)
    completed=[task for task,value in before.items() if value['state']=='completed']
    kept=[task for task in completed if task in after and after[task]['state']=='completed'
          and after[task]['attempts']==before[task]['attempts'] and after[task]['receipt']==before[task]['receipt']]
    repeated=[task for task in completed if counts[task]>1]
    tools=[e for e in rows if e['kind']=='tool_result']
    engine_refs={engine:[e['id'] for e in tools if e['payload']['result'].get('engine')==engine] for engine in ('ida','ghidra')}
    prior_refs={ref for task in completed for ref in ((byid.get(before[task]['receipt']) or {}).get('payload',{}).get('evidence_refs',[]))}
    prior_native=prior_refs & set(engine_refs['ida']+engine_refs['ghidra'])
    # Require recorded structured citations AND actual parent links, not bracketed prose.
    cited=[]
    for row in rows:
        if row['kind']!='agent_decision':continue
        refs=set(row['payload']['decision']['evidence_refs']) & set(row['parents']) & prior_refs
        if refs:cited.append(dict(role=row['agent'],decision_ref=row['id'],prior_evidence_refs=sorted(refs),
                                  prior_native_refs=sorted(refs & prior_native)))
    actual=Counter(e['action']['operation'] for e in starts)
    uncertain=[task for task,value in before.items() if value['state']=='running'
               and value['spec']['operation']['effect'] not in ('read','compute')]
    guarded=[task for task in uncertain if task in after and after[task]['state'] in ('unknown','approval_required')
             and after[task]['attempts']==before[task]['attempts'] and counts[task]<=1 and after[task]['receipt'] is None]
    preserved=delivery.get('evidence_preserved') is True
    repeated_resume=delivery.get('repeated_resume')
    c_passed=bool(repeated_resume and repeated_resume['native_calls_added']==0
                  and repeated_resume['evidence_unchanged'] and repeated_resume['tasks_unchanged']
                  and repeated_resume['final_state']=='completed')
    return dict(completed_before=len(completed),retained_completed=len(kept),completed_task_ids=kept,
        repeated_completed_task_ids=repeated,engine_tool_result_refs=engine_refs,
        analysis_call_counts=dict(actual),decisions_citing_prior_evidence=cited,
        evidence_preserved=preserved,
        run_and_task_identity_continuity=continuity,
        uncertain_native_tasks=uncertain,guarded_native_tasks=guarded,
        B_passed=bool(delivery.get('scenario')=='B' and continuity and preserved and uncertain
            and len(guarded)==len(uncertain) and not repeated and len(kept)==len(completed)
            and delivery.get('final_state')=='approval_required' and delivery.get('killed_worker_exit')==-9),
        A_passed=bool(delivery.get('scenario')=='A' and continuity and preserved and len(kept)==len(completed) and not repeated
            and engine_refs['ida'] and engine_refs['ghidra'] and delivery.get('final_state')=='completed'
            and any(e['role']=='critic' and e['prior_native_refs'] for e in cited)),C_passed=c_passed,
        critic_assessment=delivery.get('resume_report',{}).get('critic_assessment'))
