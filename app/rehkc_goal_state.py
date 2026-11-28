"""Read-only goal workflow view, separate from the fixture reference schema.

Validates every durable task specification, checkpoint digest, evidence hash/lineage,
and run state fail-closed. Provides pure read-only role monitoring and blocked-reason
guidance without fabricating any metrics or mutating SQLite.
"""
import copy
import json
import re
import sqlite3
from pathlib import Path
from rea_operations import fingerprint
from rehkc_reference_state import _reader, _transient, _evidence, TASK_STATES, RUN_STATES

SCHEMA = 'rea.goal-static/1'
ACTIVE_MONITOR_ROLES = ('planner', 'analyst', 'analyst-review', 'critic')

ROLE_STATE_LABELS = {
    'queued': 'Sırada',
    'running': 'Çalışıyor',
    'completed': 'Tamamlandı',
    'failed': 'Hata',
    'paused': 'Durakladı',
    'waiting-operator': 'Operatör bekleniyor',
    'cancelled': 'İptal edildi',
}


def _validate_checkpoint_row(row, run):
    value = json.loads(row['payload'])
    if not isinstance(value, dict):
        raise ValueError('Malformed goal checkpoint payload')
    expected = dict(
        run=run['id'],
        target=run['target'],
        config=run['config'],
        key=row['key'],
        revision=row['revision'],
    )
    if fingerprint(value) != row['digest'] or any(value.get(k) != v for k, v in expected.items()):
        raise ValueError('Goal checkpoint integrity mismatch: ' + str(row['key']))
    return value


def read_state(path, *, with_report=True):
    try:
        with _reader(path) as db:
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if 'durable_runs' not in tables:
                if tables <= {'evidence'}:
                    return None
                raise ValueError('Not a goal journal')
            rows = db.execute('SELECT * FROM durable_runs').fetchall()
            if not rows:
                return None
            roots = [r for r in rows if json.loads(r['document'])['configuration']['configuration'].get('workflow') == SCHEMA]
            if len(roots) != 1:
                raise ValueError('One goal root required')
            run = roots[0]
            doc = json.loads(run['document'])
            config = doc['configuration']
            workflow = config['configuration']
            if (workflow.get('workflow') != SCHEMA or fingerprint(config) != run['config']
                    or run['state'] not in RUN_STATES
                    or not re.fullmatch('[a-f0-9]{32}', run['id'])
                    or not re.fullmatch('[a-f0-9]{64}', run['target'])
                    or not Path(doc['path']).is_absolute()):
                raise ValueError('Invalid goal workflow identity')
            tasks = {}
            for r in db.execute('SELECT * FROM durable_tasks WHERE run=? ORDER BY rowid', (run['id'],)):
                spec_obj = json.loads(r['spec'])
                if fingerprint(spec_obj) != r['digest'] or r['state'] not in TASK_STATES:
                    raise ValueError('Corrupted durable task record: ' + str(r['id']))
                tasks[r['id']] = {k: r[k] for k in ('state', 'attempts', 'receipt', 'error')}
            evidence = [_evidence(db, run, r[0]) for r in db.execute('SELECT id FROM evidence WHERE run=? ORDER BY id', (run['id'],))]
            visible = {r['id'] for r in evidence}
            if any(set(r['parents']) - visible for r in evidence):
                raise ValueError('Missing evidence parent')
            # Validate ALL durable checkpoints for this root run fail-closed.
            latest_checkpoints = {}
            for cp_row in db.execute(
                'SELECT key, revision, payload, digest FROM durable_checkpoints WHERE run=? ORDER BY key, revision',
                (run['id'],),
            ):
                cp_val = _validate_checkpoint_row(cp_row, run)
                latest_checkpoints[cp_row['key']] = cp_val
            linked = []
            for child in rows:
                if child['id'] == run['id']:
                    continue
                document = json.loads(child['document'])
                cc = document['configuration']
                wc = cc['configuration']
                if (fingerprint(cc) != child['config'] or child['target'] != run['target'] or document['path'] != doc['path']
                        or wc.get('parent_run') != run['id'] or wc.get('workflow') != 'rea.decision-routing/1'
                        or not re.fullmatch('[a-f0-9]{32}', child['id'])):
                    raise ValueError('Unrelated model child')
                admitted = False
                for cp_key, value in latest_checkpoints.items():
                    if not cp_key.startswith('stage/assignment/'):
                        continue
                    result = value['state']['result']
                    if result.get('child_run') == child['id'] and result.get('accepted'):
                        identity = wc['model']
                        expected = result['identity']
                        if any(identity.get(k) != expected[k] for k in ('provider', 'origin', 'model')):
                            raise ValueError('Child model mismatch')
                        if cp_key != 'stage/assignment/' + wc['logical_decision'] + '/' + result['profile']['id']:
                            raise ValueError('Child decision mismatch')
                        admitted = True
                if not admitted:
                    raise ValueError('Child has no parent assignment')
                ce = [_evidence(db, child, r[0]) for r in db.execute('SELECT id FROM evidence WHERE run=? ORDER BY id', (child['id'],))]
                ids = {e['id'] for e in ce}
                if any(set(e['parents']) - ids for e in ce):
                    raise ValueError('Missing child evidence parent')
                for e in ce:
                    e['run_id'] = child['id']
                evidence.extend(ce)
                linked.append(dict(run_id=child['id'], state=child['state'], model=wc['model'], decision=wc['logical_decision']))
                for t in db.execute('SELECT * FROM durable_tasks WHERE run=?', (child['id'],)):
                    spec_obj = json.loads(t['spec'])
                    if fingerprint(spec_obj) != t['digest'] or t['state'] not in TASK_STATES:
                        raise ValueError('Corrupted child durable task record')
                    tasks['child/' + child['id'] + '/' + t['id']] = {k: t[k] for k in ('state', 'attempts', 'receipt', 'error')}
            report = None
            ida_only = workflow.get('mode') == 'lab-ida-static'
            final_key = 'lab-ida-final' if ida_only else 'llm-final'
            final_cp = latest_checkpoints.get(final_key)
            if final_cp is not None:
                report = final_cp['state']['result'] if ida_only else final_cp['state']
                if report.get('run_id') != run['id'] or report.get('target_sha256') != run['target']:
                    raise ValueError('Foreign goal report')
                finished = 'lab_ida_finished' if ida_only else 'llm_run_finished'
                if not any(r['kind'] == finished and r['payload'] == report for r in evidence):
                    raise ValueError('Goal report has no matching evidence')
            elif run['state'] == 'completed':
                raise ValueError('Completed goal has no checkpoint')
            overrides_cp = latest_checkpoints.get('role-overrides')
            role_overrides = (overrides_cp.get('state') or {}).get('result') if isinstance(overrides_cp, dict) else {}
            if not isinstance(role_overrides, dict):
                raise ValueError('Malformed role-overrides checkpoint')
            eng_override_cp = latest_checkpoints.get('engineer-model-override')
            engineer_override = (eng_override_cp.get('state') or {}).get('result') if isinstance(eng_override_cp, dict) else None
            if engineer_override is not None and not isinstance(engineer_override, dict):
                raise ValueError('Malformed engineer-model-override checkpoint')
            cancel_cp = latest_checkpoints.get('operator-cancelled')
            cancellation = (cancel_cp.get('state') or {}).get('result') if isinstance(cancel_cp, dict) else None
            if run['state'] == 'cancelled' and cancellation is not None:
                if cancellation.get('run_id') != run['id'] or cancellation.get('target_sha256') != run['target']:
                    raise ValueError('Foreign cancellation checkpoint')
            pause_cp = latest_checkpoints.get('operator-pause-request')
            pause_request = (pause_cp.get('state') or {}).get('result') if isinstance(pause_cp, dict) else None
            if pause_request is not None:
                if (not isinstance(pause_request, dict)
                        or pause_request.get('run_id') != run['id']
                        or pause_request.get('target_sha256') != run['target']):
                    raise ValueError('Foreign pause-request checkpoint')
            native_admissions = []
            for cp_key, cp_val in latest_checkpoints.items():
                if not cp_key.startswith('native-dispatch-admission/'):
                    continue
                res = (cp_val.get('state') or {}).get('result') if isinstance(cp_val, dict) else None
                if isinstance(res, dict):
                    native_admissions.append(res)
            native_admissions.sort(key=lambda item: item.get('ordinal', 0))
            return dict(
                run_id=run['id'],
                target_path=doc['path'],
                target_sha256=run['target'],
                configuration=workflow,
                linked_runs=linked,
                budgets=json.loads(run['budgets']),
                consumed=json.loads(run['consumed']),
                state=run['state'],
                tasks=tasks,
                evidence=evidence,
                report=report,
                role_overrides=role_overrides,
                engineer_override=engineer_override,
                cancellation=cancellation,
                pause_request=pause_request,
                native_dispatch_admissions=native_admissions,
            )
    except FileNotFoundError:
        return None
    except sqlite3.Error as exc:
        if _transient(exc):
            return None
        raise ValueError('Invalid goal journal') from exc
    except (KeyError, TypeError, OSError, json.JSONDecodeError) as exc:
        raise ValueError('Invalid goal metadata') from exc


def read_events(path, run_id, *, limit=50):
    """Read recent durable_events rows read-only for operator audit inspection."""
    try:
        with _reader(path) as db:
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if 'durable_events' not in tables:
                return []
            rows = db.execute(
                'SELECT seq, task, event, payload, utc FROM durable_events WHERE run=? ORDER BY seq DESC LIMIT ?',
                (run_id, int(limit)),
            ).fetchall()
            out = []
            for r in reversed(rows):
                out.append(dict(
                    seq=r['seq'],
                    task=r['task'],
                    event=r['event'],
                    payload=json.loads(r['payload']),
                    utc=r['utc'],
                ))
            return out
    except (FileNotFoundError, sqlite3.Error, ValueError, OSError):
        return []


def _quantization_label(profile):
    if not isinstance(profile, dict):
        return '—'
    snap = profile.get('capability_snapshot') or {}
    q = snap.get('quantization')
    if isinstance(q, dict) and q.get('name'):
        bpw = q.get('bits_per_weight')
        return f"{q['name']} ({bpw} bpw)" if bpw is not None else str(q['name'])
    if profile.get('provider') in ('chatgpt', 'gemini', 'antigravity'):
        return 'bulut (bildirilmez)'
    return '—'


def format_compact_bytes(value):
    if type(value) is not int or value < 0:
        return None
    if value >= 1024 * 1024:
        return f'{value / (1024 * 1024):.1f}MB'
    if value >= 1024:
        return f'{value / 1024:.1f}KB'
    return f'{value}B'


def format_compact_tokens(value):
    if type(value) is not int or value < 0:
        return None
    if value >= 1000:
        return f'{value / 1000:.1f}k'
    return str(value)


def summarize_native_dispatch_budget(state):
    """Report actual pinned read-only static native dispatch usage strictly from SQLite state."""
    if not isinstance(state, dict):
        return dict(
            limit=None, used=0, remaining=None, exhausted=False,
            lab_unconstrained=False, operations=[], summary_text='Native araç bütçesi: görev başlatılmadı',
        )
    cfg = state.get('configuration') or {}
    rp = cfg.get('role_policy') or {}
    has_lab_full = (
        isinstance(rp, dict)
        and isinstance(rp.get('authority'), dict)
        and rp['authority'].get('full_intervention') is True
        and isinstance(cfg.get('lab_selection'), dict)
    )
    raw_limit = cfg.get('native_dispatch_limit')
    limit = raw_limit if (type(raw_limit) is int and raw_limit >= 0 and not has_lab_full) else None
    admissions = state.get('native_dispatch_admissions')
    operations = []
    if isinstance(admissions, list) and admissions:
        for item in admissions:
            act = item.get('action') or {}
            operations.append(dict(
                ordinal=item.get('ordinal'),
                operation=act.get('operation', '?'),
                procedure=act.get('procedure', ''),
            ))
        used = len(operations)
    else:
        # Read-only fallback for synthetic unit-test states without checkpoint list
        seen = []
        for ev in state.get('evidence') or ():
            if ev.get('kind') in ('tool_result', 'tool_failure'):
                act = (ev.get('payload') or {}).get('action') or {}
                op = act.get('operation')
                if op and op not in ('headers', 'strings'):
                    seen.append(dict(ordinal=len(seen) + 1, operation=op, procedure=act.get('procedure', '')))
        operations = seen
        used = len(operations)
    if has_lab_full:
        ops_txt = ', '.join(
            f"{o['operation']}({o['procedure']})" if o['procedure'] else o['operation']
            for o in operations
        )
        return dict(
            limit=None, used=used, remaining=None, exhausted=False,
            lab_unconstrained=True, operations=operations,
            summary_text=f"LAB geniş aktif (yerel 2-dispatch sınırı yok · kullanılan: {used}" + (f': {ops_txt}' if ops_txt else '') + ')',
        )
    if limit is None:
        return dict(
            limit=None, used=used, remaining=None, exhausted=False,
            lab_unconstrained=False, operations=operations,
            summary_text=f'Native statik araç kullanımı: {used} (sabit sınır yok)',
        )
    remaining = max(0, limit - used)
    exhausted = remaining == 0
    ops_txt = ', '.join(
        f"{o['operation']}({o['procedure']})" if o['procedure'] else o['operation']
        for o in operations
    )
    status_tag = ' · TÜKENDİ' if exhausted else f' · kalan: {remaining}'
    detail = f' [{ops_txt}]' if ops_txt else ''
    return dict(
        limit=limit,
        used=used,
        remaining=remaining,
        exhausted=exhausted,
        lab_unconstrained=False,
        operations=operations,
        summary_text=f'Native statik araç bütçesi: {used}/{limit} kullanıldı ({status_tag.lstrip(" · ")}){detail}',
    )


def summarize_role_monitor(state):
    """Build live 4-role monitoring rows strictly from verified SQLite state (no fabricated metrics)."""
    if not isinstance(state, dict):
        return []
    cfg = state.get('configuration') or {}
    role_policy = cfg.get('role_policy') or {}
    overrides = state.get('role_overrides') or {}
    tasks = state.get('tasks') or {}
    evidence = state.get('evidence') or []
    run_state = state.get('state') or 'waiting'
    report = state.get('report') or {}
    model_cfg = cfg.get('model') or {}
    primary_model = model_cfg.get('primary', model_cfg) if isinstance(model_cfg, dict) else {}

    # Index evidence by role/id for causal lookup.
    requests_by_role = {r: [] for r in ACTIVE_MONITOR_ROLES}
    decisions_by_role = {r: [] for r in ACTIVE_MONITOR_ROLES}
    failures_by_role = {r: [] for r in ACTIVE_MONITOR_ROLES}
    reassignments_by_role = {r: [] for r in ACTIVE_MONITOR_ROLES}
    fallbacks_by_role = {r: [] for r in ACTIVE_MONITOR_ROLES}
    tools_by_decision = {}
    skipped_by_decision = {}
    claim_verdicts_by_decision = {}
    narrative_audits_by_decision = {}

    for ev in evidence:
        kind = ev.get('kind')
        payload = ev.get('payload') or {}
        if kind == 'model_request':
            role = payload.get('role')
            if role in requests_by_role:
                requests_by_role[role].append(ev)
        elif kind == 'agent_decision':
            role = payload.get('role') or ev.get('agent')
            if role in decisions_by_role:
                decisions_by_role[role].append(ev)
        elif kind == 'model_failure':
            role = payload.get('role')
            if role in failures_by_role:
                failures_by_role[role].append(ev)
        elif kind == 'role_model_reassignment':
            role = payload.get('role')
            if role in reassignments_by_role:
                reassignments_by_role[role].append(ev)
        elif kind in ('role_explicit_fallback', 'role_fallback_exhausted', 'role_fallback_blocked'):
            role = payload.get('role')
            if role in fallbacks_by_role:
                fallbacks_by_role[role].append(ev)
        elif kind in ('tool_result', 'tool_failure'):
            action = payload.get('action') or {}
            op_name = action.get('operation')
            proc_name = action.get('procedure') or ''
            if op_name:
                for p_id in ev.get('parents') or ():
                    tools_by_decision.setdefault(p_id, []).append(
                        (op_name, 'ok' if kind == 'tool_result' else 'failed', ev['id'], proc_name)
                    )
        elif kind == 'action_skipped':
            action = payload.get('action') or {}
            op_name = action.get('operation')
            proc_name = action.get('procedure') or ''
            reason_txt = payload.get('reason') or ''
            if op_name:
                for p_id in ev.get('parents') or ():
                    skipped_by_decision.setdefault(p_id, []).append((op_name, proc_name, reason_txt, ev['id']))
        elif kind == 'claim_verdict':
            src = payload.get('source_decision')
            if src is not None:
                claim_verdicts_by_decision.setdefault(src, []).append(payload.get('status', 'unknown'))
        elif kind == 'narrative_audit':
            src = payload.get('target_source')
            if src is not None:
                narrative_audits_by_decision.setdefault(src, []).append(payload.get('status', 'unknown'))

    blocked_tool_tasks = [
        (tid, tdata)
        for tid, tdata in tasks.items()
        if '/analysis-tool-' in tid and tdata.get('state') in ('approval_required', 'unknown', 'failed')
    ]

    rows = []
    for role in ACTIVE_MONITOR_ROLES:
        # Resolve active model assignment (respecting latest role-overrides if present).
        reassigned = False
        profile = None
        if isinstance(overrides.get(role), dict) and isinstance(overrides[role].get('profile'), dict):
            profile = overrides[role]['profile']
            reassigned = True
        elif isinstance(role_policy.get('roles'), dict) and role in role_policy['roles']:
            pid = role_policy['roles'][role].get('profile')
            profile = (role_policy.get('profiles') or {}).get(pid)
        if isinstance(profile, dict):
            provider = str(profile.get('provider') or '—')
            model_name = str(profile.get('model') or '—')
            context_val = profile.get('context')
            quant_val = _quantization_label(profile)
        else:
            provider = str(primary_model.get('provider') or '—')
            model_name = str(primary_model.get('model') or '—')
            context_val = primary_model.get('input_context_budget')
            quant_val = '—'

        # Matching tasks for this role.
        role_task_items = []
        for tid, tdata in tasks.items():
            if tid == role or tid.startswith(f'decision/{role}/') or tid.endswith('/' + role):
                role_task_items.append((tid, tdata))
        task_states = [t['state'] for _, t in role_task_items]
        receipt_refs = [t['receipt'] for _, t in role_task_items if t.get('receipt') is not None]
        task_errors = [t['error'] for _, t in role_task_items if t.get('error')]

        reqs = requests_by_role[role]
        decs = decisions_by_role[role]
        fails = failures_by_role[role]

        # Derive honest live role state strictly from task/run/evidence state.
        blocked_reason = ''
        if run_state == 'cancelled':
            role_state = 'completed' if (task_states and all(s == 'completed' for s in task_states) and decs) else 'cancelled'
            if role_state == 'cancelled':
                blocked_reason = 'Operatör tarafından iptal edildi'
        elif any(s == 'running' for s in task_states):
            role_state = 'running'
        elif any(s in ('approval_required', 'unknown') for s in task_states):
            role_state = 'waiting-operator'
            blocked_reason = str(task_errors[-1])[:200] if task_errors else 'Operatör uzlaştırma veya yeniden atama bekleniyor'
        elif any(s == 'failed' for s in task_states):
            role_state = 'failed'
            blocked_reason = str(task_errors[-1])[:200] if task_errors else 'Rol görevi başarısız'
        elif task_states and all(s == 'completed' for s in task_states):
            if role == 'analyst' and blocked_tool_tasks and run_state in ('approval_required', 'unknown', 'failed'):
                b_tid, b_task = blocked_tool_tasks[-1]
                role_state = 'failed' if b_task.get('state') == 'failed' else 'waiting-operator'
                blocked_reason = f"{b_tid}: {str(b_task.get('error') or 'Araç adımı engellendi')[:180]}"
            elif decs:
                role_state = 'completed'
            elif fails:
                role_state = 'failed'
                blocked_reason = str((fails[-1].get('payload') or {}).get('reason') or 'Model kararı reddedildi')[:200]
            else:
                role_state = 'completed'
        elif run_state == 'paused':
            role_state = 'paused'
            blocked_reason = 'Görev duraklatıldı; aynı görevden devam edilebilir'
        elif run_state == 'approval_required':
            role_state = 'waiting-operator'
            blocked_reason = 'Operatör müdahalesi bekleniyor'
        elif run_state == 'failed' and fails and not decs:
            role_state = 'failed'
            blocked_reason = str((fails[-1].get('payload') or {}).get('reason') or 'Hata')[:200]
        else:
            role_state = 'queued'

        # Bounded input/schema/token/time usage strictly from SQLite records (never fabricated).
        last_req = (reqs[-1].get('payload') or {}) if reqs else {}
        input_bytes = last_req.get('input_bytes') if isinstance(last_req.get('input_bytes'), int) else None
        schema_bytes = last_req.get('schema_bytes') if isinstance(last_req.get('schema_bytes'), int) else None

        last_dec_ev = decs[-1] if decs else None
        last_dec_payload = (last_dec_ev.get('payload') or {}) if last_dec_ev else {}
        usage = last_dec_payload.get('usage') if isinstance(last_dec_payload.get('usage'), dict) and last_dec_payload.get('usage') else None
        elapsed = last_dec_payload.get('elapsed') if isinstance(last_dec_payload.get('elapsed'), (int, float)) else None
        last_model_actual = last_dec_payload.get('model') if last_dec_ev else None
        last_transport = (last_dec_payload.get('transport') or {}) if last_dec_ev else {}
        last_provider_actual = last_transport.get('provider') if last_dec_ev else None
        last_prov_meta = (last_dec_payload.get('provenance') or {}) if last_dec_ev else {}
        actual_model_verified = (
            last_prov_meta.get('actual_model_verified')
            if 'actual_model_verified' in last_prov_meta
            else last_transport.get('actual_model_verified')
        )
        attested_model = last_prov_meta.get('attested_model', last_prov_meta.get('actual_model'))

        # Tools triggered/proposed by this role (distinguish executed receipts from unexecuted proposals).
        role_tools = []
        executed_tools = []
        proposed_tools = []
        tool_receipt_refs = []
        for dec_ev in decs:
            executed = (tools_by_decision.get(dec_ev['id']) or ()) if role in ('analyst', 'planner') else ()
            for op_name, status, tid_ev, proc_name in executed:
                tag = op_name if status == 'ok' else f'{op_name}(hata)'
                if tag not in role_tools:
                    role_tools.append(tag)
                if tid_ev not in tool_receipt_refs:
                    tool_receipt_refs.append(tid_ev)
                executed_tools.append(dict(
                    operation=op_name, procedure=proc_name, status=status,
                    evidence_ref=tid_ev, decision_ref=dec_ev['id'],
                ))
            if not executed:
                skipped_items = skipped_by_decision.get(dec_ev['id']) or ()
                skipped_ops = {x[0] for x in skipped_items}
                skipped_reasons = {x[0]: x[2] for x in skipped_items}
                for act in ((dec_ev.get('payload') or {}).get('decision') or {}).get('actions') or ():
                    op_name = act.get('operation') if isinstance(act, dict) else None
                    proc_name = (act.get('procedure') or '') if isinstance(act, dict) else ''
                    if not op_name or op_name in role_tools:
                        continue
                    if role == 'planner':
                        kind_lbl = 'plan'
                        tag = f'{op_name}(plan)'
                    elif role == 'analyst':
                        if op_name in skipped_ops:
                            kind_lbl = 'atlandı'
                            tag = f'{op_name}(atlandı)'
                        elif blocked_tool_tasks:
                            kind_lbl = 'engelli'
                            tag = f'{op_name}(engelli)'
                        else:
                            kind_lbl = 'öneri'
                            tag = f'{op_name}(öneri)'
                    else:
                        kind_lbl = 'öneri'
                        tag = f'{op_name}(öneri)'
                    if tag not in role_tools:
                        role_tools.append(tag)
                    proposed_tools.append(dict(
                        operation=op_name, procedure=proc_name, kind=kind_lbl,
                        decision_ref=dec_ev['id'], reason=skipped_reasons.get(op_name, ''),
                    ))

        # Compact readable tools string + full untruncated tooltip.
        if not role_tools:
            tools_compact = '—'
            tools_tooltip = 'Bu rol henüz araç çalıştırmadı veya önermedi.'
        else:
            if len(role_tools) <= 2:
                tools_compact = ', '.join(role_tools)
            else:
                tools_compact = ', '.join(role_tools[:2]) + f' (+{len(role_tools) - 2})'
            tip_lines = []
            if executed_tools:
                tip_lines.append('Çalıştırılan araçlar (SQLite makbuzlu):')
                for t in executed_tools:
                    proc_bit = f"({t['procedure']})" if t['procedure'] else ''
                    st_bit = 'BAŞARILI' if t['status'] == 'ok' else 'HATA'
                    tip_lines.append(f"  • {t['operation']}{proc_bit} [{st_bit} · kanıt #{t['evidence_ref']} · karar #{t['decision_ref']}]")
            if proposed_tools:
                tip_lines.append('Çalıştırılmayan plan/öneri/atlanan/engelli işlemler:')
                for t in proposed_tools:
                    proc_bit = f"({t['procedure']})" if t['procedure'] else ''
                    rsn_bit = f" · neden={t['reason']}" if t['reason'] else ''
                    tip_lines.append(f"  • {t['operation']}{proc_bit} [{t['kind']} · karar #{t['decision_ref']}{rsn_bit}]")
            tools_tooltip = '\n'.join(tip_lines) if tip_lines else tools_compact

        # Compact metrics + exact untruncated metrics tooltip (never fabricated).
        compact_bits = []
        exact_lines = []
        if input_bytes is not None:
            compact_bits.append(f"in={format_compact_bytes(input_bytes)}")
            exact_lines.append(f"Girdi: {input_bytes} B ({format_compact_bytes(input_bytes)})")
        if schema_bytes is not None:
            exact_lines.append(f"Şema: {schema_bytes} B ({format_compact_bytes(schema_bytes)})")
        if isinstance(usage, dict) and usage:
            pt = usage.get('prompt_tokens', usage.get('input_tokens'))
            ct = usage.get('completion_tokens', usage.get('output_tokens'))
            tt = usage.get('total_tokens')
            if tt is None and isinstance(pt, int) and isinstance(ct, int):
                tt = pt + ct
            r_tok = None
            comp_det = usage.get('completion_tokens_details')
            if isinstance(comp_det, dict) and isinstance(comp_det.get('reasoning_tokens'), int):
                r_tok = comp_det['reasoning_tokens']
            if isinstance(tt, int):
                compact_bits.append(f"tok={format_compact_tokens(tt)}")
            elif isinstance(pt, int) or isinstance(ct, int):
                tok_s = '/'.join(format_compact_tokens(x) for x in (pt, ct) if isinstance(x, int))
                if tok_s:
                    compact_bits.append(f"tok={tok_s}")
            exact_lines.append(
                f"Token (son çağrı): prompt={pt if pt is not None else '—'} · "
                f"completion={ct if ct is not None else '—'} · total={tt if tt is not None else '—'}"
                + (f" · reasoning={r_tok}" if r_tok is not None else '')
            )
        if elapsed is not None:
            compact_bits.append(f"{elapsed:.1f}s" if isinstance(elapsed, float) else f"{elapsed}s")
            exact_lines.append(f"Son çağrı süresi: {elapsed}s")
        if len(decs) > 1:
            compact_bits.append(f"{len(decs)} çağrı")
            total_el = sum(
                (d.get('payload') or {}).get('elapsed', 0.0)
                for d in decs
                if isinstance((d.get('payload') or {}).get('elapsed'), (int, float))
            )
            exact_lines.append(f"Toplam karar çağrısı: {len(decs)} (toplam süre: {total_el:.2f}s)")
        compact_metrics = ' · '.join(compact_bits) if compact_bits else '—'
        metrics_tooltip = '\n'.join(exact_lines) if exact_lines else 'Henüz kayıtlı SQLite ölçümü yok.'

        # Missing requirements & rationale from latest decision (honestly labeled as model report).
        last_dec_body = (last_dec_payload.get('decision') or {}) if last_dec_ev is not None else {}
        missing_reqs = list(last_dec_body.get('missing_requirements') or ())
        rationale_excerpt = str(last_dec_body.get('rationale') or '')

        # Validation & receipt status (preserve full validation_status + add compact display & detailed tooltip).
        val_bits = []
        compact_val_bits = []
        decision_refs = [e['id'] for e in decs]
        if decision_refs:
            ref_str = 'karar #' + ',#'.join(str(x) for x in decision_refs[-3:])
            val_bits.append(ref_str)
            compact_val_bits.append('#' + ',#'.join(str(x) for x in decision_refs[-2:]))
        if receipt_refs:
            val_bits.append('makbuz #' + ',#'.join(str(x) for x in receipt_refs[-3:]))
        if last_dec_ev is not None:
            dec_body = last_dec_body
            if dec_body.get('assessment'):
                val_bits.append('değerlendirme=' + str(dec_body['assessment']))
                compact_val_bits.append(str(dec_body['assessment']))
            verdicts = claim_verdicts_by_decision.get(last_dec_ev['id']) or []
            if verdicts:
                val_bits.append('iddia=' + ','.join(verdicts))
                v_ok = sum(1 for v in verdicts if v == 'verified')
                v_ref = sum(1 for v in verdicts if v == 'refuted')
                v_uns = sum(1 for v in verdicts if v not in ('verified', 'refuted'))
                v_parts = []
                if v_ok:
                    v_parts.append(f'{v_ok} doğrulandı')
                if v_ref:
                    v_parts.append(f'{v_ref} çürütüldü')
                if v_uns:
                    v_parts.append(f'{v_uns} belirsiz')
                compact_val_bits.append('iddia:' + '/'.join(v_parts))
            audits = narrative_audits_by_decision.get(last_dec_ev['id']) or []
            if audits:
                val_bits.append('anlatı=' + ','.join(audits))
        if role == 'critic' and isinstance(report, dict) and report:
            eff = report.get('effective_critic_assessment')
            if eff:
                val_bits.append('etkin=' + str(eff))
            if report.get('goal_verified') is False:
                val_bits.append('goal_verified=False')
                compact_val_bits.append('goal_verified=False')
        if missing_reqs:
            compact_val_bits.append(f'{len(missing_reqs)} eksik')
        if fails:
            val_bits.append(f'model_hata={len(fails)}')
            compact_val_bits.append(f'hata={len(fails)}')
        if reassignments_by_role[role]:
            val_bits.append(f'yeniden_atama={len(reassignments_by_role[role])}')
        if fallbacks_by_role[role]:
            val_bits.append(f'yedek_olay={len(fallbacks_by_role[role])}')

        validation_status_full = ' · '.join(val_bits) if val_bits else 'henüz kanıt yok'
        validation_compact = ' · '.join(compact_val_bits) if compact_val_bits else 'henüz kanıt yok'
        val_tip_lines = [validation_status_full]
        if actual_model_verified is False:
            val_tip_lines.append(
                f"Model kimlik doğrulaması: talep={last_model_actual or model_name} · "
                f"attested_model={attested_model if attested_model is not None else 'None (bağımsız doğrulanmaz)'}"
            )
        if blocked_reason:
            val_tip_lines.insert(0, f'ENGEL: {blocked_reason}')
        if rationale_excerpt:
            val_tip_lines.append(f'Son gerekçe (model yorumu): {rationale_excerpt[:260]}')
        if missing_reqs:
            val_tip_lines.append('Eksik gereksinimler (model raporu):')
            for mr in missing_reqs:
                val_tip_lines.append(f'  • {mr}')
        validation_tooltip = '\n'.join(val_tip_lines)

        rows.append(dict(
            role=role,
            state=role_state,
            state_label=ROLE_STATE_LABELS.get(role_state, role_state),
            provider=provider,
            model=model_name,
            last_executed_provider=last_provider_actual,
            last_executed_model=last_model_actual,
            actual_model_verified=actual_model_verified,
            attested_model=attested_model,
            reassigned=reassigned,
            context=context_val,
            quantization=quant_val,
            tools=role_tools,
            executed_tools=executed_tools,
            proposed_tools=proposed_tools,
            tools_compact=tools_compact,
            tools_tooltip=tools_tooltip,
            tool_receipt_refs=tool_receipt_refs,
            input_bytes=input_bytes,
            schema_bytes=schema_bytes,
            usage=usage,
            elapsed=elapsed,
            decision_count=len(decs),
            compact_metrics=compact_metrics,
            metrics_tooltip=metrics_tooltip,
            decision_refs=decision_refs,
            receipt_refs=receipt_refs,
            missing_requirements=missing_reqs,
            rationale_excerpt=rationale_excerpt,
            validation_status=validation_status_full,
            validation_compact=validation_compact,
            validation_tooltip=validation_tooltip,
            blocked_reason=blocked_reason,
        ))
    return rows


def summarize_evidence_drilldown(state):
    """Build SQLite-backed Claim -> Evidence -> Validator -> Contradictions & Critic drilldown.

    Strictly reconstructs facts from real SQLite receipts; never fabricates claims or verdicts.
    """
    if not isinstance(state, dict):
        return dict(
            native_budget=summarize_native_dispatch_budget(None),
            pause_status=None,
            critic_review=dict(
                assessment=None, effective_assessment=None, goal_verified=None,
                stop_reason=None, followup_state=None, why_incomplete=[], critic_decisions=[],
            ),
            claims=[],
            contradictions=[],
            tool_ledger=dict(executed=[], skipped=[], blocked=[], proposed_only=[]),
        )
    evidence = state.get('evidence') or []
    tasks = state.get('tasks') or {}
    report = state.get('report') or {}
    by_id = {e['id']: e for e in evidence if isinstance(e, dict) and 'id' in e}
    native_budget = summarize_native_dispatch_budget(state)

    # Index executed tool results/failures by parent decision ID.
    exec_by_decision = {}
    tool_executed = []
    tool_skipped = []
    tool_blocked = []
    tool_proposed_only = []
    critic_decisions = []
    claims = []
    contradictions = []

    for ev in evidence:
        kind = ev.get('kind')
        payload = ev.get('payload') or {}
        if kind in ('tool_result', 'tool_failure'):
            act = payload.get('action') or {}
            res = payload.get('result') or {}
            entry = dict(
                evidence_ref=ev['id'],
                operation=act.get('operation', '?'),
                procedure=act.get('procedure', ''),
                engine=res.get('engine') if isinstance(res, dict) else None,
                status='ok' if kind == 'tool_result' else 'failed',
                reason=payload.get('reason', '') if kind == 'tool_failure' else '',
                decision_refs=[p for p in (ev.get('parents') or ()) if by_id.get(p, {}).get('kind') == 'agent_decision'],
            )
            tool_executed.append(entry)
            for p_id in ev.get('parents') or ():
                exec_by_decision.setdefault(p_id, []).append(entry)
        elif kind == 'action_skipped':
            act = payload.get('action') or {}
            tool_skipped.append(dict(
                evidence_ref=ev['id'],
                operation=act.get('operation', '?'),
                procedure=act.get('procedure', ''),
                reason=payload.get('reason', ''),
                decision_refs=list(ev.get('parents') or ()),
            ))

    for tid, tdata in tasks.items():
        if '/analysis-tool-' in tid and tdata.get('state') in ('approval_required', 'unknown', 'failed'):
            tool_blocked.append(dict(task_id=tid, state=tdata.get('state'), error=tdata.get('error') or ''))

    for ev in evidence:
        kind = ev.get('kind')
        payload = ev.get('payload') or {}
        if kind == 'agent_decision':
            role = payload.get('role') or ev.get('agent')
            dec = payload.get('decision') or {}
            if role == 'critic':
                critic_decisions.append(dict(
                    decision_ref=ev['id'],
                    model=payload.get('model'),
                    assessment=dec.get('assessment'),
                    rationale=dec.get('rationale', ''),
                    missing_requirements=list(dec.get('missing_requirements') or ()),
                    evidence_refs=list(dec.get('evidence_refs') or ()),
                    actions=list(dec.get('actions') or ()),
                ))
            if not exec_by_decision.get(ev['id']):
                for act in dec.get('actions') or ():
                    if not isinstance(act, dict) or not act.get('operation'):
                        continue
                    label = 'plan' if role == 'planner' else 'öneri'
                    tool_proposed_only.append(dict(
                        decision_ref=ev['id'],
                        role=role,
                        operation=act.get('operation'),
                        procedure=act.get('procedure', ''),
                        label=label,
                    ))
        elif kind == 'claim_verdict':
            cl = payload.get('claim') or {}
            src_id = payload.get('source_decision')
            src_ev = by_id.get(src_id) or {}
            src_role = (src_ev.get('payload') or {}).get('role') or src_ev.get('agent') or '?'
            grounded = []
            for ref in cl.get('evidence_refs') or ():
                ref_ev = by_id.get(ref)
                if ref_ev:
                    ref_act = ((ref_ev.get('payload') or {}).get('action') or {})
                    grounded.append(dict(
                        id=ref, kind=ref_ev.get('kind'), agent=ref_ev.get('agent'),
                        operation=ref_act.get('operation'), procedure=ref_act.get('procedure'),
                    ))
                else:
                    grounded.append(dict(id=ref, kind='unknown', agent='?', operation=None, procedure=None))
            dec_info = payload.get('decoder') or {}
            fn_info = payload.get('function') or {}
            status = payload.get('status', 'unknown')
            item = dict(
                verdict_ref=ev['id'],
                source_decision=src_id,
                role=src_role,
                procedure=cl.get('procedure', '?'),
                entry_address=fn_info.get('entry_address'),
                arguments=list(cl.get('arguments') or ()),
                expected_return=cl.get('expected_return'),
                observed_return=payload.get('observed_return'),
                status=status,
                method=payload.get('method'),
                decoder_sha256=dec_info.get('decoder_sha256'),
                reason=payload.get('reason'),
                grounded_refs=grounded,
                is_contradiction=(status == 'refuted'),
            )
            claims.append(item)
            if status == 'refuted':
                contradictions.append(dict(
                    source='claim_verdict',
                    evidence_ref=ev['id'],
                    source_decision=src_id,
                    role=src_role,
                    summary=(
                        f"{item['procedure']}({','.join(str(a) for a in item['arguments'])}) "
                        f"iddia={item['expected_return']} != gözlenen={item['observed_return']} "
                        f"({item['method'] or 'validator'})"
                    ),
                ))
        elif kind == 'narrative_audit':
            for finding in payload.get('findings') or ():
                contradictions.append(dict(
                    source='narrative_audit',
                    evidence_ref=ev['id'],
                    source_decision=payload.get('target_source'),
                    role=ev.get('agent'),
                    summary=(
                        f"[{finding.get('kind', 'audit')}] {finding.get('field', '')}: "
                        f"{finding.get('reason', '')} ({finding.get('excerpt', '')[:120]})"
                    ),
                ))

    # Build grounded "WHY Critic / run is incomplete" explanation strictly from SQLite records.
    why_incomplete = []
    budget_rep = (report.get('budget') or {}) if isinstance(report, dict) else {}
    stop_reason = budget_rep.get('stop_reason')
    followup_state = budget_rep.get('followup_state')
    if native_budget.get('exhausted') and stop_reason != 'critic_sufficient':
        why_incomplete.append(
            f"Native statik araç bütçesi tükendi ({native_budget['used']}/{native_budget['limit']}): "
            'ek statik inceleme çalıştırılamadı.'
        )
    if stop_reason == 'no_new_actions':
        why_incomplete.append('Tur akışı yeni araç eylemi olmadığı için kapandı (stop_reason=no_new_actions).')
    if followup_state == 'native_dispatch_budget':
        why_incomplete.append('Critic ek takip adımı native_dispatch_budget sınırı nedeniyle kapalı tutuldu.')
    if critic_decisions:
        last_c = critic_decisions[-1]
        if last_c.get('assessment') == 'insufficient':
            if last_c['missing_requirements']:
                for mr in last_c['missing_requirements']:
                    why_incomplete.append(f"Critic #{last_c['decision_ref']} eksik gereksinim (model raporu): {mr}")
            elif last_c.get('rationale'):
                why_incomplete.append(f"Critic #{last_c['decision_ref']} gerekçesi (model raporu): {last_c['rationale'][:260]}")
    if contradictions:
        why_incomplete.append(f"{len(contradictions)} bağımsız doğrulayıcı/anlatı çelişkisi tespit edildi.")
    tc_cov = ((report.get('task_contract') or {}).get('coverage') or {}) if isinstance(report, dict) else {}
    if tc_cov and tc_cov.get('satisfied') is False:
        missing_tc = tc_cov.get('missing') or []
        why_incomplete.append('Görev sözleşmesi karşılanmadı: ' + ', '.join(str(x) for x in missing_tc[:4]))
    for tb in tool_blocked:
        why_incomplete.append(f"Engellenen araç görevi {tb['task_id']}: {tb['error'][:160]}")
    for te in tool_executed:
        if te['status'] == 'failed':
            why_incomplete.append(f"Başarısız araç #{te['evidence_ref']} ({te['operation']}): {te['reason'][:160]}")

    last_critic = critic_decisions[-1] if critic_decisions else {}
    routing_audit = [
        dict(id=e['id'], kind=e['kind'], payload=e.get('payload') or {})
        for e in evidence
        if e.get('kind') in ('role_explicit_fallback', 'role_fallback_blocked', 'role_fallback_exhausted', 'role_model_reassignment')
    ]
    engineer_activity = summarize_engineer_activity(state)
    return dict(
        native_budget=native_budget,
        pause_status=state.get('pause_request'),
        routing_audit=routing_audit,
        engineer_activity=engineer_activity,
        critic_review=dict(
            assessment=last_critic.get('assessment'),
            effective_assessment=report.get('effective_critic_assessment') if isinstance(report, dict) else None,
            goal_verified=report.get('goal_verified') if isinstance(report, dict) else None,
            stop_reason=stop_reason,
            followup_state=followup_state,
            critic_closure=report.get('critic_closure') if isinstance(report, dict) else None,
            why_incomplete=why_incomplete,
            critic_decisions=critic_decisions,
        ),
        claims=claims,
        contradictions=contradictions,
        tool_ledger=dict(
            executed=tool_executed,
            skipped=tool_skipped,
            blocked=tool_blocked,
            proposed_only=tool_proposed_only,
        ),
    )


def summarize_engineer_activity(state):
    """Build pure read-only Yardımcı Mühendis summary strictly from SQLite state."""
    if not isinstance(state, dict):
        return {
            'configured': False,
            'mode': 'off',
            'active_model': None,
            'policy_sha256': None,
            'allowed_operations': [],
            'source_edit': None,
            'max_invocations': 0,
            'max_executed_actions': 0,
            'invocations_used': 0,
            'actions_executed': 0,
            'patches_applied': 0,
            'proposals': [],
            'decisions': [],
            'results': [],
            'patch_decisions': [],
            'patch_results': [],
            'promotion_decisions': [],
            'promotion_results': [],
            'failures': [],
            'reassignments': [],
            'audits': [],
        }
    cfg = state.get('configuration') or {}
    pol = cfg.get('engineer_policy') if isinstance(cfg.get('engineer_policy'), dict) else None
    override = state.get('engineer_override') if isinstance(state.get('engineer_override'), dict) else None
    evidence = state.get('evidence') or []

    decisions_by_key = {}
    results_by_key = {}
    patch_decisions_by_key = {}
    patch_results_by_key = {}
    promo_decisions_by_key = {}
    promo_results_by_key = {}
    decisions = []
    results = []
    patch_decisions = []
    patch_results = []
    promotion_decisions = []
    promotion_results = []
    failures = []
    reassignments = []
    audits = []
    raw_proposals = []

    for ev in evidence:
        kind = ev.get('kind')
        p = ev.get('payload') or {}
        if kind == 'engineer_proposal':
            raw_proposals.append(ev)
        elif kind == 'engineer_action_decision':
            key = (p.get('proposal_ref'), p.get('action_index'))
            decisions_by_key.setdefault(key, []).append(ev)
            decisions.append({
                'evidence_ref': ev['id'],
                'proposal_ref': p.get('proposal_ref'),
                'action_index': p.get('action_index'),
                'decision': p.get('decision'),
                'reason': p.get('reason', ''),
                'operation': (p.get('action') or {}).get('operation'),
                'timestamp_utc': p.get('timestamp_utc'),
            })
        elif kind == 'engineer_action_result':
            key = (p.get('proposal_ref'), p.get('action_index'))
            results_by_key[key] = ev
            results.append({
                'evidence_ref': ev['id'],
                'proposal_ref': p.get('proposal_ref'),
                'action_index': p.get('action_index'),
                'approval_ref': p.get('approval_ref'),
                'tool_result_ref': p.get('tool_result_ref'),
                'operation': (p.get('action') or {}).get('operation'),
                'procedure': (p.get('action') or {}).get('procedure', ''),
                'status': p.get('status'),
                'timestamp_utc': p.get('timestamp_utc'),
            })
        elif kind == 'engineer_patch_decision':
            key = (p.get('proposal_ref'), p.get('patch_index'))
            patch_decisions_by_key.setdefault(key, []).append(ev)
            patch_decisions.append({
                'evidence_ref': ev['id'],
                'proposal_ref': p.get('proposal_ref'),
                'patch_index': p.get('patch_index'),
                'rel_path': p.get('rel_path'),
                'decision': p.get('decision'),
                'approved_hunk_indices': p.get('approved_hunk_indices'),
                'reason': p.get('reason', ''),
                'timestamp_utc': p.get('timestamp_utc'),
            })
        elif kind == 'engineer_patch_result':
            key = (p.get('proposal_ref'), p.get('patch_index'))
            patch_results_by_key[key] = ev
            patch_results.append({
                'evidence_ref': ev['id'],
                'proposal_ref': p.get('proposal_ref'),
                'patch_index': p.get('patch_index'),
                'approval_ref': p.get('approval_ref'),
                'rel_path': p.get('rel_path'),
                'applied_to': p.get('applied_to'),
                'live_source_modified': p.get('live_source_modified'),
                'before_sha256': p.get('before_sha256'),
                'after_sha256': p.get('after_sha256'),
                'backup_path': p.get('backup_path'),
                'approved_hunk_indices': p.get('approved_hunk_indices'),
                'syntax_check': p.get('syntax_check'),
                'status': p.get('status'),
                'timestamp_utc': p.get('timestamp_utc'),
            })
        elif kind == 'engineer_promotion_decision':
            key = (p.get('proposal_ref'), p.get('patch_index'))
            promo_decisions_by_key.setdefault(key, []).append(ev)
            promotion_decisions.append({
                'evidence_ref': ev['id'],
                'proposal_ref': p.get('proposal_ref'),
                'patch_index': p.get('patch_index'),
                'rel_path': p.get('rel_path'),
                'decision': p.get('decision'),
                'reason': p.get('reason', ''),
                'timestamp_utc': p.get('timestamp_utc'),
            })
        elif kind == 'engineer_promotion_result':
            key = (p.get('proposal_ref'), p.get('patch_index'))
            promo_results_by_key[key] = ev
            promotion_results.append({
                'evidence_ref': ev['id'],
                'proposal_ref': p.get('proposal_ref'),
                'patch_index': p.get('patch_index'),
                'rel_path': p.get('rel_path'),
                'promoted_to': p.get('promoted_to'),
                'before_source_sha256': p.get('before_source_sha256'),
                'after_source_sha256': p.get('after_source_sha256'),
                'backup_path': p.get('backup_path'),
                'status': p.get('status'),
                'timestamp_utc': p.get('timestamp_utc'),
            })
        elif kind == 'engineer_invocation_failed':
            failures.append({
                'evidence_ref': ev['id'],
                'provider': p.get('provider'),
                'model': p.get('model'),
                'category': p.get('category'),
                'reason': p.get('reason', ''),
                'auto_fallback_attempted': p.get('auto_fallback_attempted', False),
                'timestamp_utc': p.get('timestamp_utc'),
            })
        elif kind == 'engineer_model_reassignment':
            reassignments.append({
                'evidence_ref': ev['id'],
                'transfer_direction': p.get('transfer_direction'),
                'previous_model': p.get('previous_model') or {},
                'new_model': p.get('new_model') or {},
                'reason': p.get('reason', ''),
                'timestamp_utc': p.get('timestamp_utc'),
            })
        elif kind == 'engineer_action_audit':
            audits.append({
                'evidence_ref': ev['id'],
                'phase': p.get('phase'),
                'decision': p.get('decision'),
                'reason': p.get('reason'),
                'operation': p.get('operation'),
                'timestamp_utc': p.get('timestamp_utc'),
            })

    proposals = []
    for ev in raw_proposals:
        p = ev.get('payload') or {}
        prop_ref = ev['id']
        enriched_actions = []
        for item in p.get('proposed_actions') or ():
            a_idx = item.get('action_index', 0)
            key = (prop_ref, a_idx)
            decs = decisions_by_key.get(key) or []
            res_ev = results_by_key.get(key)
            if res_ev is not None:
                op_state = 'executed'
            elif any((d.get('payload') or {}).get('decision') == 'denied' for d in decs):
                op_state = 'denied'
            elif any((d.get('payload') or {}).get('decision') == 'approved' for d in decs):
                op_state = 'approved_pending_exec'
            elif item.get('admissible') is True:
                op_state = 'pending_operator'
            else:
                op_state = 'inadmissible'
            enriched_actions.append({
                'proposal_ref': prop_ref,
                'action_index': a_idx,
                'action': item.get('action') or {},
                'action_sha256': item.get('action_sha256'),
                'action_category': item.get('action_category', 'static_bounded'),
                'required_grant_type': item.get('required_grant_type'),
                'purpose': item.get('purpose', ''),
                'expected_evidence': item.get('expected_evidence', ''),
                'evidence_refs': list(item.get('evidence_refs') or ()),
                'admissible': bool(item.get('admissible')),
                'rejection_reason': item.get('rejection_reason'),
                'status': op_state,
                'decision_refs': [d['id'] for d in decs],
                'result_ref': res_ev['id'] if res_ev else None,
                'tool_result_ref': (res_ev.get('payload') or {}).get('tool_result_ref') if res_ev else None,
            })
        enriched_patches = []
        for pitem in p.get('proposed_patches') or ():
            p_idx = pitem.get('patch_index', 0)
            pkey = (prop_ref, p_idx)
            pdecs = patch_decisions_by_key.get(pkey) or []
            pres_ev = patch_results_by_key.get(pkey)
            promo_ev = promo_results_by_key.get(pkey)
            if promo_ev is not None:
                p_state = 'promoted_to_source'
            elif pres_ev is not None:
                p_state = 'applied_to_scratch'
            elif any((d.get('payload') or {}).get('decision') == 'denied' for d in pdecs):
                p_state = 'denied'
            elif any((d.get('payload') or {}).get('decision') == 'approved' for d in pdecs):
                p_state = 'approved_pending_apply'
            elif pitem.get('admissible') is True:
                p_state = 'pending_operator'
            else:
                p_state = 'inadmissible'
            enriched_patches.append({
                'proposal_ref': prop_ref,
                'patch_index': p_idx,
                'rel_path': pitem.get('rel_path', ''),
                'expected_base_sha256': pitem.get('expected_base_sha256'),
                'proposed_sha256': pitem.get('proposed_sha256'),
                'patch_sha256': pitem.get('patch_sha256'),
                'purpose': pitem.get('purpose', ''),
                'expected_effect': pitem.get('expected_effect', ''),
                'hunks': list(pitem.get('hunks') or ()),
                'unified_diff': pitem.get('unified_diff', ''),
                'diff_line_count': pitem.get('diff_line_count', 0),
                'syntax_check': pitem.get('syntax_check') or {},
                'admissible': bool(pitem.get('admissible')),
                'rejection_reason': pitem.get('rejection_reason'),
                'status': p_state,
                'decision_refs': [d['id'] for d in pdecs],
                'result_ref': pres_ev['id'] if pres_ev else None,
                'promotion_ref': promo_ev['id'] if promo_ev else None,
            })
        p_prov = p.get('provider_provenance') or {}
        p_trans = p.get('transport') or {}
        actual_verified = (
            p_prov.get('actual_model_verified')
            if 'actual_model_verified' in p_prov
            else p_trans.get('actual_model_verified')
        )
        attested_mod = p_prov.get('attested_model', p_prov.get('actual_model'))
        proposals.append({
            'proposal_ref': prop_ref,
            'timestamp_utc': p.get('timestamp_utc'),
            'mode': p.get('mode'),
            'purpose': p.get('purpose', ''),
            'provider': p.get('provider'),
            'model': p.get('model'),
            'actual_model_verified': actual_verified,
            'attested_model': attested_mod,
            'profile_sha256': p.get('profile_sha256'),
            'quantization': p.get('quantization'),
            'context': p.get('context'),
            'usage': p.get('usage') or {},
            'elapsed': p.get('elapsed'),
            'diagnosis': p.get('diagnosis', ''),
            'critique': p.get('critique', ''),
            'evidence_refs': list(p.get('evidence_refs') or ()),
            'recommended_next_steps': list(p.get('recommended_next_steps') or ()),
            'limitations': list(p.get('limitations') or ()),
            'proposed_actions': enriched_actions,
            'proposed_patches': enriched_patches,
        })

    active_prof = None
    reassigned = False
    if isinstance(override, dict) and isinstance(override.get('profile'), dict):
        active_prof = override['profile']
        reassigned = True
    elif isinstance(pol, dict) and isinstance(pol.get('profile'), dict):
        active_prof = pol['profile']
    active_model = None
    if isinstance(active_prof, dict):
        active_model = {
            'provider': active_prof.get('provider'),
            'model': active_prof.get('model'),
            'context': active_prof.get('context'),
            'quantization': _quantization_label(active_prof),
            'reassigned': reassigned,
            'profile_sha256': fingerprint(active_prof),
        }

    return {
        'configured': bool(pol and pol.get('mode') != 'off'),
        'mode': pol.get('mode', 'off') if isinstance(pol, dict) else 'off',
        'active_model': active_model,
        'policy_sha256': fingerprint(pol) if isinstance(pol, dict) else None,
        'allowed_operations': list(pol.get('allowed_operations') or ()) if isinstance(pol, dict) else [],
        'source_edit': copy.deepcopy(pol.get('source_edit')) if isinstance(pol, dict) and isinstance(pol.get('source_edit'), dict) else None,
        'max_invocations': pol.get('max_invocations', 0) if isinstance(pol, dict) else 0,
        'max_executed_actions': pol.get('max_executed_actions', 0) if isinstance(pol, dict) else 0,
        'invocations_used': len(proposals),
        'actions_executed': len(results) + len(patch_results),
        'patches_applied': len(patch_results),
        'proposals': proposals,
        'decisions': decisions,
        'results': results,
        'patch_decisions': patch_decisions,
        'patch_results': patch_results,
        'promotion_decisions': promotion_decisions,
        'promotion_results': promotion_results,
        'failures': failures,
        'reassignments': reassignments,
        'audits': audits,
    }


def format_evidence_drilldown_text(drilldown):
    """Render SQLite-backed claim, validator, contradiction, and Critic drilldown as readable plain text."""
    if not isinstance(drilldown, dict):
        return 'Henüz SQLite kanıtı yok.'
    lines = []
    nb = drilldown.get('native_budget') or {}
    lines.append('=== 1. ARAÇ BÜTÇESİ VE YÜRÜTÜLEN / ÖNERİLEN ARAÇLAR ===')
    lines.append(nb.get('summary_text') or 'Native araç bütçesi: —')
    ledger = drilldown.get('tool_ledger') or {}
    executed = ledger.get('executed') or []
    skipped = ledger.get('skipped') or []
    blocked = ledger.get('blocked') or []
    proposed = ledger.get('proposed_only') or []
    if executed:
        lines.append('Çalıştırılan araçlar (SQLite tool_result / tool_failure):')
        for t in executed:
            proc_b = f"({t['procedure']})" if t['procedure'] else ''
            eng_b = f" · motor={t['engine']}" if t['engine'] else ''
            st_b = 'OK' if t['status'] == 'ok' else f"HATA: {t['reason'][:120]}"
            lines.append(f"  • #{t['evidence_ref']} {t['operation']}{proc_b}{eng_b} [{st_b}] (karar #{','.join(str(x) for x in t['decision_refs']) or '—'})")
    else:
        lines.append('Çalıştırılan araç: yok')
    if skipped:
        lines.append('Atlanan araçlar (action_skipped):')
        for t in skipped:
            proc_b = f"({t['procedure']})" if t['procedure'] else ''
            lines.append(f"  • #{t['evidence_ref']} {t['operation']}{proc_b} [atlandı · neden={t['reason']}]")
    if blocked:
        lines.append('Engellenen araç görevleri:')
        for t in blocked:
            lines.append(f"  • {t['task_id']} [{t['state']}] {t['error'][:160]}")
    if proposed:
        lines.append('Çalıştırılmayan plan/öneriler (yalnız model önerisi, araç çalışmadı):')
        for t in proposed:
            proc_b = f"({t['procedure']})" if t['procedure'] else ''
            lines.append(f"  • karar #{t['decision_ref']} [{t['role']}] {t['operation']}{proc_b} ({t['label']})")

    lines.append('')
    lines.append('=== 2. CRITIC DEĞERLENDİRMESİ VE NEDEN EKSİK / KISMİ ===')
    cr = drilldown.get('critic_review') or {}
    lines.append(
        f"Critic son değerlendirme: {cr.get('assessment') or '—'} · "
        f"Etkin değerlendirme: {cr.get('effective_assessment') or '—'} · "
        f"goal_verified={cr.get('goal_verified')} · "
        f"stop_reason={cr.get('stop_reason') or '—'} · followup={cr.get('followup_state') or '—'}"
    )
    why = cr.get('why_incomplete') or []
    if why:
        for w in why:
            lines.append(f'  • {w}')
    else:
        lines.append('  • Kayıtlı eksiklik/engel gerekçesi yok (epistemik sınır: genel program denkliği ispatlanmaz).')

    lines.append('')
    lines.append('=== 3. İDDİA → DAYANAK KANIT → BAĞIMSIZ DOĞRULAYICI ===')
    claims = drilldown.get('claims') or []
    if claims:
        for c in claims:
            args_s = ', '.join(str(a) for a in c['arguments'])
            addr_s = f" @ {c['entry_address']}" if c.get('entry_address') else ''
            refs_s = ', '.join(
                f"#{r['id']}({r['operation'] or r['kind']})" for r in c.get('grounded_refs') or ()
            ) or '—'
            dec_sha = (c.get('decoder_sha256') or '')[:12]
            dec_bit = f" · decoder_sha256={dec_sha}…" if dec_sha else ''
            lines.append(
                f"  • Makbuz #{c['verdict_ref']} [{c['status'].upper()}] ({c['role']} karar #{c['source_decision']}): "
                f"{c['procedure']}({args_s}){addr_s} iddia={c['expected_return']} · gözlenen={c['observed_return']}\n"
                f"    Dayanak kanıtlar: {refs_s} | Doğrulayıcı: {c.get('method') or '—'}{dec_bit}"
                + (f" | Not: {c['reason']}" if c.get('reason') else '')
            )
    else:
        lines.append('  • Kayıtlı bağımsız iddia doğrulaması (claim_verdict) yok.')

    lines.append('')
    lines.append('=== 4. ÇELİŞKİLER VE ANLATI DENETİM BULGULARI ===')
    contras = drilldown.get('contradictions') or []
    if contras:
        for ct in contras:
            lines.append(f"  • [{ct['source']} #{ct['evidence_ref']}] {ct['summary']}")
    else:
        lines.append('  • Kayıtlı doğrulayıcı/anlatı çelişkisi yok.')

    ps = drilldown.get('pause_status')
    if isinstance(ps, dict):
        lines.append('')
        lines.append('=== 5. GÜVENLİ ADIM DURAKLATMA KAYDI ===')
        st_lbl = 'BEKLİYOR (aktif adım bitince duraklatılacak)' if ps.get('active') else ('UYGULANDI (güvenli sınırda duraklatıldı)' if ps.get('acknowledged') else 'PASİF')
        lines.append(
            f"  • Durum: {st_lbl} · Talep kanıtı #{ps.get('evidence_ref')} · "
            f"Onay kanıtı #{ps.get('acknowledged_ref') or '—'} · Sınır: {ps.get('boundary') or '—'}"
        )
    ra = drilldown.get('routing_audit') or []
    if ra:
        lines.append('')
        lines.append('=== 6. ROL YEDEK GEÇİŞİ VE YENİDEN ATAMA DENETİMİ ===')
        for item in ra:
            kind = item.get('kind')
            p = item.get('payload') or {}
            if kind == 'role_explicit_fallback':
                fm = p.get('from_model') or {}
                tm = p.get('to_model') or {}
                lines.append(
                    f"  • #{item['id']} [{p.get('role')}] YEDEK GEÇİŞİ ({p.get('fallback_scope','?')}, #{p.get('bench_index','?')}, "
                    f"{p.get('category','?')}, {p.get('transfer_direction','?')}): "
                    f"{fm.get('provider')}/{fm.get('model')} → {tm.get('provider')}/{tm.get('model')} "
                    f"(committed_response={p.get('committed_response')}, tool_side_effects={p.get('committed_tool_side_effects')})"
                )
            elif kind == 'role_fallback_blocked':
                fm = p.get('failed_model') or {}
                lines.append(
                    f"  • #{item['id']} [{p.get('role')}] YEDEK ENGELLENDİ ({p.get('block_reason','?')}, {p.get('category','?')}): "
                    f"{fm.get('provider')}/{fm.get('model')} · auto_fallback={p.get('auto_fallback_enabled')} · "
                    f"committed_unknown={p.get('committed_response_unknown')}"
                )
            elif kind == 'role_fallback_exhausted':
                lines.append(
                    f"  • #{item['id']} [{p.get('role')}] YEDEKLER TÜKENDİ ({p.get('fallback_scope','?')}): "
                    f"denenen={p.get('attempted_slots')} · {p.get('last_error','')[:140]}"
                )
            elif kind == 'role_model_reassignment':
                pm = p.get('previous_model') or {}
                nm = p.get('new_model') or {}
                lines.append(
                    f"  • #{item['id']} [{p.get('role')}] OPERATÖR YENİDEN ATAMA: "
                    f"{pm.get('provider')}/{pm.get('model')} → {nm.get('provider')}/{nm.get('model')} ({p.get('reason','')})"
                )
    ea = drilldown.get('engineer_activity') or {}
    if ea.get('configured') or ea.get('proposals') or ea.get('failures') or ea.get('audits'):
        lines.append('')
        lines.append('=== 7. YARDIMCI MÜHENDİS DENETİMİ (BAĞIMSIZ ROL · SIFIR DOĞAL ARAÇ) ===')
        am = ea.get('active_model') or {}
        lines.append(
            f"Mod: {ea.get('mode','off')} · Aktif model: {am.get('provider','—')}/{am.get('model','—')} "
            f"· Çağrı: {ea.get('invocations_used',0)}/{ea.get('max_invocations',0)} "
            f"· Onaylı işlem: {ea.get('actions_executed',0)}/{ea.get('max_executed_actions',0)}"
        )
        for pr in ea.get('proposals') or ():
            att_bit = ''
            if pr.get('actual_model_verified') is False:
                att_bit = ' · attested=None (talep edilen)'
            lines.append(
                f"  • Öneri #{pr['proposal_ref']} [{pr.get('provider')}/{pr.get('model')}{att_bit} · mod={pr.get('mode')}]: "
                f"{str(pr.get('diagnosis',''))[:160]}"
            )
            for act in pr.get('proposed_actions') or ():
                op = (act.get('action') or {}).get('operation', '?')
                proc = (act.get('action') or {}).get('procedure', '')
                proc_b = f"({proc})" if proc else ''
                lines.append(
                    f"      - İşlem [{act['action_index']}] {op}{proc_b} · durum={act['status']} "
                    f"· karar=#{','.join(str(x) for x in act.get('decision_refs') or ()) or '—'} "
                    f"· sonuç=#{act.get('result_ref') or '—'} (tool #{act.get('tool_result_ref') or '—'})"
                )
            for pt in pr.get('proposed_patches') or ():
                syn_ok = (pt.get('syntax_check') or {}).get('ok')
                lines.append(
                    f"      - Yama [{pt['patch_index']}] {pt.get('rel_path','?')} · "
                    f"satır={pt.get('diff_line_count',0)} · sözdizimi={'OK' if syn_ok else 'HATA'} · "
                    f"durum={pt['status']} · karar=#{','.join(str(x) for x in pt.get('decision_refs') or ()) or '—'} "
                    f"· scratch_sonuç=#{pt.get('result_ref') or '—'} · aktarım=#{pt.get('promotion_ref') or '—'}"
                )
        for rm in ea.get('reassignments') or ():
            pm = rm.get('previous_model') or {}
            nm = rm.get('new_model') or {}
            lines.append(
                f"  • Model değişimi #{rm['evidence_ref']} ({rm.get('transfer_direction','?')}): "
                f"{pm.get('provider')}/{pm.get('model')} → {nm.get('provider')}/{nm.get('model')} ({rm.get('reason','')})"
            )
        for fl in ea.get('failures') or ():
            lines.append(
                f"  • Çağrı hatası #{fl['evidence_ref']} [{fl.get('provider')}/{fl.get('model')} · {fl.get('category')}]: "
                f"auto_fallback={fl.get('auto_fallback_attempted')} · {str(fl.get('reason',''))[:140]}"
            )
    return '\n'.join(lines)


def build_prerun_readiness_summary(*, provider, base, model, lmstudio_state=None,
                                   role_policy_enabled=False, role_models=None,
                                   validation_ok=True, validation_issues=(),
                                   connection_tests=(), allowed_tools=None,
                                   all_local_tools=(), native_dispatch_limit=2,
                                   lab_context=None, codex_status=None,
                                   auto_fallback=False, cloud_transfer=None,
                                   per_role_fallbacks=None, provider_health=None,
                                   engineer_status=None, privilege_grants_status=None):
    """Build honest pre-run readiness summary strictly from local/archived state (zero network probes)."""
    lines = []
    # 1. Model server & selected models
    lm_status = (lmstudio_state or {}).get('status') if isinstance(lmstudio_state, dict) else None
    if provider == 'lmstudio':
        if lm_status == 'loaded':
            loaded_n = len((lmstudio_state or {}).get('models') or ())
            srv_desc = f"LM Studio ({base}) · {loaded_n} yüklü örnek"
        elif lm_status == 'empty':
            srv_desc = f"LM Studio ({base}) · YÜKLÜ MODEL YOK (otomatik yükleme kapalı)"
        elif lm_status == 'error':
            srv_desc = f"LM Studio ({base}) · ERİŞİM HATASI: {(lmstudio_state or {}).get('error', '')[:120]}"
        else:
            srv_desc = f"LM Studio ({base}) · katalog henüz doğrulanmadı"
    else:
        srv_desc = f"{provider} ({base})"
    lines.append(f"Model sunucusu: {srv_desc} · Form modeli: {model or '(boş)'}")
    if role_policy_enabled and isinstance(role_models, dict) and role_models:
        role_bits = [f"{r}={role_models[r]}" for r in ACTIVE_MONITOR_ROLES if r in role_models]
        lines.append('Aktif 4 rol ataması: ' + ' | '.join(role_bits))
    if isinstance(provider_health, dict) and isinstance(provider_health.get('providers'), dict):
        from rea_role_policy import format_antigravity_catalog_counts
        provs = provider_health['providers']
        cg = provs.get('chatgpt') or {}
        gm = provs.get('gemini') or {}
        ag = provs.get('antigravity') or {}
        api_p = provs.get('api_provider') or {}
        ag_extra = ''
        if isinstance(ag.get('models_count'), int):
            ag_extra = f" ({format_antigravity_catalog_counts(ag, compact=True)})"
        ag_acct_bits = []
        if ag.get('expected_account_masked'):
            ag_acct_bits.append(f"beklenen={ag['expected_account_masked']}")
        if ag.get('observed_account_masked'):
            ag_acct_bits.append(f"aktif={ag['observed_account_masked']}")
        if ag.get('account_match') is True:
            ag_acct_bits.append('eşleşti')
        elif ag.get('account_match') is False:
            ag_acct_bits.append('UYUŞMAZLIK')
        ag_acct_str = f" [{' · '.join(ag_acct_bits)}]" if ag_acct_bits else ''
        api_bit = ''
        if api_p and api_p.get('state') not in (None, 'registry_not_specified_read_only'):
            adm_n = api_p.get('admissible_models_count')
            api_bit = f" · API Sağlayıcı={api_p.get('state','?')}" + (f" ({adm_n} uygun model)" if isinstance(adm_n, int) else '')
        lines.append(
            f"Bulut sağlayıcı hazırlığı (salt-okunur, sıfır çağrı): "
            f"ChatGPT={cg.get('state','?')} · Gemini={gm.get('state','?')} · Antigravity={ag.get('state','?')}{ag_extra}{ag_acct_str}{api_bit}"
        )
    if connection_tests:
        ok_n = sum(1 for t in connection_tests if t.get('ok'))
        fail_n = len(connection_tests) - ok_n
        lines.append(f"Son bağlantı testi: {ok_n}/{len(connection_tests)} DOĞRULANDI" + (f" · {fail_n} BAŞARISIZ" if fail_n else ''))
    else:
        lines.append('Son bağlantı testi: henüz çalıştırılmadı ("Seçili modelleri test et" isteğe bağlı)')

    # 2. Execution environment / Worker status (never probes VM114; treats unenrolled as unavailable)
    if lab_context is None:
        env_desc = 'Yerel Kubuntu statik analiz motoru (hedef çalıştırılmaz · Worker gerekmez)'
    else:
        sel = lab_context.get('selection') or {}
        binding = sel.get('binding') or {}
        worker = binding.get('worker') or {}
        gos = lab_context.get('guest_os') if isinstance(lab_context.get('guest_os'), dict) else {}
        enrolled = bool(binding.get('enrollment_sha256') and worker.get('worker_id'))
        if not enrolled or worker.get('status') == 'not_enrolled':
            env_desc = f"LAB {binding.get('lab_id', '?')}: Worker not enrolled — KULLANILAMIYOR (çalıştırma kapalı)"
        else:
            os_fam = gos.get('family') or worker.get('os') or '?'
            env_desc = f"LAB {binding.get('lab_id', '?')} · {os_fam} · Worker kayıtlı ({str(worker.get('worker_id', ''))[:10]}…)"
    lines.append(f'Yürütme / Worker durumu: {env_desc}')

    # 3. Tools & native static budget
    total_local = len(all_local_tools)
    if allowed_tools is None:
        tool_desc = f"Ortam varsayılanı ({total_local} salt-okunur statik araç)"
    else:
        tool_desc = f"Kısıtlı ({len(allowed_tools)}/{total_local}): {', '.join(allowed_tools)}"
    lines.append(f"Araç izinleri: {tool_desc} · Yerel native statik bütçe: {native_dispatch_limit}/4 (varsayılan: 2)")

    # 4. Permissions, fallback, cloud consent, Codex/Bican
    ct = cloud_transfer if isinstance(cloud_transfer, dict) else {}
    cloud_on = any(bool(ct.get(k)) for k in ('allow_goal', 'allow_task_scope', 'allow_excerpts'))
    if cloud_on:
        grants_txt = ','.join(k for k in ('allow_goal', 'allow_task_scope', 'allow_excerpts') if ct.get(k))
        cloud_txt = f'AÇIK ({grants_txt})'
    else:
        cloud_txt = 'KAPALI'
    pref_count = sum(len(v) for v in (per_role_fallbacks or {}).values()) if isinstance(per_role_fallbacks, dict) else 0
    if auto_fallback:
        if pref_count:
            per_roles = ','.join(f"{r}:{len(v)}" for r, v in per_role_fallbacks.items() if v)
            fb_txt = f'AÇIK (rol-bazlı denetimli: {per_roles})'
        else:
            fb_txt = 'AÇIK (sıralı ortak yedek)'
    else:
        fb_txt = 'KAPALI (varsayılan)'
        if pref_count:
            fb_txt += f' · {pref_count} rol yedek tercihi (yalnız tercih, otomatik geçiş yok)'
    gw_avail = bool((codex_status or {}).get('gateway_available'))
    codex_txt = 'BAĞLI' if gw_avail else 'KAPALI (BAĞLI DEĞİL / KULLANILAMIYOR)'
    eng_txt = 'KAPALI (varsayılan)'
    if isinstance(engineer_status, dict) and engineer_status.get('mode') not in (None, 'off'):
        eng_mod = engineer_status.get('model_label') or 'model seçilmedi'
        eng_ops = engineer_status.get('allowed_operations') or ()
        if engineer_status.get('mode') == 'scoped_code_edit':
            pk = engineer_status.get('project_kind') or 'external_source_project'
            f_cnt = len(engineer_status.get('allowed_files') or ())
            ops_bit = f" · izole scratch ({pk}, {f_cnt} dosya, canlıya aktarma=KAPALI)"
        else:
            ops_bit = f" · izinli={','.join(eng_ops)}" if eng_ops else ' · salt-okunur'
        eng_txt = f"{engineer_status.get('mode')} · {eng_mod}{ops_bit} (auto_fallback=OFF)"
    lines.append(f'İzin sınırları: Bulut aktarım={cloud_txt} · Otomatik yedek={fb_txt} · Yardımcı Mühendis={eng_txt} · Codex/Bican={codex_txt}')
    if isinstance(privilege_grants_status, dict):
        lab_p = privilege_grants_status.get('lab_full_authority') or {}
        dev_p = privilege_grants_status.get('ankare_self_development') or {}
        lab_s = f"AÇIK (epoch={lab_p.get('approval_epoch')})" if lab_p.get('enabled') else (
            f"KAPALI ({lab_p.get('blocked_reason')})" if lab_p.get('blocked_reason') else 'KAPALI (varsayılan)'
        )
        dev_s = f"AÇIK ({dev_p.get('enforcement_mode','?')}, terfi=KAPALI)" if dev_p.get('enabled') else (
            f"KAPALI ({dev_p.get('blocked_reason')})" if dev_p.get('blocked_reason') else 'KAPALI (varsayılan)'
        )
        lines.append(f"Görev içi ayrı yetkiler: Seçili LAB'da Tam Yetki={lab_s} · AnkaRe'yi Geliştirme Yetkisi={dev_s}")

    # 5. Readiness verdict / failures
    issues = list(validation_issues or ())
    if lm_status in ('error', 'empty') and provider == 'lmstudio' and not role_policy_enabled:
        issues.append('Yerel LM Studio üzerinde hazır/yüklü model yok')
    ready = bool(validation_ok) and not issues
    if ready:
        lines.append('Ön hazırlık durumu: HAZIR (başlatma engeli yok)')
    else:
        lines.append('Ön hazırlık uyarıları / engeller: ' + ' | '.join(issues[:4]))

    return dict(ready=ready, issues=issues, text='\n'.join(lines))


def build_blocked_guidance(state):
    """Return structured blocked reason & actionable operator retry options for non-running states."""
    if not isinstance(state, dict):
        return dict(blocked=False, reason='', actions=[])
    run_state = state.get('state')
    evidence = state.get('evidence') or []
    tasks = state.get('tasks') or {}
    if run_state == 'cancelled':
        cancel_info = state.get('cancellation') or {}
        reason = cancel_info.get('reason') or 'Operatör tarafından iptal edildi'
        return dict(
            blocked=True,
            reason=f'Görev kalıcı olarak iptal edildi ({reason}). İptal edilmiş kayıt güvenlik gereği yeniden oynatılamaz.',
            actions=['Yeni bir analiz başlatmak için "Yeni analiz" düğmesini kullanın.'],
        )
    if run_state in ('paused', 'approval_required', 'failed', 'unknown'):
        last_model_event = next((row for row in reversed(evidence)
            if row.get('kind') in ('model_budget_blocked', 'agent_decision', 'model_failure')), None)
        if last_model_event and last_model_event['kind'] == 'model_budget_blocked':
            budget = last_model_event.get('payload') or {}
            request = budget.get('request') or {}
            names = {'tokens': 'token', 'model_calls': 'model çağrısı',
                     'cost_micros': 'mikro USD', 'attempts': 'işlem denemesi'}
            resource = budget.get('resource')
            if resource in names and all(type(budget.get(k)) is int for k in ('required', 'remaining', 'limit')):
                unit = names[resource]
                reason = (f"Kalıcı görev bütçesi ({request.get('slot', '?')}, {unit}). "
                          f"Bu istek için gereken {budget['required']:,}, kalan {budget['remaining']:,}, "
                          f"toplam sınır {budget['limit']:,}.")
                if resource == 'tokens' and type(request.get('requested_output_tokens')) is int:
                    reason += f" İstek çıkış tavanı {request['requested_output_tokens']:,} token."
                actions = ['Yeni analiz için rol çağrı sayısını ve açıkça yapılandırılan çıktı sınırını gözden geçirin.']
                return dict(blocked=True, reason=reason, actions=actions)
        if any('Persistent tokens budget exhausted' in str(t.get('error') or '') for t in tasks.values()):
            limit = (state.get('budgets') or {}).get('tokens')
            used = (state.get('consumed') or {}).get('tokens')
            reason = 'Kalıcı görev token bütçesi mevcut rezervasyonu karşılamadı.'
            if type(limit) is int and type(used) is int:
                reason += f' Kalan {limit-used:,}, toplam sınır {limit:,}.'
            return dict(blocked=True, reason=reason,
                        actions=['Yeni analiz için rol çağrı sayısını ve çıktı sınırını gözden geçirin.'])
        reasons = []
        pause_req = state.get('pause_request')
        if run_state == 'paused' and isinstance(pause_req, dict) and pause_req.get('acknowledged'):
            reasons.append(
                f"Güvenli adım sınırında duraklatıldı (sonraki adım: {pause_req.get('boundary', '?')}; "
                f"kanıt #{pause_req.get('acknowledged_ref', '?')})"
            )
        for tid, t in tasks.items():
            if t.get('state') in ('approval_required', 'unknown', 'failed') and t.get('error'):
                reasons.append(f"{tid}: {str(t['error'])[:160]}")
        manual_alt_action = None
        fb_ev = next(
            (ev for ev in reversed(evidence) if ev.get('kind') in ('role_fallback_blocked', 'role_fallback_exhausted')),
            None,
        )
        chosen_ev = fb_ev or next(
            (ev for ev in reversed(evidence) if ev.get('kind') in ('model_provider_stop', 'model_failure')),
            None,
        )
        if chosen_ev is not None:
            p = chosen_ev.get('payload') or {}
            txt = p.get('block_reason') or p.get('reason') or p.get('last_error') or ''
            if txt:
                alts = p.get('manual_alternatives') or []
                alt_txt = ''
                if alts:
                    alt_list = ', '.join(f"{a.get('provider')}/{a.get('model')}" for a in alts[:3])
                    alt_txt = ' · Manuel seçenekler: ' + alt_list
                    manual_alt_action = f"Yapılandırılmış manuel yedek adayları ({p.get('role', '?')}): {alt_list}"
                reasons.insert(0, f"{chosen_ev['kind']} #{chosen_ev['id']}: {str(txt)[:180]}{alt_txt}")
        reason_text = ' | '.join(reasons[:2]) if reasons else f'Görev durumu: {run_state}'
        actions = []
        if manual_alt_action:
            actions.append(manual_alt_action)
        if run_state in ('paused', 'approval_required', 'failed'):
            actions.append('Farklı bir modelle devam etmek için "Rol modelini değiştir…" düğmesiyle operatör onaylı atama yapıp "Aynı görevden devam" seçin.')
        if run_state == 'paused':
            actions.append('Mevcut rol atamalarıyla güvenli sınırdan devam etmek için "Aynı görevden devam" seçin.')
        actions.append('Kalıcı olarak sonlandırmak için "Görevi iptal et" düğmesini kullanın.')
        return dict(blocked=True, reason=reason_text, actions=actions)
    return dict(blocked=False, reason='', actions=[])


def _resolve_privilege_audit_candidates(path):
    """Return ordered candidate durable privilege-audit SQLite paths (refusing symlinks)."""
    if path is None or not str(path).strip():
        return []
    p = Path(path)
    if p.is_symlink():
        raise ValueError('Symlink privilege audit path refused')
    candidates = []
    if p.is_dir():
        candidates.append(p / 'privilege-audit.sqlite')
        candidates.append(p / 'state.sqlite')
    elif p.name == 'state.sqlite':
        candidates.append(p.parent / 'privilege-audit.sqlite')
        candidates.append(p)
    else:
        candidates.append(p)
    out = []
    seen = set()
    for c in candidates:
        if c.is_symlink():
            continue
        key = str(c)
        if key not in seen:
            seen.add(key)
            out.append(c)
    return out


def read_privilege_audit_summary(path, run_id=None, *, limit=100):
    """Read durable historical Stage 6C privilege audit trail read-only (NEVER revives live privileges).

    Accepts a durable job directory, `state.sqlite` (automatically discovering sibling
    `privilege-audit.sqlite` with fallback to `state.sqlite` for legacy/test DBs), or a
    direct `privilege-audit.sqlite` path. Handles missing/older/failed runs gracefully.
    """
    from rea_operations import fingerprint

    for candidate in _resolve_privilege_audit_candidates(path):
        if not candidate.exists():
            continue
        try:
            with _reader(candidate) as db:
                tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if 'privilege_grant_events' not in tables and 'engineer_dev_requests' not in tables:
                    continue
                events = []
                if 'privilege_grant_events' in tables:
                    if run_id is not None:
                        ev_rows = db.execute(
                            'SELECT seq, run_id, grant_id, grant_type, event_kind, approval_epoch, actor, '
                            'payload_json, payload_sha256, created_utc '
                            'FROM privilege_grant_events WHERE run_id=? ORDER BY seq DESC LIMIT ?',
                            (run_id, int(limit)),
                        ).fetchall()
                    else:
                        ev_rows = db.execute(
                            'SELECT seq, run_id, grant_id, grant_type, event_kind, approval_epoch, actor, '
                            'payload_json, payload_sha256, created_utc '
                            'FROM privilege_grant_events ORDER BY seq DESC LIMIT ?',
                            (int(limit),),
                        ).fetchall()
                    for r in reversed(ev_rows):
                        payload = json.loads(r['payload_json'])
                        if r['payload_sha256'] and fingerprint(payload) != r['payload_sha256']:
                            raise ValueError(f"Privilege audit integrity mismatch at seq={r['seq']}")
                        events.append({
                            'seq': r['seq'],
                            'run_id': r['run_id'],
                            'grant_id': r['grant_id'],
                            'grant_type': r['grant_type'],
                            'event_kind': r['event_kind'],
                            'approval_epoch': r['approval_epoch'],
                            'actor': r['actor'],
                            'payload': payload,
                            'created_utc': r['created_utc'],
                        })
                dev_requests = []
                if 'engineer_dev_requests' in tables:
                    if run_id is not None:
                        req_rows = db.execute(
                            'SELECT request_id, status, payload_json, payload_sha256, resolution_reason '
                            'FROM engineer_dev_requests WHERE run_id=? ORDER BY created_utc ASC',
                            (run_id,),
                        ).fetchall()
                    else:
                        req_rows = db.execute(
                            'SELECT request_id, status, payload_json, payload_sha256, resolution_reason '
                            'FROM engineer_dev_requests ORDER BY created_utc ASC',
                        ).fetchall()
                    for rr in req_rows:
                        d = json.loads(rr['payload_json'])
                        if rr['payload_sha256'] and fingerprint(d) != rr['payload_sha256']:
                            raise ValueError(f"Engineer dev request integrity mismatch for {rr['request_id']}")
                        d['status'] = rr['status']
                        d['resolution_reason'] = rr['resolution_reason']
                        dev_requests.append(d)
                return {
                    'events': events,
                    'dev_requests': dev_requests,
                    'audit_db_path': str(candidate),
                    'live_grants_restored': False,
                }
        except (FileNotFoundError, sqlite3.Error, ValueError, OSError):
            continue
    return {
        'events': [],
        'dev_requests': [],
        'audit_db_path': None,
        'live_grants_restored': False,
    }
