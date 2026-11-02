"""Opt-in static orchestration CLI. Never executes the selected target."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import sys

from rea_analysis import StaticAnalysis
from rea_orchestrator import CapabilityUnavailable, EvidenceStore, MasterOrchestrator, Task


def header_agent(ctx):
    try:
        result = StaticAnalysis(ctx.path, ctx.check).preflight()
    except ValueError as exc:
        ctx.check()  # File mutation/cancellation must never trigger a fallback.
        raise CapabilityUnavailable('Header parser rejected target: ' + str(exc)) from exc
    own = ctx.publish('header_observation', result)
    if result.get('packer_indicators'):
        ctx.publish('hypothesis', {'claim': 'possible packing or high entropy',
            'indicators': result['packer_indicators'], 'status': 'unverified',
            'next_step': 'isolated follow-up required; no unpacking or execution attempted'}, [own])
    peer = ctx.await_evidence('string_observation', 'strings')[0]
    ctx.publish('header_synthesis', {'format': result['format'],
        'string_candidates': len(peer['payload']['strings']),
        'limitations': ['Header and strings do not establish program behaviour.']}, [own, peer['id']])


def minimal_header_agent(ctx):
    with open(ctx.path, 'rb') as stream:
        head = stream.read(64)
    own = ctx.publish('header_observation', {'format': 'unknown', 'magic_hex': head[:16].hex(),
        'bytes': ctx.path.stat().st_size, 'partial': True,
        'limitations': ['Malformed or unsupported header; no architecture/entry claim.']})
    peer = ctx.await_evidence('string_observation', 'strings')[0]
    ctx.publish('header_synthesis', {'partial': True}, [own, peer['id']])


def strings_agent(ctx):
    result = StaticAnalysis(ctx.path, ctx.check).strings(max_rows=512, max_text_bytes=128*1024)
    own = ctx.publish('string_observation', result)
    peer = ctx.await_evidence('header_observation', 'headers')[0]
    ctx.publish('string_synthesis', {'format_context': peer['payload']['format'],
        'candidate_count': len(result['strings']), 'partial': result['partial'],
        'limitations': ['Candidate text is an observation, not a behaviour or decryption claim.']}, [own, peer['id']])


def validation_agent(ctx):
    """Independent byte checks, not a second call to the producing analysis methods."""
    header = ctx.evidence('header_observation')[0]
    strings = ctx.evidence('string_observation')[0]
    failures, checks, skipped = [], 0, 0
    digest = hashlib.sha256()
    with open(ctx.path, 'rb') as stream:
        while True:
            ctx.check()
            block = stream.read(1024*1024)
            if not block:
                break
            digest.update(block)
        checks += 1
        if digest.hexdigest() != ctx.master.digest:
            failures.append('sha256')
        stream.seek(0)
        head = stream.read(64)
        observed = header['payload']
        checks += 1
        if observed['bytes'] != os.fstat(stream.fileno()).st_size:
            failures.append('file_size')
        if observed['format'] == 'ELF':
            checks += 1
            if not head.startswith(b'\x7fELF'):
                failures.append('ELF_magic')
        elif observed['format'] == 'PE':
            checks += 1
            offset = struct.unpack_from('<I', head, 60)[0] if len(head) >= 64 else -1
            if offset < 0:
                failures.append('PE_header')
            else:
                stream.seek(offset)
                if not head.startswith(b'MZ') or stream.read(4) != b'PE\0\0':
                    failures.append('PE_magic')
        for row in strings['payload']['strings']:
            ctx.check()
            encoding = {'8-bit / UTF-8':'utf-8', 'UTF-16LE (ASCII aralığı)':'utf-16-le',
                        'UTF-16BE (ASCII aralığı)':'utf-16-be'}[row['encoding']]
            if '\ufffd' in row['text']:
                skipped += 1
                continue  # Lossy producer decoding cannot be byte-reconstructed.
            expected = row['text'].encode(encoding)
            stream.seek(row['offset'])
            checks += 1
            if stream.read(len(expected)) != expected:
                failures.append('string_offset:' + str(row['offset']))
    payload = {'status': 'conflict' if failures else 'verified_within_scope',
        'checks': checks, 'failures': failures, 'skipped_lossy_strings': skipped,
        'confidence': 'direct byte evidence for checked claims only',
        'limitations': ['No functional equivalence, execution, architecture/entry verification, unpacking or devirtualization.',
                        'Unexamined strings/sections and unvalidated fields remain unverified.']}
    ctx.publish('validation', payload, [header['id'], strings['id']])
    if failures:
        raise ValueError('Independent validation found conflicting evidence')


def analyze(target, state, mode='auto', timeout=120, stop=None):
    if mode not in ('classic', 'semantic', 'hybrid', 'auto'):
        raise ValueError('Unknown analysis mode')
    if mode == 'semantic':
        raise CapabilityUnavailable('Semantic execution requires an isolated trace adapter; not available in phase 1')
    target, state = Path(target).resolve(strict=True), Path(state).absolute()
    for candidate in (state, *(Path(str(state) + suffix) for suffix in ('-journal', '-wal', '-shm'))):
        if candidate.exists() and os.path.samefile(target, candidate):
            raise ValueError('Evidence database or sidecar cannot be the selected target')
    store = EvidenceStore(state)
    try:
        master = MasterOrchestrator(target, store, timeout=timeout, stop=stop)
        master.record('master', 'strategy', {'requested': mode, 'selected': 'classic',
            'reason': 'Phase 1 has trusted static specialists; dynamic analysis remains unavailable',
            'semantic_available': False})
        report = master.run([Task('headers', header_agent, alternative=minimal_header_agent),
                             Task('strings', strings_agent),
                             Task('validator', validation_agent, dependencies=('headers', 'strings'))])
        incomplete = mode == 'hybrid' or any(
            e['kind'] in ('header_observation', 'string_observation') and e['payload'].get('partial')
            for e in report['evidence'])
        report.update(requested_mode=mode, effective_mode='classic', model_used=None,
                      semantic_status='unavailable', partial_observations=incomplete)
        if incomplete and report['status'] == 'completed':
            report['status'] = 'partial'
        master.record('master', 'analysis_finished', {k: report[k] for k in
            ('status', 'requested_mode', 'effective_mode', 'semantic_status', 'partial_observations')})
        report['evidence'] = store.read(master.run_id, master.digest)
        return report
    finally:
        store.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target', type=Path)
    parser.add_argument('--state', type=Path, required=True, help='Private local SQLite evidence file')
    parser.add_argument('--mode', choices=('classic', 'semantic', 'hybrid', 'auto'), default='auto')
    parser.add_argument('--timeout', type=float, default=120)
    parser.add_argument('--durable', action='store_true', help='Opt-in persistent tasks and completion receipts')
    parser.add_argument('--resume', help='Resume a durable run ID with the same target/configuration')
    args = parser.parse_args(argv)
    try:
        if args.durable or args.resume:
            if args.mode not in ('auto','classic'):raise ValueError('Durable entry supports classic/auto static analysis')
            from rea_durable_analysis import analyze_durable
            report=analyze_durable(args.target,args.state,resume=args.resume,timeout=args.timeout)
        else:
            report = analyze(args.target, args.state, args.mode, args.timeout)
    except (OSError, ValueError, RuntimeError) as exc:
        print(json.dumps({'status':'error', 'reason':str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report['status'] == 'completed' else 1


if __name__ == '__main__':
    raise SystemExit(main())
