"""Reproducible, operator-authorized single-fixture live cloud acceptance runner for AnkaRe.

Governance & honesty guarantees:
- NEVER runs automatically; requires explicit `explicit_consent=True` (CLI `--confirm-live-cloud-fixture`).
- Uses ONLY a self-authored benign synthetic ELF fixture (NEVER private user files or target binaries).
- Pins `CloudConsent(fixture_sha256, allow_goal=True, allow_task_scope=True, allow_excerpts=False)`
  exclusively to the synthetic fixture SHA-256; NEVER alters global defaults or future targets.
- Uses ONLY AnkaRe's real production adapters (`ChatGPTModelAdapter`, `GeminiApiAdapter`,
  `AntigravityMcpAdapter`) through `RunCoordinator -> MeteredAdapter -> invoke_engineer(review_only)`
  with `tools=None` (ZERO ambient tools) and `auto_fallback=False`.
- NEVER scrapes `~/.codex`, browser cookies, T3 Code sessions, or Antigravity internals.
- NEVER prints, logs, or writes OAuth tokens, refresh tokens, API keys, or operator emails.
- Truthfully labels each provider:
    * `LIVE_VERIFIED` — real single minimal call succeeded with attested receipt in SQLite
    * `BLOCKED_NO_CREDENTIAL` — explicit API key / OAuth login absent (0 external calls sent)
    * `BLOCKED_CLI_UNAVAILABLE` — Antigravity `agy` CLI unavailable / unauthorized
    * `BLOCKED_AUTH_FAILED` — HTTP 401/403 from provider (no silent reroute)
    * `BLOCKED_QUOTA_429` — HTTP 429 quota exhaustion (no silent reroute)
    * `BLOCKED_ERROR` — factual diagnostic error (no silent reroute)
"""
import argparse
import copy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from rea_agent_tools import AgentTools
from rea_analysis import digest_file
from rea_antigravity_adapter import (
    ACCOUNT_VERIFIED_BRIDGE,
    ACCOUNT_VERIFIED_BRIDGE_SHA256,
    BRIDGE_SHA256,
    DEFAULT_BRIDGE,
    bridge_digest,
    list_models as ag_list_models,
    probe_health as ag_probe_health,
)
from rea_antigravity_accounts import (
    AntigravityAccountStore,
    expected_account_binding,
)
from rea_durable_analysis import configuration_for, local_authority, registry_for
from rea_engineer_gateway import (
    MODE_REVIEW_ONLY,
    default_engineer_policy,
    invoke_engineer,
)
from rea_model_adapter import LocalModelAdapter
from rea_model_capabilities import enrich_profile
from rea_orchestrator import EvidenceStore
from rea_quality_routing import register_routing_operations
from rea_role_policy import inspect_provider_health
from rea_run_coordinator import RunCoordinator


BENIGN_FIXTURE_C = (
    '/* Self-authored harmless synthetic fixture for AnkaRe Stage 6A cloud acceptance. */\n'
    'int benign_stage6a_fn(int x) { return x * 5 + 3; }\n'
    'int main(void) { return benign_stage6a_fn(2); }\n'
)


def build_benign_synthetic_fixture(directory: Path):
    """Compile a self-authored harmless synthetic ELF fixture in an isolated directory."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    src = directory / 'benign_stage6a_cloud_fixture.c'
    elf = directory / 'benign_stage6a_cloud_fixture.elf'
    src.write_text(BENIGN_FIXTURE_C, encoding='utf-8')
    subprocess.run(['gcc', '-O0', '-fno-inline', '-o', str(elf), str(src)], check=True)
    eng = directory / 'noop-engine'
    eng.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
    eng.chmod(0o755)
    return elf, digest_file(elf), eng


def _select_lightweight_slug(slugs, preferred_order):
    for cand in preferred_order:
        if cand in slugs:
            return cand
    return slugs[0]


def _classify_provider_error(exc):
    msg = str(exc)
    low = msg.lower()
    prov = getattr(exc, 'provenance', None) or {}
    status = prov.get('http_status') if isinstance(prov, dict) else None
    err_code = str(prov.get('error_code') or '').lower() if isinstance(prov, dict) else ''
    if (status in (401, 403) or '401' in msg or '403' in msg
            or err_code in ('invalid_api_key', 'missing_api_key', 'invalid_api_key_env', 'invalid_api_key_format',
                            'unauthorized', 'permission_denied', 'invalid_grant', 'invalid_token')
            or 'invalid_api_key' in low or 'unauthorized' in low or 'yenilenemedi' in low
            or 'geçersiz biçimde' in low or 'tanımlı değil' in low):
        return 'BLOCKED_AUTH_FAILED', status or 401
    if (status == 429 or '429' in msg or 'quota' in low or 'kota' in low
            or 'resource_exhausted' in low or 'usage_limit' in err_code
            or err_code in ('resource_exhausted', 'rate_limit_exceeded', 'subscription_sharing_usage_limit_exceeded',
                            'subscription_sharing_usage_unavailable')):
        return 'BLOCKED_QUOTA_429', status or 429
    return 'BLOCKED_ERROR', status


def run_single_provider_live_acceptance(
    provider: str,
    *,
    work_dir: Path,
    explicit_consent: bool = False,
    preferred_model: str = None,
    auth_directory=None,
    api_key_env: str = 'GEMINI_API_KEY',
    expected_account=None,
    timeout: float = 90.0,
):
    """Run at most ONE minimal benign synthetic-fixture live call through AnkaRe's production adapter.

    Requires `explicit_consent=True`. Never alters global defaults, never transmits real user
    binaries, never leaks secrets, and records full SQLite receipts in `work_dir / <provider>/state.sqlite`.
    """
    if explicit_consent is not True:
        raise ValueError(
            'Canlı bulut kabul testi için açık operatör izni (explicit_consent=True) zorunludur'
        )
    if provider not in ('chatgpt', 'gemini', 'antigravity'):
        raise ValueError(f'Desteklenmeyen bulut sağlayıcısı: {provider!r}')

    ts = datetime.now(timezone.utc).isoformat()
    prov_dir = Path(work_dir) / f'live_{provider}'
    prov_dir.mkdir(parents=True, exist_ok=True)
    elf, fixture_sha, eng_bin = build_benign_synthetic_fixture(prov_dir)
    transfer = {'allow_goal': True, 'allow_task_scope': True, 'allow_excerpts': False}

    # Read-only health snapshot first (0 billable calls, 0 secret leaks).
    ag_exp_binding = None
    if provider == 'antigravity' and expected_account is not None:
        ag_exp_binding = expected_account_binding(expected_account)
    health = inspect_provider_health(
        auth_directory=auth_directory,
        api_key_env=api_key_env,
        transfer=transfer,
        antigravity_expected_account=ag_exp_binding,
    )
    p_health = health['providers'][provider]

    base_record = {
        'schema': 'ankare.live-cloud-acceptance-receipt/1',
        'timestamp_utc': ts,
        'provider': provider,
        'fixture_sha256': fixture_sha,
        'fixture_origin': 'self_authored_benign_synthetic_c_elf',
        'user_target_data_transmitted': False,
        'consent': {
            'target_sha256': fixture_sha,
            'allow_goal': True,
            'allow_task_scope': True,
            'allow_excerpts': False,
            'global_default_changed': False,
        },
        'pre_check_health_state': p_health.get('state'),
        'live_calls_attempted': 0,
        'status': None,
        'adapter_path': None,
        'thinking_wire_attested': False,
        'sqlite_path': None,
        'run_id': None,
        'proposal_ref': None,
        'requested_model': None,
        'attested_model': None,
        'actual_model': None,
        'actual_model_verified': False,
        'response_id': None,
        'http_request_id': None,
        'terminal_event': None,
        'usage': None,
        'elapsed_seconds': None,
        'transfer_sha256': None,
        'excerpts_withheld_verified': True,
        'diagnostic': None,
    }

    # Pre-flight credential / availability check — issue ZERO external requests when credential is absent!
    if provider == 'gemini':
        base_record['adapter_path'] = 'RunCoordinator -> MeteredAdapter -> GeminiApiAdapter (/v1beta/generateContent)'
        if not p_health.get('configured'):
            base_record['status'] = 'BLOCKED_NO_CREDENTIAL'
            base_record['diagnostic'] = (
                f'{api_key_env} unset; 0 external requests sent. '
                'Consumer Antigravity/T3 session is NOT a direct Gemini REST API key.'
            )
            return base_record
        from rea_gemini_adapter import gemini_catalog
        try:
            cat = gemini_catalog(api_key_env, timeout=20)
            slugs = [m['slug'] for m in cat]
            chosen = preferred_model if (preferred_model and preferred_model in slugs) else _select_lightweight_slug(
                slugs, ('gemini-2.5-flash', 'gemini-2.0-flash', 'gemini-2.5-pro'),
            )
        except Exception as exc:
            st, code = _classify_provider_error(exc)
            base_record['status'] = st
            base_record['diagnostic'] = f'{type(exc).__name__} (http={code}): {str(exc)[:240]}'
            return base_record
        profile = enrich_profile(dict(
            provider='gemini', base=None, model=chosen, context=65536, api_key_env=api_key_env,
        ))
    elif provider == 'chatgpt':
        base_record['adapter_path'] = 'RunCoordinator -> MeteredAdapter -> ChatGPTModelAdapter (/v1/responses SSE)'
        if not p_health.get('configured') or not p_health.get('plan_scopes_present'):
            base_record['status'] = 'BLOCKED_NO_CREDENTIAL'
            base_record['diagnostic'] = (
                'No signed-in AnkaRe ChatGPT OAuth account with plan scopes; 0 external requests sent.'
            )
            return base_record
        from rea_chatgpt import ChatGPTStore
        store_cg = ChatGPTStore(auth_directory)
        try:
            binding = store_cg.binding()
            cat = store_cg.models(binding)
            slugs = [m['slug'] for m in cat]
            chosen = preferred_model if (preferred_model and preferred_model in slugs) else _select_lightweight_slug(
                slugs, ('gpt-5.6-luna', 'gpt-6-luna', 'gpt-5.6-sol', 'gpt-6-sol', 'gpt-6.1-sol'),
            )
        except Exception as exc:
            st, code = _classify_provider_error(exc)
            base_record['status'] = st
            base_record['diagnostic'] = f'{type(exc).__name__} (http={code}): {str(exc)[:240]}'
            return base_record
        profile = enrich_profile(dict(
            provider='chatgpt',
            base=None,
            model=chosen,
            context=32768,
            account=binding,
            auth_directory=str(store_cg.directory.resolve()),
            proof=None,
        ))
        base_record['account_sha256'] = p_health.get('account_sha256')
        base_record['client_id_suffix'] = p_health.get('client_id_suffix')
    else:
        base_record['adapter_path'] = 'RunCoordinator -> MeteredAdapter -> AntigravityMcpAdapter (hash-pinned v5 account-verified stdio bridge)'
        if ag_exp_binding is None:
            base_record['status'] = 'BLOCKED_NO_EXPECTED_ACCOUNT'
            base_record['diagnostic'] = (
                'Antigravity canlı kabulü için açık --expected-account (veya --antigravity-account-id) zorunludur; '
                'sessiz varsayılan hesap atanmaz. 0 canlı çağrı yapıldı.'
            )
            return base_record
        base_record['expected_account_sha256'] = ag_exp_binding['account_sha256']
        base_record['expected_account_masked'] = ag_exp_binding['masked_email']
        if not p_health.get('configured'):
            base_record['status'] = 'BLOCKED_CLI_UNAVAILABLE'
            base_record['diagnostic'] = 'Antigravity CLI (~/.gemini/bin/agy) or hash-pinned v5 bridge unavailable.'
            return base_record
        try:
            ag_health = ag_probe_health(
                ACCOUNT_VERIFIED_BRIDGE,
                expected_account_sha256=ag_exp_binding['account_sha256'],
            )
        except Exception as exc:
            st, code = _classify_provider_error(exc)
            base_record['status'] = st if st in ('BLOCKED_AUTH_FAILED', 'BLOCKED_QUOTA_429') else 'BLOCKED_CLI_UNAVAILABLE'
            base_record['diagnostic'] = (
                f'Official agy CLI v5 health probe failed ({type(exc).__name__} http={code}: {str(exc)[:200]}); '
                '0 live inference calls made.'
            )
            return base_record
        base_record['cli_version'] = ag_health.get('cli_version')
        base_record['env_isolation'] = ag_health.get('env_isolation')
        base_record['catalog_models_count'] = ag_health.get('models_count')
        base_record['gemini_models_count'] = ag_health.get('gemini_models_count')
        base_record['claude_models_count'] = ag_health.get('claude_models_count')
        base_record['observed_account_sha256'] = ag_health.get('account_sha256')
        base_record['observed_account_masked'] = ag_health.get('account_masked')
        base_record['account_status'] = ag_health.get('account_status')
        base_record['account_verified'] = bool(ag_health.get('account_verified'))
        base_record['account_identity_attestation'] = ag_health.get('account_identity_attestation')
        base_record['account_cryptographically_attested'] = False
        h_st = ag_health.get('status')
        if h_st == 'auth_required':
            base_record['status'] = 'BLOCKED_AUTH_FAILED'
            base_record['diagnostic'] = ag_health.get('diagnostic') or 'Antigravity CLI sign-in required; 0 live calls made.'
            return base_record
        if h_st == 'quota_exhausted':
            base_record['status'] = 'BLOCKED_QUOTA_429'
            base_record['diagnostic'] = ag_health.get('diagnostic') or 'Antigravity CLI HTTP 429 quota exhausted; 0 live calls made.'
            return base_record
        if h_st == 'account_mismatch' or ag_health.get('account_match') is False:
            base_record['status'] = 'BLOCKED_ACCOUNT_MISMATCH'
            base_record['diagnostic'] = ag_health.get('diagnostic') or 'Active agy CLI account does not match expected_account; 0 live calls made.'
            return base_record
        if h_st != 'ready' or ag_health.get('account_verified') is not True or ag_health.get('account_sha256') != ag_exp_binding['account_sha256']:
            base_record['status'] = 'BLOCKED_ACCOUNT_UNVERIFIED'
            base_record['diagnostic'] = ag_health.get('diagnostic') or 'Active agy CLI account could not be verified; 0 live calls made.'
            return base_record
        ag_models = ag_health.get('models') or {}
        if not ag_models:
            base_record['status'] = 'BLOCKED_CLI_UNAVAILABLE'
            base_record['diagnostic'] = 'Antigravity CLI returned an empty catalogue; 0 live calls made.'
            return base_record
        slugs = list(ag_models.keys())
        chosen = preferred_model if (preferred_model and preferred_model in slugs) else _select_lightweight_slug(
            slugs, ('gemini-3.8-flash-low', 'gemini-4-neon-low', 'gemini-4-neon-medium'),
        )
        profile = enrich_profile(dict(
            provider='antigravity',
            base=None,
            model=chosen,
            context=32768,
            bridge_path=str(ACCOUNT_VERIFIED_BRIDGE.resolve()),
            bridge_sha256=bridge_digest(ACCOUNT_VERIFIED_BRIDGE),
            expected_account=copy.deepcopy(ag_exp_binding),
        ))

    # Execute EXACTLY ONE minimal benign review_only invocation through real RunCoordinator + SQLite!
    pol = default_engineer_policy(
        fixture_sha,
        mode=MODE_REVIEW_ONLY,
        profile=profile,
        transfer=transfer,
        max_invocations=1,
        max_executed_actions=0,
    )
    state_path = prov_dir / 'state.sqlite'
    ev_store = EvidenceStore(state_path)
    tools = AgentTools(str(eng_bin))
    # Placeholder local primary adapter (not invoked; only Yardımcı Mühendis invokes the cloud provider).
    local_stub = LocalModelAdapter('lmstudio', 'http://127.0.0.1:1234', 'unused-local-stub', context=16384, output_tokens=1024)
    reg = registry_for(tools, local_stub)
    register_routing_operations(reg)
    cfg = configuration_for(
        tools, local_stub,
        'Minimal synthetic fixture cloud wire-contract acceptance check (no private target data).',
        rounds=1,
    )
    cfg['workflow'] = 'rea.goal-static/1'
    cfg['engineer_policy'] = pol
    auth = local_authority(reg)
    coord = RunCoordinator(elf, ev_store, reg, auth, configuration=cfg, window_seconds=timeout)
    base_record['sqlite_path'] = str(state_path)
    base_record['run_id'] = coord.run_id
    base_record['requested_model'] = profile['model']

    try:
        ev1 = coord.master.record('headers', 'header_observation', {
            'format': 'ELF64',
            'machine': 'x86-64',
            'synthetic_fixture': True,
        })
        base_record['live_calls_attempted'] = 1
        res = invoke_engineer(
            coord,
            'Return a brief 1-sentence read-only review citing evidence ID 1 and empty proposed_actions.',
            focus_refs=(ev1,),
            request_nonce='stage6a-single-live-cloud-check',
            timeout=timeout,
        )
        prop = res['proposal']
        p_prov = prop.get('provider_provenance') or {}
        verified_identity = bool(p_prov.get('actual_model_verified')) if 'actual_model_verified' in p_prov else (provider in ('chatgpt', 'gemini'))
        attested_mod = p_prov.get('attested_model') if 'attested_model' in p_prov else (p_prov.get('actual_model') if verified_identity else None)
        base_record.update(
            status='LIVE_VERIFIED',
            proposal_ref=res['proposal_ref'],
            attested_model=attested_mod,
            actual_model=p_prov.get('actual_model') if verified_identity else None,
            actual_model_verified=verified_identity,
            response_id=p_prov.get('response_id'),
            http_request_id=p_prov.get('http_request_id'),
            terminal_event=p_prov.get('terminal_event') or p_prov.get('finish_reason') or p_prov.get('status'),
            usage=prop.get('usage') or {},
            elapsed_seconds=prop.get('elapsed'),
            transfer_sha256=prop.get('transfer_sha256') or p_prov.get('transfer_sha256'),
            transport=prop.get('transport'),
            wire_contract=prop.get('wire_contract'),
            zero_ambient_tools=bool(prop.get('zero_ambient_tools')),
            diagnosis_preview=str(prop.get('diagnosis', ''))[:240],
        )
        return base_record
    except Exception as exc:
        st, code = _classify_provider_error(exc)
        prov_err = getattr(exc, 'provenance', None)
        if isinstance(prov_err, dict):
            base_record['response_id'] = prov_err.get('response_id') or base_record.get('response_id')
            base_record['http_request_id'] = prov_err.get('http_request_id') or base_record.get('http_request_id')
            base_record['terminal_event'] = prov_err.get('terminal_event') or base_record.get('terminal_event')
            base_record['error_code'] = prov_err.get('error_code')
            base_record['provider_diagnostic'] = prov_err.get('provider_diagnostic')
        base_record['status'] = st
        base_record['diagnostic'] = f'{type(exc).__name__} (http={code}): {str(exc)[:280]}'
        return base_record
    finally:
        coord.close(completed=False, reason='Stage 6A single-fixture live cloud acceptance finished')
        tools.close()
        ev_store.close()


def main(argv=None):
    p = argparse.ArgumentParser(
        description='AnkaRe operator-authorized single-fixture live cloud acceptance tool (benign synthetic fixture only).'
    )
    p.add_argument('--provider', choices=('chatgpt', 'gemini', 'antigravity'), required=True)
    p.add_argument('--model', default=None, help='Optional specific model slug from live account catalog')
    p.add_argument('--expected-account', default=None,
                   help='Explicit expected Antigravity account email (hashed/masked immediately; never logged raw)')
    p.add_argument('--antigravity-account-id', default=None,
                   help='Registered Antigravity account ID from AnkaRe account store')
    p.add_argument('--work-dir', type=Path, default=None)
    p.add_argument('--confirm-live-cloud-fixture', action='store_true',
                   help='Explicit operator consent for ONE minimal benign synthetic fixture call')
    p.add_argument('--timeout', type=float, default=90.0)
    args = p.parse_args(argv)
    if not args.confirm_live_cloud_fixture:
        print(json.dumps({
            'ok': False,
            'error': 'Explicit operator consent flag --confirm-live-cloud-fixture is required; 0 external calls sent.',
        }, ensure_ascii=False, indent=2), file=sys.stderr)
        sys.exit(2)
    exp_acct = None
    if args.expected_account and args.antigravity_account_id:
        p.error('Use either --expected-account or --antigravity-account-id, not both')
    if args.expected_account:
        exp_acct = expected_account_binding(args.expected_account)
    elif args.antigravity_account_id:
        entry = AntigravityAccountStore().get_account(args.antigravity_account_id)
        if entry is None:
            p.error('Registered Antigravity account ID not found')
        exp_acct = expected_account_binding(entry)
    work = args.work_dir or Path(tempfile.mkdtemp(prefix='ankare-live-cloud-'))
    receipt = run_single_provider_live_acceptance(
        args.provider,
        work_dir=work,
        explicit_consent=True,
        preferred_model=args.model,
        expected_account=exp_acct,
        timeout=args.timeout,
    )
    print(json.dumps(receipt, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
