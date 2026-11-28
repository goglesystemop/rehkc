"""One read-only catalogue GET, using an existing token without refresh."""
import math
import stat
import time
import os
from hmac import compare_digest

from rea_chatgpt import ChatGPTStore, RESOURCE, https_json
from rea_operations import fingerprint


def _snapshot(store, now):
    info = store.directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
        raise ValueError('Unsafe OAuth storage')
    data = store._read()  # Atomic snapshots; no lock creation, chmod or account write.
    binding = store._binding(data, None)
    account = data['accounts'][binding['account_id']]
    expiry = account.get('expires_at')
    token = account.get('access_token')
    if (type(expiry) not in (float, int) or not math.isfinite(expiry) or expiry <= now + 60
            or not isinstance(token, str) or not token or not token.isascii()):
        raise TimeoutError('Existing access token expires too soon')
    return binding, token


def catalogue_preflight(model, effort, *, store=None, get=https_json, clock=time.time):
    """Return sanitized metadata. No grant/accessor here can implicitly refresh."""
    store = store if store is not None else ChatGPTStore()
    result = dict(state='blocked', active_account=False, request_attempts=0, refresh_attempts=0,
                  model=model, reasoning=effort, quota='unknown', account_context='unknown',
                  provider_output_cap='unsupported', provider_input_count='unknown')
    try:
        binding, token = _snapshot(store, clock())
    except TimeoutError:
        return dict(result, active_account=True, reason='existing_token_expired_or_expiring')
    except (ValueError, FileNotFoundError, OSError, KeyError, TypeError):
        return dict(result, reason='active_account_or_scopes_unavailable')
    result.update(active_account=True, account_sha256=fingerprint(binding), request_attempts=1)
    try:
        response = get(RESOURCE + '/models', token=token)
        current, token_after = _snapshot(store, clock())
        if current != binding or not compare_digest(token, token_after):
            return dict(result, reason='account_or_token_changed_during_check')
        rows = response.get('models')
        if not isinstance(rows, list) or len(rows) > 256:
            return dict(result, reason='invalid_catalogue')
        found = [row for row in rows if isinstance(row, dict)
                 and row.get('slug') == model and row.get('visibility') == 'list']
        if len(found) != 1:
            return dict(result, reason='model_missing_or_ambiguous')
        levels = found[0].get('supported_reasoning_levels')
        if not isinstance(levels, list) or len(levels) > 32:
            return dict(result, reason='reasoning_metadata_unavailable')
        supported = sorted({row['effort'] for row in levels if isinstance(row, dict)
                            and row.get('effort') in ('none', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max')})
        result.update(supported_reasoning_levels=supported, catalogue_entry_sha256=fingerprint(found[0]))
        if effort not in supported:
            return dict(result, reason='reasoning_unsupported')
        return dict(result, state='catalogue_verified')
    except (ValueError, TimeoutError, OSError, KeyError, TypeError, AttributeError):
        # Neither provider bodies, token strings nor exception messages are exposed.
        return dict(result, reason='catalogue_or_account_validation_failed')
