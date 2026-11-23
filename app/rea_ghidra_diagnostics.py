"""Local projection of REA MCP lifecycle errors, independent of display text."""
import re


KIND = 'ghidra_native_diagnostic'
_TOKENS = {'code','category','provider_id','operation','stage','cleanup','version','runtime','state','status'}
_NUMBERS = {'pid','pgid','exit_code','stdout_bytes','stderr_bytes','major','bits'}
_FLAGS = {'retryable','cleaned','signaled','cancellation_observed','truncated'}
_NESTED = {'error','details','diagnostics','primary_error','cleanup_error','process_cleanup',
           'java_observation','captured_output'}
_LISTS = {'resources','failures','unverified'}


def provider_failure(data):
    """Retain provider-reported lifecycle facts, excluding raw I/O and paths."""
    remaining = 256
    text_remaining = 8192
    limited = False

    def project(node, depth):
        nonlocal remaining, text_remaining, limited
        if not isinstance(node,dict):
            return {}
        if depth > 12 or remaining <= 0:
            limited = True
            return {}
        result = {}
        for key in sorted(_TOKENS | _NUMBERS | _FLAGS | _NESTED | _LISTS | {'signal','reason','diagnostic'}):
            if key not in node:
                continue
            remaining -= 1
            if remaining < 0:
                limited = True
                break
            value = node[key]
            if key in _NESTED:
                result[key] = project(value,depth+1)
            elif key in _LISTS and isinstance(value,list):
                if len(value) > 24:
                    limited = True
                if key == 'resources':
                    result[key] = [item for item in value[:24] if isinstance(item,str)
                        and re.fullmatch(r'(?:pid:[1-9][0-9]{0,9}|process-group:[1-9][0-9]{0,9}|[0-9a-f-]{36})',item)]
                else:
                    result[key] = [project(item,depth+1) for item in value[:24] if isinstance(item,dict)]
            elif key in _NUMBERS and (value is None or type(value) is int):
                result[key] = value
            elif key in _FLAGS and type(value) is bool:
                result[key] = value
            elif key == 'signal' and (value is None or isinstance(value,str) and re.fullmatch(r'SIG[A-Z0-9]{1,12}',value)):
                result[key] = value
            elif key in _TOKENS and isinstance(value,str) and re.fullmatch(r'[A-Za-z0-9_.:+ -]{1,100}',value):
                result[key] = value
            elif key in ('reason','diagnostic') and isinstance(value,str):
                kept = value[:min(2048,text_remaining)]
                text_remaining -= len(kept)
                if len(kept)!=len(value):
                    limited = True
                # Native reason text is useful, but raw captured streams must
                # never evict a nested ownership diagnosis.
                result[key] = kept
        return result

    structured = project(data.get('error'),0)
    return {'schema':'rea.ghidra-native-diagnostic/1','error':structured,
            'projection_limited':limited}
