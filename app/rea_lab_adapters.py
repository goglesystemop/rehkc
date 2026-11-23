"""Unified Windows & Linux analysis tool adapter classification, provenance, and bounded triage bridges.

Standing invariants:
- Never mislabel a merely installed program as an executable/integrated adapter.
- Explicitly classify every Windows and Linux tool into:
    'integrated' | 'installed_not_integrated' | 'unavailable' | 'blocked' | 'health_unknown'
- Enforce authenticated Worker, OS-first context, role-specific permission, trusted install root,
  pinned executable SHA-256, bounded timeout/output limits, and target SHA-256 BEFORE execution.
- Never apply Windows PowerShell/drive-literal adapters on Linux, and never apply POSIX adapters
  on Windows.
"""
import copy
import re

from rea_lab_os_context import (
    check_guest_os_drift,
    guest_os_verification_warnings,
    require_guest_os_adapter,
)
from rea_task_store import RecoveryRequired

_HEX64 = re.compile(r'^[a-f0-9]{64}$')
_SAFE_RIZIN_CMDS = frozenset({'iI', 'iS', 'ii', 'iz', 'afl', 'iE'})

# Authoritative Windows adapter classification table (reusing preinstalled VM116 tools first).
WINDOWS_ADAPTER_SPECS = {
    'powershell': dict(
        integration_state='integrated',
        adapter='lab_terminal_exec',
        adapter_kind='windows_terminal',
        requires_full_intervention=True,
        live_target_execution=False,
    ),
    'cmd': dict(
        integration_state='integrated',
        adapter='lab_terminal_exec',
        adapter_kind='windows_terminal',
        requires_full_intervention=True,
        live_target_execution=False,
    ),
    'x64dbg': dict(
        integration_state='integrated',
        adapter='x64dbg_gui_session1 (User-SID DACL Named Pipe)',
        adapter_kind='windows_x64dbg_gui',
        requires_full_intervention=True,
        live_target_execution=True,
    ),
    'x64dbg_headless': dict(
        integration_state='integrated',
        adapter='x64dbg_headless (W5-A/B owned headless bridge)',
        adapter_kind='windows_x64dbg_headless',
        requires_full_intervention=True,
        live_target_execution=True,
    ),
    'ida': dict(
        integration_state='integrated',
        adapter='ida_mcp (REA-IDA-MCP) + bounded idat.exe',
        adapter_kind='windows_ida_mcp',
        requires_full_intervention=False,
        live_target_execution=False,
    ),
    'capa': dict(
        integration_state='integrated',
        adapter='windows_static_triage (lab_tool_run · LAB geniş)',
        adapter_kind='windows_static_triage',
        requires_full_intervention=True,
        live_target_execution=False,
    ),
    'rizin': dict(
        integration_state='integrated',
        adapter='windows_static_triage (lab_tool_run · LAB geniş)',
        adapter_kind='windows_static_triage',
        requires_full_intervention=True,
        live_target_execution=False,
    ),
    'rz_bin': dict(
        integration_state='integrated',
        adapter='windows_static_triage (lab_tool_run · LAB geniş)',
        adapter_kind='windows_static_triage',
        requires_full_intervention=True,
        live_target_execution=False,
    ),
    'yara': dict(
        integration_state='integrated',
        adapter='windows_static_triage (lab_tool_run · LAB geniş)',
        adapter_kind='windows_static_triage',
        requires_full_intervention=True,
        live_target_execution=False,
    ),
    'strings': dict(
        integration_state='integrated',
        adapter='windows_static_triage (lab_tool_run · LAB geniş)',
        adapter_kind='windows_static_triage',
        requires_full_intervention=True,
        live_target_execution=False,
    ),
    'sigcheck': dict(
        integration_state='integrated',
        adapter='windows_static_triage (lab_tool_run · LAB geniş)',
        adapter_kind='windows_static_triage',
        requires_full_intervention=True,
        live_target_execution=False,
    ),
    'tshark': dict(
        integration_state='integrated',
        adapter='windows_tshark_readonly (offline pcap · LAB geniş)',
        adapter_kind='windows_static_triage',
        requires_full_intervention=True,
        live_target_execution=False,
    ),
    'frida': dict(
        integration_state='integrated',
        adapter='windows_frida_owned (owned fixture / version-only · LAB geniş)',
        adapter_kind='windows_instrumentation_owned',
        requires_full_intervention=True,
        live_target_execution=True,
    ),
    'certutil': dict(
        integration_state='integrated',
        adapter='windows_static_triage (hash/cert · LAB geniş)',
        adapter_kind='windows_static_triage',
        requires_full_intervention=True,
        live_target_execution=False,
    ),
    'python': dict(
        integration_state='integrated',
        adapter='lab_tool_run (LAB geniş)',
        adapter_kind='windows_runtime',
        requires_full_intervention=True,
        live_target_execution=False,
    ),
    'windbg': dict(
        integration_state='installed_not_integrated',
        adapter='keşif-only (WinDbg/CDB adaptörü henüz entegre değil)',
        adapter_kind='discovery_only',
        requires_full_intervention=True,
        live_target_execution=True,
    ),
    'procmon': dict(
        integration_state='installed_not_integrated',
        adapter='keşif-only (Procmon GUI otomasyonu kapalı)',
        adapter_kind='discovery_only',
        requires_full_intervention=True,
        live_target_execution=False,
    ),
    'x32dbg': dict(
        integration_state='installed_not_integrated',
        adapter='keşif-only (32-bit x32dbg GUI eklentisi entegre değil)',
        adapter_kind='discovery_only',
        requires_full_intervention=True,
        live_target_execution=True,
    ),
    'ida_free': dict(
        integration_state='installed_not_integrated',
        adapter='keşif-only (IDA Free başsız/MCP entegrasyonu yok)',
        adapter_kind='discovery_only',
        requires_full_intervention=True,
        live_target_execution=False,
    ),
    'binary_ninja': dict(
        integration_state='installed_not_integrated',
        adapter='keşif-only (Binary Ninja adaptörü henüz entegre değil)',
        adapter_kind='discovery_only',
        requires_full_intervention=True,
        live_target_execution=False,
    ),
    'ghidra': dict(
        integration_state='installed_not_integrated',
        adapter='keşif-only (Windows LAB Ghidra adaptörü henüz entegre değil)',
        adapter_kind='discovery_only',
        requires_full_intervention=True,
        live_target_execution=False,
    ),
}

# Authoritative Linux POSIX adapter classification table (VM114 & general Linux LABs).
LINUX_ADAPTER_SPECS = {
    'file': dict(
        integration_state='integrated',
        adapter='linux_static_file (doğrulanmış Linux Worker · salt-okunur)',
        adapter_kind='linux_static_triage',
        requires_full_intervention=False,
        live_target_execution=False,
    ),
    'readelf': dict(
        integration_state='integrated',
        adapter='linux_static_readelf (doğrulanmış Linux Worker · salt-okunur)',
        adapter_kind='linux_static_triage',
        requires_full_intervention=False,
        live_target_execution=False,
    ),
    'objdump': dict(
        integration_state='integrated',
        adapter='linux_static_objdump (doğrulanmış Linux Worker · salt-okunur)',
        adapter_kind='linux_static_triage',
        requires_full_intervention=False,
        live_target_execution=False,
    ),
    'strings': dict(
        integration_state='integrated',
        adapter='linux_static_strings (doğrulanmış Linux Worker · salt-okunur)',
        adapter_kind='linux_static_triage',
        requires_full_intervention=False,
        live_target_execution=False,
    ),
    'nm': dict(
        integration_state='installed_not_integrated',
        adapter='keşif-only (nm salt-okunur; sembol okuma readelf ile sağlanır)',
        adapter_kind='discovery_only',
        requires_full_intervention=False,
        live_target_execution=False,
    ),
    'radare2': dict(
        integration_state='integrated',
        adapter='linux_static_r2_info / Worker radare (salt-okunur)',
        adapter_kind='linux_static_triage',
        requires_full_intervention=False,
        live_target_execution=False,
    ),
    'rabin2': dict(
        integration_state='integrated',
        adapter='linux_static_r2_info (doğrulanmış Linux Worker · salt-okunur)',
        adapter_kind='linux_static_triage',
        requires_full_intervention=False,
        live_target_execution=False,
    ),
    'rizin': dict(
        integration_state='integrated',
        adapter='linux_static_r2_info (doğrulanmış Linux Worker · salt-okunur)',
        adapter_kind='linux_static_triage',
        requires_full_intervention=False,
        live_target_execution=False,
    ),
    'rz_bin': dict(
        integration_state='integrated',
        adapter='linux_static_r2_info (doğrulanmış Linux Worker · salt-okunur)',
        adapter_kind='linux_static_triage',
        requires_full_intervention=False,
        live_target_execution=False,
    ),
    'yara': dict(
        integration_state='integrated',
        adapter='linux_static_yara (doğrulanmış Linux Worker · salt-okunur)',
        adapter_kind='linux_static_triage',
        requires_full_intervention=False,
        live_target_execution=False,
    ),
    'capa': dict(
        integration_state='installed_not_integrated',
        adapter='keşif-only (Linux capa Worker RPC şeması henüz bağlı değil)',
        adapter_kind='discovery_only',
        requires_full_intervention=False,
        live_target_execution=False,
    ),
    'ghidra_headless': dict(
        integration_state='integrated',
        adapter='Worker ghidra_decompile (doğrulanmış Linux Worker · salt-okunur)',
        adapter_kind='linux_static_triage',
        requires_full_intervention=False,
        live_target_execution=False,
    ),
    'retdec': dict(
        integration_state='integrated',
        adapter='Worker retdec_decompile (doğrulanmış Linux Worker · salt-okunur)',
        adapter_kind='linux_static_triage',
        requires_full_intervention=False,
        live_target_execution=False,
    ),
    'gdb': dict(
        integration_state='installed_not_integrated',
        adapter='keşif-only (canlı debugger ayrı açık yetki olmadan kullanıcı programında çalıştırılmaz)',
        adapter_kind='debugger_authorization_gated',
        requires_full_intervention=True,
        live_target_execution=True,
    ),
    'lldb': dict(
        integration_state='installed_not_integrated',
        adapter='keşif-only (canlı debugger ayrı açık yetki olmadan kullanıcı programında çalıştırılmaz)',
        adapter_kind='debugger_authorization_gated',
        requires_full_intervention=True,
        live_target_execution=True,
    ),
    'ghidra': dict(
        integration_state='installed_not_integrated',
        adapter='keşif-only (Ghidra GUI otomasyonu kapalı; başsız analiz ghidra_headless ile)',
        adapter_kind='discovery_only',
        requires_full_intervention=False,
        live_target_execution=False,
    ),
    'strace': dict(
        integration_state='installed_not_integrated',
        adapter='keşif-only (dinamik izleyici ayrı izin olmadan kullanıcı hedefini çalıştırmaz)',
        adapter_kind='tracer_authorization_gated',
        requires_full_intervention=True,
        live_target_execution=True,
    ),
    'ltrace': dict(
        integration_state='installed_not_integrated',
        adapter='keşif-only (dinamik izleyici ayrı izin olmadan kullanıcı hedefini çalıştırmaz)',
        adapter_kind='tracer_authorization_gated',
        requires_full_intervention=True,
        live_target_execution=True,
    ),
    'frida': dict(
        integration_state='installed_not_integrated',
        adapter='keşif-only (Linux Frida dinamik enstrümantasyonu henüz bağlı değil)',
        adapter_kind='discovery_only',
        requires_full_intervention=True,
        live_target_execution=True,
    ),
    'tshark': dict(
        integration_state='installed_not_integrated',
        adapter='keşif-only (Linux tshark adaptörü henüz bağlı değil)',
        adapter_kind='discovery_only',
        requires_full_intervention=True,
        live_target_execution=False,
    ),
    'floss': dict(
        integration_state='installed_not_integrated',
        adapter='keşif-only (floss adaptörü henüz bağlı değil)',
        adapter_kind='discovery_only',
        requires_full_intervention=False,
        live_target_execution=False,
    ),
    'binwalk': dict(
        integration_state='installed_not_integrated',
        adapter='keşif-only (binwalk adaptörü henüz bağlı değil)',
        adapter_kind='discovery_only',
        requires_full_intervention=False,
        live_target_execution=False,
    ),
    'python3': dict(
        integration_state='installed_not_integrated',
        adapter='keşif-only (sistem çalışma zamanı; serbest komut çalıştırma kapalı)',
        adapter_kind='discovery_only',
        requires_full_intervention=True,
        live_target_execution=False,
    ),
}

WINDOWS_STATIC_TRIAGE_TOOLS = frozenset({
    'strings', 'sigcheck', 'capa', 'rz_bin', 'rizin', 'yara', 'tshark', 'frida', 'certutil',
})


def build_windows_triage_action(
    tool_id,
    *,
    target_path='',
    rules_path='',
    pcap_path='',
    rizin_cmd='iI',
    rz_bin_mode='info',
    min_string_len=6,
    max_packets=64,
    working_dir='',
    timeout_seconds=25,
):
    """Build a strictly typed, bounded, read-only lab_tool_run action for a preinstalled Windows tool.

    Refuses non-integrated tools, arbitrary shell arguments, live packet capture, and arbitrary
    Frida process attachment.
    """
    from rea_lab_tools import validate_windows_literal_path
    if tool_id not in WINDOWS_STATIC_TRIAGE_TOOLS:
        raise ValueError(f'Tool {tool_id!r} is not an integrated bounded Windows triage tool')
    if type(timeout_seconds) is bool or not isinstance(timeout_seconds, int) or not 1 <= timeout_seconds <= 60:
        raise ValueError('timeout_seconds must be an integer in 1..60')
    wd = validate_windows_literal_path(working_dir) if working_dir else ''

    if tool_id == 'strings':
        tgt = validate_windows_literal_path(target_path)
        if type(min_string_len) is bool or not isinstance(min_string_len, int) or not 4 <= min_string_len <= 32:
            raise ValueError('min_string_len must be 4..32')
        args = ['-nobanner', '-n', str(min_string_len), tgt]
    elif tool_id == 'sigcheck':
        tgt = validate_windows_literal_path(target_path)
        args = ['-nobanner', '-q', '-h', tgt]
    elif tool_id == 'capa':
        tgt = validate_windows_literal_path(target_path)
        args = ['-q', tgt]
    elif tool_id == 'rz_bin':
        tgt = validate_windows_literal_path(target_path)
        flag_map = {'info': '-I', 'sections': '-S', 'imports': '-i', 'strings': '-z'}
        if rz_bin_mode not in flag_map:
            raise ValueError('Unsupported rz_bin_mode: ' + str(rz_bin_mode))
        args = [flag_map[rz_bin_mode], tgt]
    elif tool_id == 'rizin':
        tgt = validate_windows_literal_path(target_path)
        if rizin_cmd not in _SAFE_RIZIN_CMDS:
            raise ValueError('Rizin command not in read-only allowlist: ' + str(rizin_cmd))
        args = ['-q', '-e', 'scr.color=0', '-c', rizin_cmd, tgt]
    elif tool_id == 'yara':
        rp = validate_windows_literal_path(rules_path)
        tgt = validate_windows_literal_path(target_path)
        args = ['-s', rp, tgt]
    elif tool_id == 'tshark':
        pp = validate_windows_literal_path(pcap_path)
        if type(max_packets) is bool or not isinstance(max_packets, int) or not 1 <= max_packets <= 500:
            raise ValueError('max_packets must be 1..500')
        args = ['-r', pp, '-c', str(max_packets), '-n']
    elif tool_id == 'frida':
        # Read-only version probe only over lab_tool_run; live Frida instrumentation uses sealed W4-C/W5-A fixture RPC.
        args = ['--version']
    elif tool_id == 'certutil':
        tgt = validate_windows_literal_path(target_path)
        args = ['-hashfile', tgt, 'SHA256']
    else:
        raise ValueError('Unsupported Windows triage tool: ' + str(tool_id))

    return {
        'operation': 'lab_tool_run',
        'tool_id': tool_id,
        'args': args,
        'working_dir': wd,
        'timeout_seconds': timeout_seconds,
    }


def verify_x64dbg_headless_provenance(tool_policy, *, expected_path=None, expected_sha256=None):
    """Verify preinstalled x64dbg headless binary provenance without launching or mutating x64dbg."""
    if not isinstance(tool_policy, dict):
        raise RecoveryRequired('Tool reuse policy missing for x64dbg headless verification')
    gos = tool_policy.get('guest_os')
    require_guest_os_adapter(gos, 'windows_x64dbg_gui')
    sel = (tool_policy.get('selected_debugger') or {}).get('x64dbg_headless') or {}
    path = sel.get('path') or ''
    sha = (sel.get('sha256') or '').lower()
    if not sel.get('available') or not path or not _HEX64.fullmatch(sha):
        raise RecoveryRequired('Preinstalled x64dbg headless executable path or SHA-256 unavailable')
    if expected_path and path.lower() != expected_path.lower():
        raise RecoveryRequired(f'x64dbg headless path mismatch: expected {expected_path!r}, got {path!r}')
    if expected_sha256 and sha != expected_sha256.lower():
        raise RecoveryRequired(f'x64dbg headless SHA-256 mismatch: expected {expected_sha256}, got {sha}')
    return {
        'schema': 'rea.x64dbg-headless-provenance/1',
        'tool_id': 'x64dbg_headless',
        'integration_state': 'integrated',
        'adapter': 'x64dbg_headless (W5-A/B owned headless bridge)',
        'path': path,
        'sha256': sha,
        'reuse_installed': True,
        'no_duplicate_install': True,
        'guest_os_sha256': gos.get('os_identity_sha256'),
    }


class WindowsAnalysisBridge:
    """Hardened operator/durable task bridge over LabInterventionTools, IDA MCP, and x64dbg headless.

    Enforces OS-first, non-stale OS verification, Worker binding, role permission, pinned executable
    SHA-256, and bounded static triage rules before delegating to LabInterventionTools.execute().
    """

    def __init__(self, intervention_tools, *, os_probe=None, max_os_age_seconds=900, pinned_tool_hashes=None):
        self.tools = intervention_tools
        self.os_probe = copy.deepcopy(os_probe) if isinstance(os_probe, dict) else None
        self.max_os_age_seconds = int(max_os_age_seconds)
        self.pinned_tool_hashes = dict(pinned_tool_hashes or {})
        require_guest_os_adapter(self.tools.guest_os_context, 'windows_lab_tools')

    def check_preconditions(self, *, live_guest_os=None, now_utc=None):
        """Fail closed on OS drift, stale OS probe, or non-Windows context."""
        require_guest_os_adapter(self.tools.guest_os_context, 'windows_lab_tools')
        if live_guest_os is not None:
            check_guest_os_drift(self.tools.guest_os_context, live_guest_os)
        if self.os_probe is not None:
            warns = guest_os_verification_warnings(
                self.tools.guest_os_context,
                os_probe=self.os_probe,
                max_age_seconds=self.max_os_age_seconds,
                now_utc=now_utc,
            )
            if any('bayat' in w or 'saat sapması' in w for w in warns):
                raise RecoveryRequired('Refusing Windows tool execution on stale guest OS verification: ' + warns[0])

    def run_static_triage(self, ctx, tool_id, *, now_utc=None, **kwargs):
        """Execute one bounded, read-only Windows static triage tool through LabInterventionTools."""
        spec = WINDOWS_ADAPTER_SPECS.get(tool_id)
        if spec is None or spec['integration_state'] != 'integrated':
            raise RecoveryRequired(
                f'Windows tool {tool_id!r} is not integrated for execution '
                f"(state={(spec or {}).get('integration_state', 'unavailable')})"
            )
        self.check_preconditions(now_utc=now_utc)
        action = build_windows_triage_action(tool_id, **kwargs)
        if tool_id in self.pinned_tool_hashes:
            self.tools.pin_tool_sha256(tool_id, self.pinned_tool_hashes[tool_id])
        return self.tools.execute(ctx, action)
