"""Reviewed Windows-side Session 1 Interactive x64dbg GUI Broker (v1).

Executes on the enrolled Windows LAB VM under C:\\Python313\\python.exe.
Responsibilities:
  - discover: read-only inspection of interactive console Session 1, user SID,
    lock state, installed x64dbg GUI/headless & plugins, Procmon discovery,
    and existing owned/foreign debugger windows (never mutates or launches).
  - start: stages an isolated owned x64dbg GUI copy (zero third-party plugins)
    + reviewed official-SDK Named Pipe plugin + owned benign fixture copy into
    a User-SID-DACL temp dir, launches visible x64dbg GUI into Session 1 via a
    temporary non-persistent LogonType=Interactive scheduled task (immediately
    unregistered), and verifies live pipe + window + SID/Session 1 attestation.
  - session1-launch: runs INSIDE Session 1 to independently prove interactive
    unlocked desktop ("Default"), launch owned x64dbg GUI visibly, verify IPC,
    and capture an independent Session 1 screenshot + window metadata.
  - rpc: verifies live process PID + CreationTime + Session 1 + unlocked state,
    connects over authenticated User-SID-DACL Named Pipe with secret + nonce,
    and executes one strict typed operation.
  - capture: captures an independent Session 1 desktop/window screenshot for
    an already-verified owned debugger session (visual aid only, never proof).
  - stop: verifies owned debugger/debuggee PID + CreationTime, closes owned
    GUI cleanly (never touches foreign x64dbg/IDA/recycled PIDs), checks
    fixture SHA256 unchanged, removes temp dir & verifies zero leftover tasks.
"""
import ctypes
from ctypes import wintypes
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import time

X64DBG_INSTALL_DIR = Path(r'C:\Tools\x64dbg\release\x64')
X64DBG_PLUGINSDK_DIR = Path(r'C:\Tools\x64dbg\pluginsdk')
VCVARS64_BAT = Path(r'C:\Program Files (x86)\Microsoft Visual Studio\2017\BuildTools\VC\Auxiliary\Build\vcvars64.bat')
TEMP_BASE = Path(os.environ.get('LOCALAPPDATA', r'C:\Users\rea-lab\AppData\Local')) / 'Temp'
PLUGIN_CACHE_DIR = TEMP_BASE / 'REA-X64DBG-GUI-PLUGIN-CACHE'
SESSION_PREFIX = 'REA-X64DBG-GUI-'
TASK_PREFIX = 'REA-X64DBG-GUI-TASK-'

PROCMON_PATHS = (
    r'C:\Tools\sysinternals\Procmon64.exe',
    r'C:\Tools\sysinternals\Procmon.exe',
)

# Copy only required GUI runtime files/subdirs from C:\Tools\x64dbg\release\x64 — NEVER third-party plugins.
RUNTIME_SUBDIRS = ('platforms', 'styles', 'iconengines', 'imageformats')
RUNTIME_EXCLUDE_FILES = {'x64dbgpy.dp64', 'dbgchild.dp64', 'ScyllaHideX64DBGPlugin.dp64', 'OllyDumpEx_X64Dbg.dp64'}

kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
user32 = ctypes.WinDLL('user32', use_last_error=True)
wtsapi32 = ctypes.WinDLL('wtsapi32', use_last_error=True)
advapi32 = ctypes.WinDLL('advapi32', use_last_error=True)

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_TERMINATE = 0x0001
SYNCHRONIZE = 0x00100000
WTS_CURRENT_SERVER_HANDLE = wintypes.HANDLE(0)
WTSUserName = 5
WTSDomainName = 7
WTSConnectState = 8
WTSActive = 0
UOI_NAME = 2


class WTS_SESSION_INFOW(ctypes.Structure):
    _fields_ = [
        ('SessionId', wintypes.DWORD),
        ('pWinStationName', wintypes.LPWSTR),
        ('State', ctypes.c_int),
    ]


class RECT(ctypes.Structure):
    _fields_ = [('left', wintypes.LONG), ('top', wintypes.LONG), ('right', wintypes.LONG), ('bottom', wintypes.LONG)]


kernel32.WTSGetActiveConsoleSessionId.restype = wintypes.DWORD
kernel32.ProcessIdToSessionId.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
kernel32.ProcessIdToSessionId.restype = wintypes.BOOL
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL
kernel32.GetProcessTimes.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.FILETIME), ctypes.POINTER(wintypes.FILETIME), ctypes.POINTER(wintypes.FILETIME), ctypes.POINTER(wintypes.FILETIME)]
kernel32.GetProcessTimes.restype = wintypes.BOOL
kernel32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
kernel32.TerminateProcess.restype = wintypes.BOOL
kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
kernel32.WaitForSingleObject.restype = wintypes.DWORD

wtsapi32.WTSEnumerateSessionsW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(ctypes.POINTER(WTS_SESSION_INFOW)), ctypes.POINTER(wintypes.DWORD)]
wtsapi32.WTSEnumerateSessionsW.restype = wintypes.BOOL
wtsapi32.WTSQuerySessionInformationW.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.DWORD)]
wtsapi32.WTSQuerySessionInformationW.restype = wintypes.BOOL
wtsapi32.WTSFreeMemory.argtypes = [ctypes.c_void_p]

user32.OpenInputDesktop.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
user32.OpenInputDesktop.restype = wintypes.HANDLE
user32.CloseDesktop.argtypes = [wintypes.HANDLE]
user32.CloseDesktop.restype = wintypes.BOOL
user32.GetUserObjectInformationW.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
user32.GetUserObjectInformationW.restype = wintypes.BOOL
user32.IsWindow.argtypes = [wintypes.HWND]
user32.IsWindow.restype = wintypes.BOOL
user32.IsWindowVisible.argtypes = [wintypes.HWND]
user32.IsWindowVisible.restype = wintypes.BOOL
user32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(RECT)]
user32.GetWindowRect.restype = wintypes.BOOL
user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
user32.GetWindowTextW.restype = ctypes.c_int
user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
user32.GetClassNameW.restype = ctypes.c_int
user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
user32.GetWindowThreadProcessId.restype = wintypes.DWORD


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def current_sid_and_account():
    r = subprocess.run(['whoami', '/user', '/fo', 'csv', '/nh'], capture_output=True, text=True, timeout=10)
    if r.returncode != 0:
        raise RuntimeError('whoami /user failed')
    line = r.stdout.strip().splitlines()[0]
    parts = [p.strip('"') for p in line.split('","')]
    return parts[1], parts[0]


def current_session_id() -> int:
    sid = wintypes.DWORD(0)
    if not kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(sid)):
        raise OSError('ProcessIdToSessionId failed')
    return int(sid.value)


def get_boot_guid() -> str:
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management') as k:
            pass
    except Exception:
        pass
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SOFTWARE\Microsoft\Cryptography') as k:
            mg, _ = winreg.QueryValueEx(k, 'MachineGuid')
        r = subprocess.run(
            ['powershell', '-NoLogo', '-NoProfile', '-NonInteractive', '-Command',
             "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')"],
            capture_output=True, text=True, timeout=10
        )
        boot = r.stdout.strip()
        return hashlib.sha256((str(mg) + '|' + boot).encode('utf-8')).hexdigest()[:32]
    except Exception:
        return ''


def inspect_process(pid: int):
    h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not h:
        return None
    try:
        cr, ex, kr, us = wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME()
        if not kernel32.GetProcessTimes(h, ctypes.byref(cr), ctypes.byref(ex), ctypes.byref(kr), ctypes.byref(us)):
            return None
        ft = (cr.dwHighDateTime << 32) | cr.dwLowDateTime
        buf = ctypes.create_unicode_buffer(1024)
        sz = wintypes.DWORD(1024)
        exe = buf.value if kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(sz)) else ''
        sess = wintypes.DWORD(0)
        kernel32.ProcessIdToSessionId(int(pid), ctypes.byref(sess))
        return dict(pid=int(pid), created_filetime=int(ft), session_id=int(sess.value), exe_path=exe)
    finally:
        kernel32.CloseHandle(h)


def wts_query_str(session_id: int, info_class: int) -> str:
    ptr = ctypes.c_void_p()
    sz = wintypes.DWORD(0)
    if not wtsapi32.WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session_id, info_class, ctypes.byref(ptr), ctypes.byref(sz)):
        return ''
    try:
        return ctypes.wstring_at(ptr) if ptr.value else ''
    finally:
        wtsapi32.WTSFreeMemory(ptr)


def wts_query_int(session_id: int, info_class: int) -> int:
    ptr = ctypes.c_void_p()
    sz = wintypes.DWORD(0)
    if not wtsapi32.WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session_id, info_class, ctypes.byref(ptr), ctypes.byref(sz)):
        return -1
    try:
        return ctypes.cast(ptr, ctypes.POINTER(ctypes.c_int)).contents.value if ptr.value else -1
    finally:
        wtsapi32.WTSFreeMemory(ptr)


def inspect_console_session():
    user_sid, account = current_sid_and_account()
    active_console_sid = int(kernel32.WTSGetActiveConsoleSessionId())
    sessions = []
    p_info = ctypes.POINTER(WTS_SESSION_INFOW)()
    count = wintypes.DWORD(0)
    if wtsapi32.WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, ctypes.byref(p_info), ctypes.byref(count)):
        try:
            for i in range(int(count.value)):
                row = p_info[i]
                sid = int(row.SessionId)
                uname = wts_query_str(sid, WTSUserName)
                dom = wts_query_str(sid, WTSDomainName)
                sessions.append(dict(
                    session_id=sid,
                    winstation=row.pWinStationName or '',
                    state=int(row.State),
                    username=uname,
                    domain=dom,
                ))
        finally:
            wtsapi32.WTSFreeMemory(p_info)

    import psutil
    logon_ui_pids = []
    explorer_sessions = []
    x64dbg_procs = []
    for proc in psutil.process_iter(['pid', 'name']):
        try:
            nm = (proc.info.get('name') or '').lower()
            pid = int(proc.info['pid'])
            if nm == 'logonui.exe':
                logon_ui_pids.append(pid)
            elif nm == 'explorer.exe':
                info = inspect_process(pid)
                if info:
                    explorer_sessions.append(info['session_id'])
            elif nm in ('x64dbg.exe', 'x32dbg.exe', 'headless.exe'):
                info = inspect_process(pid)
                if info:
                    x64dbg_procs.append(dict(name=nm, **info))
        except Exception:
            continue

    console_row = next((s for s in sessions if s['session_id'] == active_console_sid), None)
    expected_user = account.split('\\')[-1].lower()
    console_active = (
        active_console_sid not in (0, 0xFFFFFFFF)
        and console_row is not None
        and console_row['state'] == WTSActive
        and console_row['username'].lower() == expected_user
        and active_console_sid in explorer_sessions
    )
    locked = bool(logon_ui_pids)
    if not console_active:
        session_state = 'logged_off_or_disconnected'
    elif locked:
        session_state = 'locked'
    else:
        session_state = 'active_unlocked'

    return dict(
        caller_session_id=current_session_id(),
        active_console_session_id=active_console_sid,
        user_sid=user_sid,
        account=account,
        console_user=(console_row['domain'] + '\\' + console_row['username']) if console_row and console_row['username'] else '',
        console_active=console_active,
        session_locked=locked,
        session_state=session_state,
        explorer_session_ids=sorted(set(explorer_sessions)),
        logon_ui_pids=logon_ui_pids,
        running_x64dbg_processes=x64dbg_procs,
        boot_guid=get_boot_guid(),
    )


def list_owned_sessions():
    owned = []
    if TEMP_BASE.exists():
        for d in TEMP_BASE.iterdir():
            if not d.is_dir() or not d.name.startswith(SESSION_PREFIX):
                continue
            st_file = d / 'session_state.json'
            if not st_file.is_file():
                continue
            try:
                st = json.loads(st_file.read_text(encoding='utf-8'))
                pid = st.get('debugger_pid')
                ft = st.get('debugger_created_filetime')
                alive = False
                if isinstance(pid, int) and pid > 0:
                    cur = inspect_process(pid)
                    alive = bool(cur and cur['created_filetime'] == ft and cur['session_id'] == st.get('allowed_session_id'))
                owned.append(dict(
                    session_id_token=st.get('session_token'),
                    session_dir=str(d),
                    debugger_pid=pid,
                    debugger_created_filetime=ft,
                    alive=alive,
                    fixture_path=st.get('owned_fixture_path'),
                    fixture_sha256=st.get('owned_fixture_sha256'),
                    hwnd=st.get('hwnd'),
                    window_title=st.get('window_title'),
                ))
            except Exception:
                continue
    return owned


def do_discover():
    sess = inspect_console_session()
    x64_gui = X64DBG_INSTALL_DIR / 'x64dbg.exe'
    x64_headless = X64DBG_INSTALL_DIR / 'headless.exe'
    plugins_dir = X64DBG_INSTALL_DIR / 'plugins'
    installed_plugins = []
    if plugins_dir.is_dir():
        for p in sorted(plugins_dir.iterdir(), key=lambda x: x.name.lower()):
            if p.is_file() and p.suffix.lower() in ('.dp64', '.dll'):
                installed_plugins.append(dict(name=p.name, size=p.stat().st_size, sha256=sha256_file(p)))
    sdk_ok = (X64DBG_PLUGINSDK_DIR / '_plugins.h').is_file() and (X64DBG_PLUGINSDK_DIR / 'x64dbg.lib').is_file()
    msvc_ok = VCVARS64_BAT.is_file()

    procmon_found = None
    for p in PROCMON_PATHS:
        pp = Path(p)
        if pp.is_file():
            procmon_found = dict(path=str(pp), size=pp.stat().st_size, sha256=sha256_file(pp))
            break

    owned_sessions = list_owned_sessions()
    owned_pids = {(s['debugger_pid'], s['debugger_created_filetime']) for s in owned_sessions if s['alive']}
    foreign_x64dbg = [
        p for p in sess['running_x64dbg_processes']
        if p['name'] == 'x64dbg.exe' and (p['pid'], p['created_filetime']) not in owned_pids
    ]

    gui_ready = (
        sess['session_state'] == 'active_unlocked'
        and x64_gui.is_file()
        and sdk_ok
        and msvc_ok
    )
    reasons = []
    if sess['session_state'] != 'active_unlocked':
        reasons.append('interactive_session_' + sess['session_state'])
    if not x64_gui.is_file():
        reasons.append('x64dbg_gui_missing')
    if not sdk_ok:
        reasons.append('x64dbg_pluginsdk_missing')
    if not msvc_ok:
        reasons.append('msvc_buildtools_missing')
    if foreign_x64dbg:
        reasons.append('foreign_x64dbg_window_detected')

    return dict(
        gui_ready=gui_ready,
        blocked_reasons=reasons,
        session=sess,
        x64dbg_gui=dict(
            available=x64_gui.is_file(),
            path=str(x64_gui),
            sha256=sha256_file(x64_gui) if x64_gui.is_file() else None,
            plugins_count=len(installed_plugins),
            installed_plugins=installed_plugins,
            x64dbg_automate_installed=any('automate' in p['name'].lower() for p in installed_plugins),
            official_sdk_available=sdk_ok,
            msvc_available=msvc_ok,
            ipc_backend='official_sdk_sid_dacl_named_pipe',
        ),
        x64dbg_headless=dict(
            available=x64_headless.is_file(),
            path=str(x64_headless),
            sha256=sha256_file(x64_headless) if x64_headless.is_file() else None,
            policy='preferred_for_non_interactive_W5A_W5B',
        ),
        procmon_discovery=dict(
            available=procmon_found is not None,
            automation_implemented=False,
            note='Secondary discovery only; Procmon GUI automation not enabled in x64dbg MVP',
            binary=procmon_found,
        ),
        owned_sessions=owned_sessions,
        foreign_x64dbg_processes=foreign_x64dbg,
        user_interaction_conflict=bool(foreign_x64dbg),
    )


def set_private_dacl(path: Path, user_sid: str):
    subprocess.run(
        ['icacls', str(path), '/inheritance:r', '/grant:r', f'*{user_sid}:(OI)(CI)F'],
        check=True, capture_output=True, text=True, timeout=15
    )


def ensure_compiled_plugin(plugin_cpp_text: str, user_sid: str) -> tuple[Path, str]:
    src_sha = hashlib.sha256(plugin_cpp_text.encode('utf-8')).hexdigest()
    sdk_sha = sha256_file(X64DBG_PLUGINSDK_DIR / 'x64dbg.lib')
    cache_key = hashlib.sha256(f'{src_sha}|{sdk_sha}'.encode('utf-8')).hexdigest()[:16]
    PLUGIN_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    set_private_dacl(PLUGIN_CACHE_DIR, user_sid)
    build_dir = PLUGIN_CACHE_DIR / cache_key
    dll_path = build_dir / 'rea_x64dbg_gui_ipc.dp64'
    meta_path = build_dir / 'build_meta.json'
    if dll_path.is_file() and meta_path.is_file():
        meta = json.loads(meta_path.read_text(encoding='utf-8'))
        actual = sha256_file(dll_path)
        if meta.get('plugin_sha256') == actual and meta.get('source_sha256') == src_sha:
            return dll_path, actual

    build_dir.mkdir(parents=True, exist_ok=True)
    cpp_path = build_dir / 'rea_x64dbg_gui_plugin_v1.cpp'
    cpp_path.write_text(plugin_cpp_text, encoding='utf-8')
    bat_path = build_dir / 'build_plugin.cmd'
    bat_path.write_text(
        f'@echo off\r\n'
        f'call "{VCVARS64_BAT}" >nul || exit /b 1\r\n'
        f'cl /nologo /O2 /EHsc /LD /MD /I "{X64DBG_PLUGINSDK_DIR}" "{cpp_path}" '
        f'/Fe:"{dll_path}" /Fo:"{build_dir}\\plugin.obj" '
        f'/link /LIBPATH:"{X64DBG_PLUGINSDK_DIR}" x64dbg.lib x64bridge.lib advapi32.lib user32.lib bcrypt.lib\r\n',
        encoding='ascii',
    )
    r = subprocess.run(['cmd.exe', '/d', '/c', str(bat_path)], capture_output=True, text=True, timeout=90)
    if r.returncode != 0 or not dll_path.is_file():
        raise RuntimeError('Plugin compile failed: ' + (r.stdout + '\n' + r.stderr)[-1200:])
    actual = sha256_file(dll_path)
    meta_path.write_text(json.dumps(dict(
        source_sha256=src_sha, sdk_lib_sha256=sdk_sha, plugin_sha256=actual,
        built_utc=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
    ), indent=2), encoding='utf-8')
    return dll_path, actual


def pipe_call(pipe_name: str, payload: dict, timeout_s: float = 15.0) -> dict:
    raw = json.dumps(payload, separators=(',', ':')).encode('utf-8')
    deadline = time.monotonic() + timeout_s
    last_err = None
    while time.monotonic() < deadline:
        try:
            import win32file, win32pipe, pywintypes
            h = win32file.CreateFile(
                pipe_name,
                win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                0, None, win32file.OPEN_EXISTING, 0, None
            )
            try:
                win32pipe.SetNamedPipeHandleState(h, win32pipe.PIPE_READMODE_MESSAGE, None, None)
                win32file.WriteFile(h, raw)
                _, data = win32file.ReadFile(h, 65536)
                return json.loads(data.decode('utf-8'))
            finally:
                win32file.CloseHandle(h)
        except Exception as exc:
            last_err = exc
            time.sleep(0.15)
    raise TimeoutError(f'Named pipe call failed ({pipe_name}): {last_err}')


def register_and_run_interactive_task(task_name: str, python_exe: str, script_path: str, args_list: list, account: str):
    if not re.fullmatch(r'REA-X64DBG-GUI-TASK-[a-f0-9]{12,32}', task_name):
        raise ValueError('Invalid interactive task name')
    arg_str = subprocess.list2cmdline([script_path, *args_list])
    ps = (
        "$ErrorActionPreference='Stop';"
        f"$a=New-ScheduledTaskAction -Execute '{python_exe}' -Argument '{arg_str.replace(chr(39), chr(39)*2)}';"
        f"$p=New-ScheduledTaskPrincipal -UserId '{account}' -LogonType Interactive -RunLevel Highest;"
        "$s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 2);"
        f"Register-ScheduledTask -TaskName '{task_name}' -Action $a -Principal $p -Settings $s -Force | Out-Null;"
        f"Start-ScheduledTask -TaskName '{task_name}';"
    )
    r = subprocess.run(['powershell', '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', ps],
                       capture_output=True, text=True, timeout=25)
    if r.returncode != 0:
        raise RuntimeError('Interactive task launch failed: ' + (r.stderr or r.stdout)[-600:])


def unregister_interactive_task(task_name: str):
    ps = (
        f"if (Get-ScheduledTask -TaskName '{task_name}' -ErrorAction SilentlyContinue) {{"
        f" Stop-ScheduledTask -TaskName '{task_name}' -ErrorAction SilentlyContinue;"
        f" Unregister-ScheduledTask -TaskName '{task_name}' -Confirm:$false -ErrorAction SilentlyContinue }}"
    )
    subprocess.run(['powershell', '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', ps],
                   capture_output=True, text=True, timeout=15)


def list_leftover_gui_tasks():
    ps = (
        "@(Get-ScheduledTask -ErrorAction SilentlyContinue | "
        "Where-Object { $_.TaskName -like 'REA-X64DBG-GUI-TASK-*' } | "
        "ForEach-Object { $_.TaskName }) | ConvertTo-Json -Compress"
    )
    r = subprocess.run(['powershell', '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', ps],
                       capture_output=True, text=True, timeout=15)
    txt = r.stdout.strip()
    if not txt or txt == 'null':
        return []
    val = json.loads(txt)
    return [val] if isinstance(val, str) else list(val)


def get_input_desktop_name() -> str:
    h = user32.OpenInputDesktop(0, False, 0x0001)
    if not h:
        return ''
    try:
        buf = ctypes.create_unicode_buffer(256)
        needed = wintypes.DWORD(0)
        if user32.GetUserObjectInformationW(h, UOI_NAME, buf, ctypes.sizeof(buf), ctypes.byref(needed)):
            return buf.value
        return ''
    finally:
        user32.CloseDesktop(h)


def capture_window_screenshot(hwnd: int, out_png: Path):
    from PIL import Image, ImageGrab
    import win32gui, win32ui
    rc = RECT()
    fg_hwnd = int(user32.GetForegroundWindow())
    if hwnd and user32.IsWindow(hwnd) and user32.IsWindowVisible(hwnd) and user32.GetWindowRect(hwnd, ctypes.byref(rc)):
        w = max(1, int(rc.right - rc.left))
        h = max(1, int(rc.bottom - rc.top))
        try:
            hwnd_dc = win32gui.GetWindowDC(hwnd)
            mfc_dc = win32ui.CreateDCFromHandle(hwnd_dc)
            save_dc = mfc_dc.CreateCompatibleDC()
            bmp = win32ui.CreateBitmap()
            bmp.CreateCompatibleBitmap(mfc_dc, w, h)
            save_dc.SelectObject(bmp)
            # PW_RENDERFULLCONTENT (2) renders our owned Qt5 x64dbg GUI window directly without touching unrelated OS windows
            ok = ctypes.windll.user32.PrintWindow(hwnd, save_dc.GetSafeHdc(), 2)
            if not ok:
                ok = ctypes.windll.user32.PrintWindow(hwnd, save_dc.GetSafeHdc(), 0)
            bmpinfo = bmp.GetInfo()
            bmpstr = bmp.GetBitmapBits(True)
            img = Image.frombuffer('RGB', (bmpinfo['bmWidth'], bmpinfo['bmHeight']), bmpstr, 'raw', 'BGRX', 0, 1)
            win32gui.DeleteObject(bmp.GetHandle())
            save_dc.DeleteDC()
            mfc_dc.DeleteDC()
            win32gui.ReleaseDC(hwnd, hwnd_dc)
            if ok:
                img.save(str(out_png), format='PNG')
                return dict(
                    path=str(out_png),
                    sha256=sha256_file(out_png),
                    size_bytes=out_png.stat().st_size,
                    image_size=[img.width, img.height],
                    window_rect=[rc.left, rc.top, rc.right, rc.bottom],
                    capture_method='PrintWindow_PW_RENDERFULLCONTENT',
                    foreground_hwnd=fg_hwnd,
                    is_foreground=(fg_hwnd == hwnd),
                )
        except Exception:
            pass
    img = ImageGrab.grab(all_screens=False)
    img.save(str(out_png), format='PNG')
    return dict(
        path=str(out_png),
        sha256=sha256_file(out_png),
        size_bytes=out_png.stat().st_size,
        image_size=[img.width, img.height],
        window_rect=[rc.left, rc.top, rc.right, rc.bottom],
        capture_method='ImageGrab_fallback',
        foreground_hwnd=fg_hwnd,
        is_foreground=(fg_hwnd == hwnd),
    )


def do_session1_launch(session_dir_str: str):
    """Runs INSIDE Interactive Session 1 via temporary scheduled task."""
    session_dir = Path(session_dir_str)
    result_file = session_dir / 'launch_result.json'
    try:
        my_sess = current_session_id()
        desk = get_input_desktop_name()
        user_sid, account = current_sid_and_account()
        cfg = json.loads((session_dir / 'plugin_config.json').read_text(encoding='utf-8'))

        if my_sess == 0 or my_sess != int(cfg['allowed_session_id']):
            raise RuntimeError(f'Not in expected interactive session (got {my_sess}, expected {cfg["allowed_session_id"]})')
        if desk.lower() != 'default':
            raise RuntimeError(f'Interactive desktop is locked or non-Default (desktop="{desk}")')
        if user_sid != cfg['allowed_sid']:
            raise RuntimeError(f'Session user SID mismatch (got {user_sid})')

        x64_exe = session_dir / 'runtime' / 'x64dbg.exe'
        userdir = session_dir / 'userdir'
        userdir.mkdir(parents=True, exist_ok=True)
        # Pre-seed minimal x64dbg.ini to avoid first-run interactive dialogs
        ini = userdir / 'x64dbg.ini'
        if not ini.exists():
            ini.write_text('[Misc]\nNoDialog=1\nSkipInt3Stepping=0\n', encoding='utf-8')

        env = os.environ.copy()
        env['REA_X64DBG_GUI_CFG'] = str(session_dir / 'plugin_config.json')
        proc = subprocess.Popen(
            [str(x64_exe), '-userdir', str(userdir)],
            cwd=str(session_dir / 'runtime'),
            env=env,
            creationflags=0,
        )
        proc_info = inspect_process(proc.pid)
        if not proc_info or proc_info['session_id'] != my_sess:
            raise RuntimeError('Spawned x64dbg process did not stay in interactive Session 1')

        # Wait for authenticated Named Pipe + visible HWND
        nonce = secrets.token_hex(16)
        reply = None
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f'x64dbg GUI exited prematurely with code {proc.returncode}')
            try:
                cand = pipe_call(cfg['pipe_name'], dict(secret=cfg['session_secret'], nonce=nonce, op='status'), timeout_s=2.0)
                if cand.get('ok') and cand.get('nonce') == nonce and cand.get('debugger', {}).get('window_visible'):
                    reply = cand
                    break
            except Exception:
                time.sleep(0.25)
        if reply is None:
            raise TimeoutError('Owned x64dbg GUI did not report visible window over authenticated Named Pipe')

        time.sleep(0.6)
        # Re-read status and capture independent Session 1 screenshot + window metadata
        nonce2 = secrets.token_hex(16)
        reply = pipe_call(cfg['pipe_name'], dict(secret=cfg['session_secret'], nonce=nonce2, op='status'), timeout_s=5.0)
        dbg = reply['debugger']
        hwnd = int(dbg['hwnd'])
        cls_buf = ctypes.create_unicode_buffer(256)
        title_buf = ctypes.create_unicode_buffer(512)
        owner_pid = wintypes.DWORD(0)
        owner_tid = int(user32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner_pid))) if hwnd else 0
        if hwnd:
            user32.GetClassNameW(hwnd, cls_buf, 256)
            user32.GetWindowTextW(hwnd, title_buf, 512)

        ev_dir = session_dir / 'evidence'
        ev_dir.mkdir(parents=True, exist_ok=True)
        shot = capture_window_screenshot(hwnd, ev_dir / 'gui_started.png')

        out = dict(
            ok=True,
            launcher_session_id=my_sess,
            launcher_desktop=desk,
            launcher_user_sid=user_sid,
            launcher_account=account,
            debugger_pid=int(proc.pid),
            debugger_created_filetime=int(proc_info['created_filetime']),
            debugger_exe_path=proc_info['exe_path'],
            window_meta=dict(
                hwnd=hwnd,
                class_name=cls_buf.value,
                title=title_buf.value,
                visible=bool(user32.IsWindowVisible(hwnd)) if hwnd else False,
                rect=dbg.get('window_rect'),
                owner_pid=int(owner_pid.value),
                owner_tid=owner_tid,
            ),
            ipc_status=reply,
            screenshot=shot,
        )
        result_file.write_text(json.dumps(out, indent=2), encoding='utf-8')
    except Exception as exc:
        result_file.write_text(json.dumps(dict(ok=False, error=f'{type(exc).__name__}: {exc}')), encoding='utf-8')


def do_session1_screenshot(session_dir_str: str, label: str):
    session_dir = Path(session_dir_str)
    out_meta = session_dir / f'shot_{label}.json'
    try:
        my_sess = current_session_id()
        desk = get_input_desktop_name()
        if my_sess == 0 or desk.lower() != 'default':
            raise RuntimeError(f'Desktop unavailable/locked (session={my_sess}, desktop="{desk}")')
        st = json.loads((session_dir / 'session_state.json').read_text(encoding='utf-8'))
        hwnd = int(st.get('hwnd') or 0)
        ev_dir = session_dir / 'evidence'
        ev_dir.mkdir(parents=True, exist_ok=True)
        shot = capture_window_screenshot(hwnd, ev_dir / f'{label}.png')
        out_meta.write_text(json.dumps(dict(ok=True, session_id=my_sess, desktop=desk, screenshot=shot), indent=2), encoding='utf-8')
    except Exception as exc:
        out_meta.write_text(json.dumps(dict(ok=False, error=f'{type(exc).__name__}: {exc}')), encoding='utf-8')


def stage_benign_fixture(fixture_dir: Path, fixture_c_source: str | None, source_fixture_path: str | None) -> tuple[Path, str]:
    fixture_dir.mkdir(parents=True, exist_ok=True)
    dst = fixture_dir / 'owned_benign_fixture.exe'
    if source_fixture_path:
        src = Path(source_fixture_path)
        if not src.is_file():
            raise FileNotFoundError('Source fixture file missing: ' + str(src))
        shutil.copy2(src, dst)
        return dst, sha256_file(dst)
    if not fixture_c_source:
        raise ValueError('Either fixture_c_source or source_fixture_path required')
    c_path = fixture_dir / 'fixture.c'
    c_path.write_text(fixture_c_source, encoding='utf-8')
    bat_path = fixture_dir / 'build_fixture.cmd'
    bat_path.write_text(
        f'@echo off\r\n'
        f'call "{VCVARS64_BAT}" >nul || exit /b 1\r\n'
        f'cl /nologo /Od /GS- "{c_path}" /Fe:"{dst}" /Fo:"{fixture_dir}\\fixture.obj" /link kernel32.lib\r\n',
        encoding='ascii',
    )
    r = subprocess.run(['cmd.exe', '/d', '/c', str(bat_path)], capture_output=True, text=True, timeout=60)
    if r.returncode != 0 or not dst.is_file():
        raise RuntimeError('Fixture compile failed: ' + (r.stdout + '\n' + r.stderr)[-800:])
    return dst, sha256_file(dst)


def do_start(req: dict):
    disc = do_discover()
    if not disc['gui_ready']:
        raise RuntimeError('Interactive x64dbg GUI not ready: ' + ','.join(disc['blocked_reasons']))
    if disc['user_interaction_conflict'] and not req.get('allow_coexist_with_foreign_x64dbg', False):
        raise RuntimeError('Refused: unrelated user x64dbg window is currently open (no automatic takeover)')

    sess = disc['session']
    user_sid = sess['user_sid']
    account = sess['account']
    console_sid = int(sess['active_console_session_id'])

    plugin_cpp = req.get('plugin_cpp')
    if not isinstance(plugin_cpp, str) or len(plugin_cpp) < 200:
        raise ValueError('Reviewed plugin_cpp source required')
    dll_cache_path, plugin_sha = ensure_compiled_plugin(plugin_cpp, user_sid)

    session_token = secrets.token_hex(12)
    session_secret = secrets.token_hex(32)
    pipe_name = r'\\.\pipe\REA-X64DBG-GUI-' + session_token
    session_dir = TEMP_BASE / (SESSION_PREFIX + session_token)
    session_dir.mkdir(parents=True, exist_ok=False)
    set_private_dacl(session_dir, user_sid)

    # Stage isolated x64dbg GUI runtime (NO third-party plugins!)
    rt_dir = session_dir / 'runtime'
    rt_dir.mkdir(parents=True, exist_ok=True)
    for item in X64DBG_INSTALL_DIR.iterdir():
        if item.is_file() and item.name not in RUNTIME_EXCLUDE_FILES:
            shutil.copy2(item, rt_dir / item.name)
    for sub in RUNTIME_SUBDIRS:
        sdir = X64DBG_INSTALL_DIR / sub
        if sdir.is_dir():
            shutil.copytree(sdir, rt_dir / sub)
    plugins_dir = rt_dir / 'plugins'
    plugins_dir.mkdir(parents=True, exist_ok=True)
    staged_plugin = plugins_dir / 'rea_x64dbg_gui_ipc.dp64'
    shutil.copy2(dll_cache_path, staged_plugin)
    assert sha256_file(staged_plugin) == plugin_sha

    # Stage independent benign test fixture copy inside session_dir
    fixture_path, fixture_sha = stage_benign_fixture(
        session_dir / 'fixture',
        req.get('fixture_c_source'),
        req.get('source_fixture_path'),
    )
    expected_fixture_sha = req.get('expected_fixture_sha256')
    if expected_fixture_sha and fixture_sha != expected_fixture_sha:
        shutil.rmtree(session_dir, ignore_errors=True)
        raise RuntimeError('Staged benign fixture SHA256 mismatch')

    x64_staged = rt_dir / 'x64dbg.exe'
    x64_sha = sha256_file(x64_staged)

    plugin_cfg = dict(
        pipe_name=pipe_name,
        session_secret=session_secret,
        session_token=session_token,
        allowed_sid=user_sid,
        allowed_session_id=console_sid,
        owned_fixture_path=str(fixture_path),
        owned_fixture_sha256=fixture_sha,
    )
    (session_dir / 'plugin_config.json').write_text(json.dumps(plugin_cfg, indent=2), encoding='utf-8')

    task_name = TASK_PREFIX + session_token
    try:
        register_and_run_interactive_task(
            task_name, sys.executable, str(Path(__file__).resolve()),
            ['session1-launch', str(session_dir)], account
        )
        result_file = session_dir / 'launch_result.json'
        deadline = time.monotonic() + 28.0
        while time.monotonic() < deadline and not result_file.is_file():
            time.sleep(0.25)
        if not result_file.is_file():
            raise TimeoutError('Session 1 interactive launcher timed out')
        launch = json.loads(result_file.read_text(encoding='utf-8'))
        if not launch.get('ok'):
            raise RuntimeError('Session 1 launch failed: ' + str(launch.get('error')))
    finally:
        unregister_interactive_task(task_name)

    leftover = list_leftover_gui_tasks()
    dbg = launch['ipc_status']['debugger']
    if int(dbg['pid']) != int(launch['debugger_pid']) or int(dbg['created_filetime']) != int(launch['debugger_created_filetime']):
        raise RuntimeError('Debugger PID/birth-time mismatch between launcher and plugin IPC')
    if int(dbg['session_id']) != console_sid or dbg['user_sid'] != user_sid:
        raise RuntimeError('Debugger Session 1 or User SID attestation mismatch')
    if dbg['plugin_sha256'] != plugin_sha:
        raise RuntimeError('Loaded plugin SHA256 mismatch')

    state = dict(
        schema='rea.x64dbg-gui-session-state/1',
        session_token=session_token,
        session_dir=str(session_dir),
        pipe_name=pipe_name,
        session_secret=session_secret,
        allowed_sid=user_sid,
        allowed_session_id=console_sid,
        boot_guid=sess['boot_guid'],
        debugger_pid=int(dbg['pid']),
        debugger_created_filetime=int(dbg['created_filetime']),
        debugger_exe_path=str(x64_staged),
        debugger_exe_sha256=x64_sha,
        plugin_path=str(staged_plugin),
        plugin_sha256=plugin_sha,
        owned_fixture_path=str(fixture_path),
        owned_fixture_sha256=fixture_sha,
        hwnd=int(dbg['hwnd']),
        window_title=dbg['window_title'],
        started_utc=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
    )
    (session_dir / 'session_state.json').write_text(json.dumps(state, indent=2), encoding='utf-8')

    # Do NOT return session_secret in public response — keep secret strictly in private session_state.json on VM116!
    public_state = {k: v for k, v in state.items() if k != 'session_secret'}
    return dict(
        session=public_state,
        launcher=dict(
            session_id=launch['launcher_session_id'],
            desktop=launch['launcher_desktop'],
            user_sid=launch['launcher_user_sid'],
            account=launch['launcher_account'],
        ),
        window_meta=launch['window_meta'],
        debugger=dbg,
        debuggee=launch['ipc_status']['debuggee'],
        screenshot=launch['screenshot'],
        leftover_tasks=leftover,
    )


def _load_and_verify_session(session_token: str) -> tuple[Path, dict]:
    if not re.fullmatch(r'[a-f0-9]{16,32}', session_token):
        raise ValueError('Invalid session_token')
    session_dir = TEMP_BASE / (SESSION_PREFIX + session_token)
    st_file = session_dir / 'session_state.json'
    if not st_file.is_file():
        raise FileNotFoundError('Owned GUI debugger session not found')
    st = json.loads(st_file.read_text(encoding='utf-8'))

    sess = inspect_console_session()
    if sess['session_state'] != 'active_unlocked':
        raise RuntimeError('Interactive Session 1 is no longer active/unlocked: ' + sess['session_state'])
    if sess['user_sid'] != st['allowed_sid'] or sess['active_console_session_id'] != st['allowed_session_id']:
        raise RuntimeError('Interactive Session 1 SID or session ID changed')

    cur = inspect_process(st['debugger_pid'])
    if (cur is None
            or cur['created_filetime'] != st['debugger_created_filetime']
            or cur['session_id'] != st['allowed_session_id']
            or cur['exe_path'].casefold() != st['debugger_exe_path'].casefold()):
        raise RuntimeError('Owned debugger process lost or PID reused (birth-time/image mismatch)')

    # Verify fixture SHA256 unchanged on disk
    fx_path = Path(st['owned_fixture_path'])
    if not fx_path.is_file() or sha256_file(fx_path) != st['owned_fixture_sha256']:
        raise RuntimeError('Owned fixture missing or SHA256 changed on disk')

    return session_dir, st


def do_rpc(req: dict):
    session_token = str(req.get('session_token', ''))
    ipc_op = str(req.get('ipc_op', ''))
    allowed_ops = {
        'status', 'load_fixture', 'pause', 'set_breakpoint', 'remove_breakpoint',
        'step_into', 'step_over', 'continue', 'read_registers', 'read_memory', 'read_disassembly',
    }
    if ipc_op not in allowed_ops:
        raise ValueError('IPC operation not allowlisted: ' + ipc_op)
    session_dir, st = _load_and_verify_session(session_token)
    nonce = secrets.token_hex(16)
    payload = dict(secret=st['session_secret'], nonce=nonce, op=ipc_op)
    for k in ('address', 'rva', 'size', 'count', 'timeout_ms'):
        if k in req and req[k] is not None:
            payload[k] = req[k]
    reply = pipe_call(st['pipe_name'], payload, timeout_s=float(req.get('pipe_timeout_s', 20.0)))
    if reply.get('nonce') != nonce or reply.get('session_token') != session_token:
        raise RuntimeError('IPC response nonce or session_token mismatch')
    dbg = reply.get('debugger') or {}
    if (int(dbg.get('pid', -1)) != st['debugger_pid']
            or int(dbg.get('created_filetime', -1)) != st['debugger_created_filetime']
            or int(dbg.get('session_id', -1)) != st['allowed_session_id']
            or dbg.get('user_sid') != st['allowed_sid']
            or dbg.get('plugin_sha256') != st['plugin_sha256']):
        raise RuntimeError('IPC debugger attestation mismatch')
    if not reply.get('ok'):
        raise RuntimeError('x64dbg GUI plugin refused operation: ' + str(reply.get('error')))

    # Persist observed debuggee identity for ownership-verified cleanup
    dbgee = reply.get('debuggee') or {}
    if dbgee.get('is_debugging') and int(dbgee.get('pid', 0)) > 0:
        if dbgee.get('exe_path', '').casefold() != st['owned_fixture_path'].casefold():
            raise RuntimeError('Debuggee image path does not match owned benign fixture')
        st['last_debuggee_pid'] = int(dbgee['pid'])
        st['last_debuggee_created_filetime'] = int(dbgee['created_filetime'])
        st['last_module_base'] = dbgee.get('module_base')
        (session_dir / 'session_state.json').write_text(json.dumps(st, indent=2), encoding='utf-8')

    shot_info = None
    if req.get('capture_screenshot'):
        label = re.sub(r'[^A-Za-z0-9_-]', '_', str(req.get('screenshot_label', ipc_op)))[:32]
        task_name = TASK_PREFIX + secrets.token_hex(8)
        try:
            register_and_run_interactive_task(
                task_name, sys.executable, str(Path(__file__).resolve()),
                ['session1-screenshot', str(session_dir), label],
                inspect_console_session()['account'],
            )
            out_meta = session_dir / f'shot_{label}.json'
            deadline = time.monotonic() + 12.0
            while time.monotonic() < deadline and not out_meta.is_file():
                time.sleep(0.2)
            if out_meta.is_file():
                shot_info = json.loads(out_meta.read_text(encoding='utf-8'))
        finally:
            unregister_interactive_task(task_name)

    return dict(
        session_token=session_token,
        ipc_op=ipc_op,
        debugger=dbg,
        debuggee=dbgee,
        data=reply.get('data') or {},
        fixture_sha256=st['owned_fixture_sha256'],
        debugger_exe_sha256=st['debugger_exe_sha256'],
        plugin_sha256=st['plugin_sha256'],
        screenshot=shot_info,
    )


def terminate_verified_process(pid: int, expected_ft: int, expected_exe: str) -> dict:
    if not pid or pid <= 0 or not expected_ft:
        return dict(pid=pid, already_exited=True, verified_exited=True, forced=False)
    cur = inspect_process(pid)
    if cur is None:
        return dict(pid=pid, already_exited=True, verified_exited=True, forced=False)
    if cur['created_filetime'] != expected_ft or cur['exe_path'].casefold() != expected_exe.casefold():
        # NEVER terminate a recycled PID or foreign process!
        return dict(pid=pid, already_exited=True, verified_exited=True, forced=False, pid_reused_protected=True)
    h = kernel32.OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not h:
        return dict(pid=pid, already_exited=True, verified_exited=True, forced=False)
    try:
        # Re-verify birth time on the held handle before terminating
        cr, ex, kr, us = wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME()
        if not kernel32.GetProcessTimes(h, ctypes.byref(cr), ctypes.byref(ex), ctypes.byref(kr), ctypes.byref(us)):
            return dict(pid=pid, already_exited=True, verified_exited=True, forced=False)
        if ((cr.dwHighDateTime << 32) | cr.dwLowDateTime) != expected_ft:
            return dict(pid=pid, already_exited=True, verified_exited=True, forced=False, pid_reused_protected=True)
        kernel32.TerminateProcess(h, 0)
        kernel32.WaitForSingleObject(h, 5000)
    finally:
        kernel32.CloseHandle(h)
    after = inspect_process(pid)
    still_same = bool(after and after['created_filetime'] == expected_ft)
    return dict(pid=pid, already_exited=False, verified_exited=not still_same, forced=True)


def do_stop(req: dict):
    session_token = str(req.get('session_token', ''))
    if not re.fullmatch(r'[a-f0-9]{16,32}', session_token):
        raise ValueError('Invalid session_token')
    session_dir = TEMP_BASE / (SESSION_PREFIX + session_token)
    st_file = session_dir / 'session_state.json'
    if not st_file.is_file():
        raise FileNotFoundError('Owned GUI debugger session not found')
    st = json.loads(st_file.read_text(encoding='utf-8'))

    fixture_path = Path(st['owned_fixture_path'])
    fixture_post_sha = sha256_file(fixture_path) if fixture_path.is_file() else None
    fixture_sha_unchanged = (fixture_post_sha == st['owned_fixture_sha256'])

    # Attempt graceful IPC stop_and_exit first if owned debugger is alive
    graceful_ipc = False
    cur = inspect_process(st['debugger_pid'])
    if (cur and cur['created_filetime'] == st['debugger_created_filetime']
            and cur['exe_path'].casefold() == st['debugger_exe_path'].casefold()):
        try:
            nonce = secrets.token_hex(16)
            rep = pipe_call(st['pipe_name'], dict(secret=st['session_secret'], nonce=nonce, op='stop_and_exit'), timeout_s=6.0)
            graceful_ipc = bool(rep.get('ok'))
        except Exception:
            graceful_ipc = False
        # Wait up to 5s for graceful exit
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            chk = inspect_process(st['debugger_pid'])
            if chk is None or chk['created_filetime'] != st['debugger_created_filetime']:
                break
            time.sleep(0.2)

    debuggee_cleanup = terminate_verified_process(
        int(st.get('last_debuggee_pid') or 0),
        int(st.get('last_debuggee_created_filetime') or 0),
        st['owned_fixture_path'],
    )
    debugger_cleanup = terminate_verified_process(
        int(st['debugger_pid']),
        int(st['debugger_created_filetime']),
        st['debugger_exe_path'],
    )

    # Optionally copy evidence screenshots out before deleting temp session_dir
    preserve_evidence = bool(req.get('preserve_evidence', False))
    evidence_saved = []
    if preserve_evidence and (session_dir / 'evidence').is_dir():
        for p in sorted((session_dir / 'evidence').glob('*.png')):
            evidence_saved.append(dict(name=p.name, size_bytes=p.stat().st_size, sha256=sha256_file(p)))

    dir_removed = False
    if not preserve_evidence:
        for _ in range(5):
            try:
                shutil.rmtree(session_dir)
                dir_removed = not session_dir.exists()
                if dir_removed:
                    break
            except Exception:
                time.sleep(0.3)

    leftover_tasks = list_leftover_gui_tasks()
    return dict(
        session_token=session_token,
        graceful_ipc=graceful_ipc,
        debugger_pid=st['debugger_pid'],
        debugger_created_filetime=st['debugger_created_filetime'],
        debugger_cleanup=debugger_cleanup,
        debuggee_cleanup=debuggee_cleanup,
        fixture_expected_sha256=st['owned_fixture_sha256'],
        fixture_post_sha256=fixture_post_sha,
        fixture_sha256_unchanged=fixture_sha_unchanged,
        session_dir_removed=dir_removed,
        evidence_preserved=evidence_saved,
        leftover_tasks=leftover_tasks,
    )


def main():
    if len(sys.argv) >= 3 and sys.argv[1] == 'session1-launch':
        do_session1_launch(sys.argv[2])
        return 0
    if len(sys.argv) >= 4 and sys.argv[1] == 'session1-screenshot':
        do_session1_screenshot(sys.argv[2], sys.argv[3])
        return 0
    raw = sys.stdin.read()
    req = json.loads(raw)
    action = req.get('action')
    if action == 'discover':
        res = do_discover()
    elif action == 'start':
        res = do_start(req)
    elif action == 'rpc':
        res = do_rpc(req)
    elif action == 'stop':
        res = do_stop(req)
    else:
        raise ValueError('Unknown broker action: ' + str(action))
    sys.stdout.write(json.dumps(res, separators=(',', ':')))
    return 0


if __name__ == '__main__':
    sys.exit(main())
