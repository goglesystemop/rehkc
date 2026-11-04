"""Portable Procmon policy. Metadata approval is never a capture receipt.

The reviewed runtime is an archived ORIGINAL Microsoft download, byte-identical
to the historical microsoft/winget-pkgs installer pin. No latest-version URL
is trusted as an immutable package or as evidence of Windows 10 support.
"""
import hashlib
from pathlib import PureWindowsPath
import re

PROFILE='procmon-owned-v1'
PROBE_PROFILE='procmon-compatibility-v1'
PROBE='lab.procmon.compatibility'
KIND='procmon_compatibility_observation'
OPERATION='analysis.procmon_owned_capture'
PRIVILEGE='capture_owned_system_events'
VERSION='4.01'
ARCHIVE_SHA256='d4ed579fdc1957fde0124dd41efd8d72af0529254984bfa5a3864ecd8b539252'
EXECUTABLE_SHA256='3e15995894f38b2eead95f7ff714585471f34f3af3d8f50a7f83344781502468'
DRIVER_SHA256='2a5a61bda7b7b5d6e69b588ffbf625a1534d5a94f39801f6e0376774aa103dd9'
DRIVER='PROCMON24'
MUTEX='Global\\REA-Procmon-collector-v1'
# Measured 4.01 backing-file allocation is 128 MiB before useful capture.
# Keep a finite 64 MiB growth margin; XML/parser/evidence budgets stay smaller.
LIMITS=dict(capture_seconds=8,wall_seconds=35,pml_bytes=192*1024**2,export_bytes=16*1024**2,
    min_free_bytes=512*1024**2,events=50000,parser_bytes=16*1024**2,evidence_bytes=65536,
    memory_bytes=512*1024**2,cpu_seconds=20)
LIFECYCLE=('inspect','admitted','collector_started','driver_ready','capture_ready','fixture_started',
    'fixture_completed','capture_stopped','pml_finalized','exported','validated','cleanup')
PROBE_PRIVILEGES=('SeChangeNotifyPrivilege','SeLoadDriverPrivilege','SeDebugPrivilege')


def probe_privileges(name,*,automatic=False,control=False):
    if automatic or control or not re.fullmatch(r'REA-Test-[a-f0-9]{32}-Broker',name):
        raise PermissionError('Driver privileges require a fresh demand-start test Broker')
    return PROBE_PRIVILEGES


def driver_image_path(image,system_root):
    """Normalize SCM's documented system-relative ImagePath forms, no UNC."""
    path=image.removeprefix('\\??\\')
    if path.casefold().startswith('\\systemroot\\'):
        path=str(PureWindowsPath(system_root)/path[len('\\SystemRoot\\'):])
    elif path.casefold().startswith('system32\\'):
        path=str(PureWindowsPath(system_root)/path)
    parsed=PureWindowsPath(path)
    if not re.fullmatch('[A-Za-z]:',parsed.drive) or not parsed.is_absolute() or '..' in parsed.parts:
        raise PermissionError('Unrecognized driver ImagePath; no cleanup authority')
    return str(parsed)


def driver_observation_state(*,kernel_loaded,scm_status,image_path,sha256):
    # SCM DeleteService and a missing ImagePath do not prove kernel unload.
    if kernel_loaded is True:return 'loaded'
    if kernel_loaded is not False:return 'transition_or_unknown'
    if scm_status and image_path and sha256:return 'registered'
    if not scm_status and not image_path and sha256==DRIVER_SHA256:return 'registry_cache'
    return 'transition_or_unknown'


def metadata_admission(observation):
    """Conservative read-only readiness; caller still needs global/native grants."""
    if observation.get('schema')!='rea.procmon-metadata/1' or observation.get('runtime_executed') is not False:
        raise ValueError('Read-only versioned metadata required')
    if observation.get('errors'):
        return dict(state='blocked',reason='incomplete_inventory',runtime_verified=False)
    if observation.get('processes') or observation.get('drivers'):
        return dict(state='blocked',reason='preexisting_global_collector_or_driver',runtime_verified=False)
    os=observation['os']
    if (os.get('build')!='19045' or os.get('architecture')!='64 bit'
            or os.get('version')!='10.0.19045' or not os.get('caption','').startswith('Microsoft Windows 10')):
        return dict(state='blocked',reason='unenrolled_os',runtime_verified=False)
    rows=[r for r in observation['files'] if PureWindowsPath(r['path']).name.casefold()=='procmon64.exe']
    approved=[r for r in rows if r['sha256']==EXECUTABLE_SHA256 and r['version']==VERSION
        and r['signature'].get('status')=='Valid' and r['signature'].get('subject','').startswith('CN=Microsoft Corporation,')]
    if len(approved)!=1:
        reason='unsupported_windows10_runtime' if any(r.get('version')=='4.12' for r in rows) else 'no_verified_pinned_runtime'
        return dict(state='blocked',reason=reason,runtime_verified=False)
    return dict(state='metadata_approved',runtime_verified=False,executable_sha256=EXECUTABLE_SHA256,
        version=VERSION,driver_readiness='not_probed')


def verify_runtime_files(executable,driver):
    if hashlib.sha256(executable).hexdigest()!=EXECUTABLE_SHA256 or hashlib.sha256(driver).hexdigest()!=DRIVER_SHA256:
        raise PermissionError('Pinned Microsoft Procmon executable/driver hash differs')


def collector_admission(*,foreign_processes,existing_driver,lease_acquired,grant_valid,free_bytes):
    if foreign_processes or existing_driver:
        raise PermissionError('Preexisting Procmon or driver is not REA-owned; capture refused')
    if lease_acquired is not True or grant_valid is not True:
        raise PermissionError('Machine-global collector lease and active operator grant required')
    if type(free_bytes) is not int or free_bytes<LIMITS['min_free_bytes']+LIMITS['pml_bytes']+LIMITS['export_bytes']:
        raise ValueError('Insufficient safe free disk space')


def check_limits(*,elapsed,pml_bytes,export_bytes=0,events=0,free_bytes):
    if (elapsed>LIMITS['wall_seconds'] or pml_bytes>LIMITS['pml_bytes'] or export_bytes>LIMITS['export_bytes']
            or events>LIMITS['events'] or free_bytes<LIMITS['min_free_bytes']
            or min(elapsed,pml_bytes,export_bytes,events,free_bytes)<0):
        raise ValueError('Procmon capture quota exceeded; coverage is incomplete')


def require_owned_close(expected,actual,*,foreign_processes):
    if (foreign_processes or expected!=actual or not re.fullmatch('[a-f0-9]{32}',expected.get('boot_guid',''))
            or expected.get('created_filetime',0)<=0 or not expected.get('pid')):
        raise PermissionError('Collector process generation/ownership changed')
    # /Terminate closes ALL instances. This capability authorizes only WM_CLOSE
    # to the HWND of the held, owned collector process; no global terminate.
    return 'owned_window_close'
