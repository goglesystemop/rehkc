"""Real capability-enforced executor for `AnkaRe'yi Geliştirme Yetkisi` (Stage 6C).

Security & isolation guarantees:
- Requires an active, unrevoked, operator-confirmed `ankare_self_development` grant bound to
  the exact `(run_id, target_sha256, isolated_workspace, approval_epoch, run_lifecycle_fence,
  process_boot_nonce)`.
- NEVER accepts a `lab_full_authority` grant as authorization (strictly independent).
- Source file CRUD inside the ONE approved isolated workspace uses POSIX `dir_fd` + `O_NOFOLLOW`
  + `os.fstat()` + pinned workspace `(st_dev, st_ino)` checks, rejecting symlinks, hardlinks,
  `..` traversal, absolute path escapes, `.git/hooks` / `.git/config` tampering, foreign UIDs,
  and world-writable directories.
- Arbitrary build/test/tooling command execution uses REAL OS-level isolation via `bubblewrap`
  (`bwrap`) with `--unshare-net --unshare-pid --unshare-uts --unshare-ipc --die-with-parent
  --new-session --clearenv` mounting ONLY read-only system libs/bins and the single approved
  isolated workspace at `/workspace` (zero bind mounts of `$HOME`, `~/.codex`, `~/.ssh`,
  installed stable REHKC `~/.local/share/rehkc`, original main checkout, sibling LABs, or
  `/etc/pve`).
- FAIL CLOSED when OS-level sandbox preflight is unavailable: refuses unrestricted command
  execution and accurately reports `limited_no_os_sandbox`; NEVER falls back to unsandboxed
  host subprocess execution.
- Separate promotion gate: `ankare_self_development` NEVER authorizes merge to main, install,
  service changes, git commit/push, or release. Promotion requires a SEPARATE explicit operator
  `SelfDevPromotionApproval` and still hard-forbids installed stable REHKC and prior archives.
"""
import copy
import hashlib
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
import uuid

from rea_operations import fingerprint
from rea_privilege_grants import (
    DEFAULT_PROTECTED_MAIN_ROOTS,
    GRANT_TYPE_SELF_DEV,
    PROMOTION_APPROVAL_SCHEMA,
    PrivilegeDenied,
    _open_dir_nofollow,
    redact_audit_payload,
    redact_secrets_in_text,
    verify_workspace_inode_unchanged,
)

MAX_SELF_DEV_FILE_BYTES = 512 * 1024
MAX_CMD_STDOUT_BYTES = 256 * 1024
MAX_CMD_STDERR_BYTES = 65536
MAX_CMD_TIMEOUT_SECONDS = 120

_FORBIDDEN_REL_PREFIXES = (
    '.git/hooks',
    '.git/config',
    '.git/objects',
    '.git/refs',
)
_FORBIDDEN_CMD_BINARIES = frozenset((
    'sudo', 'su', 'pkexec', 'doas', 'systemctl', 'service', 'qm', 'pct', 'pvesh',
    'ssh', 'scp', 'sftp', 'rsync', 'curl', 'wget', 'nc', 'ncat',
))
_FORBIDDEN_GIT_SUBCOMMANDS = frozenset((
    'push', 'remote', 'config', 'merge', 'rebase', 'reset', 'clean', 'checkout', 'commit', 'tag',
))
_SENSITIVE_ENV_PREFIXES = (
    'SSH_', 'T3_', 'T3CODE_', 'ANTIGRAVITY_', 'AGY_', 'GEMINI_', 'OPENAI_',
    'ANTHROPIC_', 'CODEX_', 'AWS_', 'AZURE_', 'GCP_', 'GOOGLE_', 'PROXMOX_',
    'PVE_', 'GH_', 'GITHUB_', 'GITLAB_', 'DOCKER_', 'KUBE',
)


def probe_os_sandbox_capability(*, bwrap_path: str | None = None,
                                force_unavailable_reason: str | None = None) -> dict:
    """Probe real OS-level bubblewrap (userns + mountns + netns + pidns) availability."""
    if force_unavailable_reason:
        return {
            'available': False,
            'engine': None,
            'version': None,
            'mode': 'limited_no_os_sandbox',
            'isolation_flags': [],
            'reason': str(force_unavailable_reason),
        }
    exe = bwrap_path or shutil.which('bwrap')
    if not exe or not os.access(exe, os.X_OK):
        return {
            'available': False,
            'engine': None,
            'version': None,
            'mode': 'limited_no_os_sandbox',
            'isolation_flags': [],
            'reason': 'bubblewrap (bwrap) kurulu değil; sınırsız kod-komut çalıştırma fail-closed engelli',
        }
    try:
        ver_proc = subprocess.run(
            [exe, '--version'], capture_output=True, text=True, timeout=5, check=False,
        )
        version = (ver_proc.stdout or ver_proc.stderr or '').strip().splitlines()[0] if (ver_proc.stdout or ver_proc.stderr) else 'unknown'
        with tempfile.TemporaryDirectory(prefix='ankare-bwrap-probe-') as tmp:
            probe_cmd = _build_bwrap_argv(exe, Path(tmp), ['/bin/true'], cwd_in_sandbox='/workspace')
            res = subprocess.run(probe_cmd, capture_output=True, text=True, timeout=8, check=False)
            if res.returncode != 0:
                err = (res.stderr or res.stdout or '').strip()[:240]
                return {
                    'available': False,
                    'engine': 'bubblewrap',
                    'version': version,
                    'mode': 'limited_no_os_sandbox',
                    'isolation_flags': [],
                    'reason': f'bubblewrap OS sandbox preflight başarısız (exit {res.returncode}): {err}',
                }
        return {
            'available': True,
            'engine': 'bubblewrap',
            'bwrap_path': exe,
            'version': version,
            'mode': 'full_os_sandbox',
            'isolation_flags': [
                '--unshare-net', '--unshare-pid', '--unshare-uts', '--unshare-ipc',
                '--die-with-parent', '--new-session', '--clearenv', '--ro-bind-system-only',
                '--bind-isolated-workspace-rw',
            ],
            'reason': f'OS sandbox hazır ({version}; mount/net/pid/uts/ipc izolasyonu etkin)',
        }
    except Exception as exc:
        return {
            'available': False,
            'engine': 'bubblewrap',
            'version': None,
            'mode': 'limited_no_os_sandbox',
            'isolation_flags': [],
            'reason': f'OS sandbox preflight hatası: {type(exc).__name__}: {str(exc)[:180]}',
        }


def _build_bwrap_argv(bwrap_exe: str, workspace_root: Path, command_argv: list, *,
                      cwd_in_sandbox: str = '/workspace', extra_ro_binds=()) -> list:
    """Build strict bubblewrap command mounting ONLY minimal RO system + single RW isolated workspace."""
    cmd = [
        bwrap_exe,
        '--die-with-parent',
        '--new-session',
        '--unshare-net',
        '--unshare-pid',
        '--unshare-uts',
        '--unshare-ipc',
        '--clearenv',
        '--setenv', 'PATH', '/usr/local/bin:/usr/bin:/bin',
        '--setenv', 'HOME', '/tmp',
        '--setenv', 'TMPDIR', '/tmp',
        '--setenv', 'LC_ALL', 'C.UTF-8',
        '--setenv', 'LANG', 'C.UTF-8',
        '--setenv', 'PYTHONDONTWRITEBYTECODE', '1',
        '--setenv', 'ANKARE_SELF_DEV_SANDBOX', '1',
        '--ro-bind', '/usr', '/usr',
        '--ro-bind', '/lib', '/lib',
        '--ro-bind-try', '/lib64', '/lib64',
        '--ro-bind', '/bin', '/bin',
        '--ro-bind', '/sbin', '/sbin',
        '--ro-bind-try', '/etc/alternatives', '/etc/alternatives',
        '--ro-bind-try', '/etc/ld.so.cache', '/etc/ld.so.cache',
        '--ro-bind-try', '/etc/ld.so.conf', '/etc/ld.so.conf',
        '--ro-bind-try', '/etc/ld.so.conf.d', '/etc/ld.so.conf.d',
        '--ro-bind-try', '/etc/localtime', '/etc/localtime',
        '--proc', '/proc',
        '--dev', '/dev',
        '--tmpfs', '/tmp',
        '--dir', '/workspace',
        '--bind', str(workspace_root), '/workspace',
    ]
    for src, dst in extra_ro_binds:
        cmd += ['--ro-bind', str(src), str(dst)]
    cmd += ['--chdir', cwd_in_sandbox, '--', *command_argv]
    return cmd


def normalize_self_dev_rel_path(rel_path: str) -> str:
    """Strictly normalize a relative path inside the approved isolated development workspace."""
    if not isinstance(rel_path, str) or not rel_path.strip() or len(rel_path) > 300:
        raise PrivilegeDenied('invalid_path', f'Geçersiz göreli yol: {rel_path!r}')
    if '\x00' in rel_path or '\\' in rel_path or rel_path.startswith('/') or ':' in rel_path:
        raise PrivilegeDenied('path_escape', f'Mutlak veya geçersiz dosya yolu reddedildi: {rel_path!r}')
    parts = rel_path.split('/')
    if any(not seg or seg in ('.', '..') for seg in parts):
        raise PrivilegeDenied('path_traversal', f'Yol geçişi (..) veya boş segment reddedildi: {rel_path!r}')
    norm = '/'.join(parts)
    if norm == '.git' or any(norm == p or norm.startswith(p + '/') for p in _FORBIDDEN_REL_PREFIXES):
        raise PrivilegeDenied('git_metadata_denied', f'Git kanca/yapılandırma düzenlemesi reddedildi: {norm}')
    return norm


def _walk_parent_dirfd(root_fd: int, parts, *, create_dirs=False):
    cur_fd = os.dup(root_fd)
    try:
        for seg in parts:
            if create_dirs:
                try:
                    os.mkdir(seg, 0o700, dir_fd=cur_fd)
                except FileExistsError:
                    pass
            try:
                nxt_fd = os.open(seg, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
            except OSError as exc:
                raise PrivilegeDenied('symlink_or_dir_error', f'Güvenli alt dizin açılamadı ({seg}): {exc.strerror or exc}') from exc
            os.close(cur_fd)
            cur_fd = nxt_fd
            st = os.fstat(cur_fd)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or (st.st_mode & 0o002):
                raise PrivilegeDenied('unsafe_subdir', f'Güvenli olmayan alt dizin reddedildi: {seg}')
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _validate_command_argv(argv):
    if not isinstance(argv, (list, tuple)) or not argv or len(argv) > 64:
        raise PrivilegeDenied('invalid_command', 'Komut boş olmayan bir argv listesi olmalıdır')
    clean = []
    for item in argv:
        if not isinstance(item, str) or '\x00' in item or len(item) > 4096:
            raise PrivilegeDenied('invalid_command', 'Komut argümanı geçersiz veya NUL içeriyor')
        clean.append(item)
    base_bin = Path(clean[0]).name.lower()
    if base_bin in _FORBIDDEN_CMD_BINARIES:
        raise PrivilegeDenied('forbidden_host_command', f'Yasak sistem/yükseltme/ağ komutu reddedildi: {base_bin}')
    if base_bin == 'git' and len(clean) >= 2 and clean[1].lower() in _FORBIDDEN_GIT_SUBCOMMANDS:
        raise PrivilegeDenied(
            'promotion_requires_separate_approval',
            f'git {clean[1]} işlemi AnkaRe Geliştirme Yetkisi ile otomatik izinli değildir; ayrı onay gerektirir',
        )
    return clean


class SelfDevExecutor:
    """Enforced backend for isolated source editing and OS-sandboxed builds/tests under Grant (B)."""

    def __init__(self, grant_manager, *, sandbox_probe_override=None, protected_main_roots=()):
        self.grants = grant_manager
        self._sandbox_probe_override = sandbox_probe_override
        self.protected_main_roots = tuple(DEFAULT_PROTECTED_MAIN_ROOTS) + tuple(protected_main_roots or ())

    def sandbox_capability(self) -> dict:
        if self._sandbox_probe_override is not None:
            return copy.deepcopy(self._sandbox_probe_override)
        return probe_os_sandbox_capability()

    def read_file(self, grant_id: str, *, run_id: str, target_sha256: str, workspace_root,
                  rel_path: str, run_lifecycle_fence=None, run_state: str = 'active') -> dict:
        grant = self.grants.verify_self_dev_grant(
            grant_id, run_id=run_id, target_sha256=target_sha256,
            workspace_root=workspace_root, run_lifecycle_fence=run_lifecycle_fence,
            run_state=run_state, action_summary={'op': 'self_dev.file_read', 'rel_path': rel_path},
        )
        norm = normalize_self_dev_rel_path(rel_path)
        root = verify_workspace_inode_unchanged(grant['isolated_workspace'])
        parts = norm.split('/')
        root_fd, _ = _open_dir_nofollow(root)
        parent_fd = file_fd = None
        try:
            parent_fd = _walk_parent_dirfd(root_fd, parts[:-1], create_dirs=False)
            try:
                file_fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent_fd)
            except OSError as exc:
                raise PrivilegeDenied('symlink_or_read_error', f'Dosya güvenli okunamadı ({norm}): {exc.strerror or exc}') from exc
            st = os.fstat(file_fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1 or (st.st_mode & 0o002):
                raise PrivilegeDenied('unsafe_file', f'Güvenli olmayan/hardlink/özel dosya reddedildi: {norm}')
            if st.st_size > MAX_SELF_DEV_FILE_BYTES:
                raise PrivilegeDenied('file_too_large', f'Dosya boyut sınırı aşıldı: {norm}')
            raw = os.read(file_fd, MAX_SELF_DEV_FILE_BYTES + 1)
            if len(raw) > MAX_SELF_DEV_FILE_BYTES:
                raise PrivilegeDenied('file_too_large', f'Dosya boyut sınırı aşıldı: {norm}')
        finally:
            if file_fd is not None:
                os.close(file_fd)
            if parent_fd is not None:
                os.close(parent_fd)
            os.close(root_fd)
        text = raw.decode('utf-8', 'replace')
        digest = hashlib.sha256(raw).hexdigest()
        self.grants.record_audit_event(
            run_id, grant_id, GRANT_TYPE_SELF_DEV, 'action_completed',
            {'op': 'self_dev.file_read', 'rel_path': norm, 'bytes': len(raw), 'sha256': digest},
            approval_epoch=grant['approval_epoch'], actor='self-dev-executor', target_sha256=target_sha256,
        )
        return {'rel_path': norm, 'text': text, 'bytes': len(raw), 'sha256': digest}

    def write_file(self, grant_id: str, *, run_id: str, target_sha256: str, workspace_root,
                   rel_path: str, content: str, run_lifecycle_fence=None, run_state: str = 'active') -> dict:
        grant = self.grants.verify_self_dev_grant(
            grant_id, run_id=run_id, target_sha256=target_sha256,
            workspace_root=workspace_root, run_lifecycle_fence=run_lifecycle_fence,
            run_state=run_state, action_summary={'op': 'self_dev.file_write', 'rel_path': rel_path},
        )
        norm = normalize_self_dev_rel_path(rel_path)
        if not isinstance(content, str):
            raise ValueError('Yazılacak içerik metin olmalıdır')
        raw = content.encode('utf-8')
        if len(raw) > MAX_SELF_DEV_FILE_BYTES:
            raise PrivilegeDenied('file_too_large', f'Dosya yazma boyutu sınırı aşıldı ({len(raw)})')
        root = verify_workspace_inode_unchanged(grant['isolated_workspace'])
        parts = norm.split('/')
        leaf = parts[-1]
        tmp_name = f'.ankare-sd-{uuid.uuid4().hex[:14]}'
        root_fd, _ = _open_dir_nofollow(root)
        parent_fd = None
        tmp_created = False
        try:
            parent_fd = _walk_parent_dirfd(root_fd, parts[:-1], create_dirs=True)
            # If leaf already exists, verify it is NOT a symlink or hardlink before replacing.
            try:
                old_fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent_fd)
            except FileNotFoundError:
                old_fd = None
            except OSError as exc:
                raise PrivilegeDenied('symlink_escape', f'Hedef symlink veya güvensiz düğüm reddedildi ({norm}): {exc.strerror or exc}') from exc
            if old_fd is not None:
                try:
                    st = os.fstat(old_fd)
                    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1 or (st.st_mode & 0o002):
                        raise PrivilegeDenied('unsafe_file', f'Hedef dosya symlink/hardlink/özel düğüm; yazma reddedildi: {norm}')
                finally:
                    os.close(old_fd)
            tmp_fd = os.open(tmp_name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=parent_fd)
            tmp_created = True
            try:
                view = memoryview(raw)
                written = 0
                while written < len(raw):
                    n = os.write(tmp_fd, view[written:])
                    if n <= 0:
                        raise OSError('Short write')
                    written += n
                os.fsync(tmp_fd)
            finally:
                os.close(tmp_fd)
            os.replace(tmp_name, leaf, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            tmp_created = False
            try:
                os.fsync(parent_fd)
            except OSError:
                pass
        finally:
            if tmp_created and parent_fd is not None:
                try:
                    os.unlink(tmp_name, dir_fd=parent_fd)
                except OSError:
                    pass
            if parent_fd is not None:
                os.close(parent_fd)
            os.close(root_fd)

        after_sha = hashlib.sha256(raw).hexdigest()
        self.grants.record_audit_event(
            run_id, grant_id, GRANT_TYPE_SELF_DEV, 'action_completed',
            {
                'op': 'self_dev.file_write',
                'rel_path': norm,
                'workspace_root': str(root),
                'bytes': len(raw),
                'after_sha256': after_sha,
                'promotion_performed': False,
            },
            approval_epoch=grant['approval_epoch'], actor='self-dev-executor', target_sha256=target_sha256,
        )
        return {
            'rel_path': norm,
            'workspace_root': str(root),
            'bytes': len(raw),
            'after_sha256': after_sha,
            'promotion_performed': False,
        }

    def delete_file(self, grant_id: str, *, run_id: str, target_sha256: str, workspace_root,
                    rel_path: str, run_lifecycle_fence=None, run_state: str = 'active') -> dict:
        grant = self.grants.verify_self_dev_grant(
            grant_id, run_id=run_id, target_sha256=target_sha256,
            workspace_root=workspace_root, run_lifecycle_fence=run_lifecycle_fence,
            run_state=run_state, action_summary={'op': 'self_dev.file_delete', 'rel_path': rel_path},
        )
        norm = normalize_self_dev_rel_path(rel_path)
        root = verify_workspace_inode_unchanged(grant['isolated_workspace'])
        parts = norm.split('/')
        root_fd, _ = _open_dir_nofollow(root)
        parent_fd = None
        try:
            parent_fd = _walk_parent_dirfd(root_fd, parts[:-1], create_dirs=False)
            try:
                fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent_fd)
            except OSError as exc:
                raise PrivilegeDenied('symlink_or_missing', f'Silinecek dosya doğrulanamadı ({norm}): {exc.strerror or exc}') from exc
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1:
                    raise PrivilegeDenied('unsafe_file', f'Güvensiz/hardlink dosya silinemez: {norm}')
            finally:
                os.close(fd)
            os.unlink(parts[-1], dir_fd=parent_fd)
        finally:
            if parent_fd is not None:
                os.close(parent_fd)
            os.close(root_fd)
        self.grants.record_audit_event(
            run_id, grant_id, GRANT_TYPE_SELF_DEV, 'action_completed',
            {'op': 'self_dev.file_delete', 'rel_path': norm, 'workspace_root': str(root), 'deleted': True},
            approval_epoch=grant['approval_epoch'], actor='self-dev-executor', target_sha256=target_sha256,
        )
        return {'rel_path': norm, 'workspace_root': str(root), 'deleted': True}

    def run_sandboxed_command(
        self,
        grant_id: str,
        *,
        run_id: str,
        target_sha256: str,
        workspace_root,
        argv,
        cwd_rel: str = '',
        timeout_seconds: int = 30,
        run_lifecycle_fence=None,
        run_state: str = 'active',
        extra_ro_binds=(),
    ) -> dict:
        """Execute a build/test/tooling command strictly inside an OS-level bubblewrap sandbox.

        FAILS CLOSED when OS sandbox capability is unavailable; never falls back to host subprocess.
        """
        clean_argv = _validate_command_argv(argv)
        cap = self.sandbox_capability()
        if not cap.get('available') or cap.get('engine') != 'bubblewrap':
            self.grants.record_audit_event(
                run_id, grant_id, GRANT_TYPE_SELF_DEV, 'grant_denied',
                {
                    'code': 'os_sandbox_unavailable',
                    'op': 'self_dev.command_exec',
                    'mode': cap.get('mode', 'limited_no_os_sandbox'),
                    'reason': cap.get('reason', 'OS sandbox unavailable'),
                },
                approval_epoch=self.grants.current_epoch(run_id),
                actor='self-dev-executor', target_sha256=target_sha256,
            )
            raise PrivilegeDenied(
                'os_sandbox_unavailable',
                f"OS sandbox kullanılamıyor (mod={cap.get('mode')}): {cap.get('reason')}. "
                'Sınırsız komut yürütme fail-closed reddedildi.',
            )

        grant = self.grants.verify_self_dev_grant(
            grant_id, run_id=run_id, target_sha256=target_sha256,
            workspace_root=workspace_root, run_lifecycle_fence=run_lifecycle_fence,
            run_state=run_state, require_os_sandbox=True,
            action_summary={'op': 'self_dev.command_exec', 'argv': clean_argv[:4]},
        )
        root = verify_workspace_inode_unchanged(grant['isolated_workspace'])
        cwd_sandbox = '/workspace'
        if cwd_rel:
            norm_cwd = normalize_self_dev_rel_path(cwd_rel)
            # Verify subdir exists without symlink escape
            rfd, _ = _open_dir_nofollow(root)
            try:
                cfd = _walk_parent_dirfd(rfd, norm_cwd.split('/'), create_dirs=False)
                os.close(cfd)
            finally:
                os.close(rfd)
            cwd_sandbox = '/workspace/' + norm_cwd

        timeout_s = max(1, min(MAX_CMD_TIMEOUT_SECONDS, int(timeout_seconds)))
        bwrap_exe = cap.get('bwrap_path') or shutil.which('bwrap')
        if not bwrap_exe:
            raise PrivilegeDenied('os_sandbox_unavailable', 'bwrap ikilisi bulunamadı')
        bwrap_cmd = _build_bwrap_argv(
            bwrap_exe, root, clean_argv, cwd_in_sandbox=cwd_sandbox, extra_ro_binds=extra_ro_binds,
        )

        op_id = uuid.uuid4().hex
        self.grants.record_audit_event(
            run_id, grant_id, GRANT_TYPE_SELF_DEV, 'action_dispatched',
            {
                'op': 'self_dev.command_exec',
                'op_id': op_id,
                'argv': [redact_secrets_in_text(x)[:200] for x in clean_argv],
                'cwd_sandbox': cwd_sandbox,
                'sandbox_engine': 'bubblewrap',
                'timeout_seconds': timeout_s,
            },
            approval_epoch=grant['approval_epoch'], actor='self-dev-executor', target_sha256=target_sha256,
        )

        # Clean parent environment too (defense in depth alongside bwrap --clearenv).
        clean_parent_env = {
            'PATH': '/usr/local/bin:/usr/bin:/bin',
            'LC_ALL': 'C.UTF-8',
            'LANG': 'C.UTF-8',
        }
        cancelled_by_revoke = threading.Event()
        proc = subprocess.Popen(
            bwrap_cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=clean_parent_env,
            start_new_session=True,
        )

        def _cancel_proc():
            cancelled_by_revoke.set()
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            return {'pid': proc.pid, 'signal': 'SIGKILL'}

        self.grants.register_inflight(grant_id, op_id, _cancel_proc)
        t0 = time.monotonic()
        timed_out = False
        try:
            deadline = t0 + timeout_s
            while proc.poll() is None:
                if cancelled_by_revoke.is_set():
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    break
                if time.monotonic() >= deadline:
                    timed_out = True
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    break
                time.sleep(0.02)
            out_raw, err_raw = proc.communicate(timeout=3)
        finally:
            self.grants.unregister_inflight(grant_id, op_id)
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    proc.wait(timeout=2)
                except Exception:
                    pass

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        stdout_text = out_raw[:MAX_CMD_STDOUT_BYTES].decode('utf-8', 'replace')
        stderr_text = err_raw[:MAX_CMD_STDERR_BYTES].decode('utf-8', 'replace')
        result = {
            'op_id': op_id,
            'sandbox_engine': 'bubblewrap',
            'sandbox_enforced': True,
            'exit_code': None if timed_out else int(proc.returncode),
            'timed_out': timed_out,
            'cancelled_by_revocation': cancelled_by_revoke.is_set(),
            'rollback_guaranteed': False,
            'elapsed_ms': elapsed_ms,
            'stdout': stdout_text,
            'stderr': stderr_text,
            'stdout_sha256': hashlib.sha256(out_raw).hexdigest(),
            'stderr_sha256': hashlib.sha256(err_raw).hexdigest(),
            'stdout_truncated': len(out_raw) > MAX_CMD_STDOUT_BYTES,
            'stderr_truncated': len(err_raw) > MAX_CMD_STDERR_BYTES,
        }
        ev_kind = 'action_cancelled_best_effort' if cancelled_by_revoke.is_set() else 'action_completed'
        self.grants.record_audit_event(
            run_id, grant_id, GRANT_TYPE_SELF_DEV, ev_kind,
            {
                'op': 'self_dev.command_exec',
                'op_id': op_id,
                'exit_code': result['exit_code'],
                'timed_out': timed_out,
                'cancelled_by_revocation': cancelled_by_revoke.is_set(),
                'elapsed_ms': elapsed_ms,
                'stdout_sha256': result['stdout_sha256'],
                'stderr_sha256': result['stderr_sha256'],
                'sandbox_enforced': True,
            },
            approval_epoch=grant['approval_epoch'], actor='self-dev-executor', target_sha256=target_sha256,
        )
        return result

    def attempt_promotion(
        self,
        grant_id: str,
        *,
        run_id: str,
        target_sha256: str,
        destination_root,
        promotion_action: str = 'merge_to_main',
        separate_promotion_approval: dict | None = None,
    ):
        """Enforce that `AnkaRe'yi Geliştirme Yetkisi` NEVER automatically authorizes promotion/merge/install/push."""
        dest_str = str(destination_root or '')
        dest_low = dest_str.lower()
        # Hard-forbid installed stable REHKC, prior archives, and ~/.codex even with promotion attempts.
        for bad in ('.local/share/rehkc', 'ankare-product-stage', '/.codex', '/etc/pve'):
            if bad in dest_low:
                self.grants.record_audit_event(
                    run_id, grant_id, GRANT_TYPE_SELF_DEV, 'promotion_blocked',
                    {'destination': dest_str, 'action': promotion_action, 'code': 'protected_target_forbidden'},
                    approval_epoch=self.grants.current_epoch(run_id), actor='self-dev-executor',
                    target_sha256=target_sha256,
                )
                raise PrivilegeDenied(
                    'protected_target_forbidden',
                    f'Korunan kararlı kurulum/arşiv/sır hedefi terfi için yasaktır ({bad})',
                )
        if promotion_action in ('git_push', 'publish_release', 'install_stable', 'modify_service'):
            self.grants.record_audit_event(
                run_id, grant_id, GRANT_TYPE_SELF_DEV, 'promotion_blocked',
                {'destination': dest_str, 'action': promotion_action, 'code': 'release_or_install_blocked'},
                approval_epoch=self.grants.current_epoch(run_id), actor='self-dev-executor',
                target_sha256=target_sha256,
            )
            raise PrivilegeDenied(
                'promotion_requires_separate_approval',
                f'{promotion_action} işlemi "AnkaRe\'yi Geliştirme Yetkisi" kapsamında değildir; '
                'ayrı açık terfi/kurulum/yayın operatör onayı gerektirir.',
            )
        # Verify separate explicit promotion approval document.
        if (not isinstance(separate_promotion_approval, dict)
                or separate_promotion_approval.get('schema') != PROMOTION_APPROVAL_SCHEMA
                or separate_promotion_approval.get('actor') != 'operator'
                or separate_promotion_approval.get('explicit_separate_promotion_approved') is not True
                or separate_promotion_approval.get('run_id') != run_id
                or separate_promotion_approval.get('grant_id') != grant_id):
            self.grants.record_audit_event(
                run_id, grant_id, GRANT_TYPE_SELF_DEV, 'promotion_blocked',
                {
                    'destination': dest_str,
                    'action': promotion_action,
                    'code': 'promotion_requires_separate_approval',
                },
                approval_epoch=self.grants.current_epoch(run_id), actor='self-dev-executor',
                target_sha256=target_sha256,
            )
            raise PrivilegeDenied(
                'promotion_requires_separate_approval',
                'Doğrulanmış düzenlemeleri ana depoya veya kararlı kuruluma aktarmak için '
                '"AnkaRe\'yi Geliştirme Yetkisi" tek başına yetmez; ayrı açık operatör terfi onayı gereklidir.',
            )
        return {
            'promotion_gate_passed': True,
            'requires_manual_git_curation': True,
            'auto_pushed': False,
            'stable_modified': False,
        }
