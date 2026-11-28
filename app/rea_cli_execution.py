"""Private Linux runner for a validated and already-enrolled CLI ELF."""
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import selectors
import signal
import stat
import subprocess
import sys
import tempfile
import time

from rea_task_store import RecoveryRequired

ISOLATION = 'private-linux-staged-elf'


def image(path, expected_sha256):
    """Read a regular, non-symlink ELF and validate its exact bytes."""
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise RecoveryRequired('CLI target is not a regular file')
        data = stream.read(1024 * 1024 + 1)
    if (len(data) > 1024 * 1024 or not data.startswith(b'\x7fELF\x02\x01\x01')
            or data[18:20] != b'\x3e\x00' or hashlib.sha256(data).hexdigest() != expected_sha256):
        raise RecoveryRequired('CLI ELF identity mismatch')
    return data


def _cleanup_group(child):
    if child.returncode is None:
        # Own child was never reaped. Its PID cannot be reused before this signal.
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.wait(timeout=2)
    try:
        os.killpg(child.pid, 0)
    except ProcessLookupError:
        return
    raise RecoveryRequired('CLI process group cleanup unverified')


def execute(data, argv, limits, started, check):
    """Direct argv and privately staged executable bytes, without ambient env."""
    if sys.platform != 'linux' or os.uname().machine != 'x86_64':
        raise RecoveryRequired('Private Linux CLI execution unavailable')
    with ExitStack() as stack:
        work = stack.enter_context(tempfile.TemporaryDirectory(prefix='rea-cli-'))
        executable = Path(work)/'fixture'
        with executable.open('xb') as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), 0o500)
        stamp = executable.lstat()
        if stamp.st_uid!=os.getuid() or stamp.st_nlink!=1 or image(executable, hashlib.sha256(data).hexdigest())!=data:
            raise RecoveryRequired('Private CLI executable staging changed')
        env = dict(LANG='C', LC_ALL='C', TZ='UTC', HOME=work, TMPDIR=work, PATH='/nonexistent')
        deadline = time.monotonic() + limits['timeout_seconds']
        check()
        child = subprocess.Popen(['enrolled-cli', *argv], executable=executable, env=env, cwd=work,
                                 stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 close_fds=True, start_new_session=True)
        stack.enter_context(child.stdout)
        stack.enter_context(child.stderr)
        cleaned = False
        def cleanup_on_error():
            if not cleaned:
                _cleanup_group(child)
        stack.callback(cleanup_on_error)
        group = os.getpgid(child.pid)
        if group != child.pid:
            raise RecoveryRequired('CLI child process group does not match its creation')
        fields = Path('/proc',str(child.pid),'stat').read_text().rsplit(')',1)[1].split()
        if int(fields[1])!=os.getpid() or int(fields[2])!=group:
            raise RecoveryRequired('CLI child process identity changed')
        started(dict(pid=child.pid, process_group=group, start_ticks=int(fields[19]), isolation=ISOLATION))
        poller = stack.enter_context(selectors.DefaultSelector())
        buffers = {name: bytearray() for name in ('stdout', 'stderr')}
        for name in buffers:
            poller.register(getattr(child, name), selectors.EVENT_READ, name)

        status = 'exited'
        try:
            while poller.get_map():
                check()
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TimeoutError('CLI process deadline exceeded')
                for key, _ in poller.select(min(left, .05)):
                    data = os.read(key.fd, 4096)
                    if not data:
                        poller.unregister(key.fd)
                        continue
                    buffer = buffers[key.data]
                    limit = limits[key.data + '_bytes']
                    if len(buffer) + len(data) > limit:
                        buffer.extend(data[:limit-len(buffer)])
                        status = 'output_limit'
                        break
                    buffer.extend(data)
                if status != 'exited':
                    break
            if status == 'exited':
                child.wait(timeout=max(0, deadline-time.monotonic()))
        except (TimeoutError, subprocess.TimeoutExpired):
            status = 'timeout'
        _cleanup_group(child)
        cleaned = True
        current = executable.lstat()
        key = lambda value: (value.st_dev, value.st_ino, value.st_mode, value.st_ctime_ns, value.st_size)
        if key(current)!=key(stamp):
            raise RecoveryRequired('CLI executable changed during execution')
        ret = child.returncode
        if status == 'exited' and ret < 0:
            status = 'signalled'
        return dict(status=status, exit_code=ret if ret >= 0 else None,
                    signal=-ret if ret < 0 else None, cleanup_verified=True,
                    **{name: bytes(buffer) for name, buffer in buffers.items()})
