"""Scoped, reviewable, race-safe source-code editing engine for Yardımcı Mühendis (STAGE6-ENG-SCOPED-WRITE-01).

Security & containment invariants:
- Operator MUST explicitly select the target source project (`external_source_project` or
  explicitly chosen `ankare_dev_source`). AnkaRe NEVER self-selects its own source tree and
  NEVER silently self-modifies.
- Strict denylist + strict positive allowlist:
    * Denies installed stable REHKC (`~/.local/share/rehkc`), all prior acceptance archives
      (`ankare-product-stage*`, `ankare-role-model-evaluation*`, etc.), home config/secrets
      (`~/.config`, `~/.ssh`, `~/.gnupg`, `~/.codex`, `~/.gemini`, `~/.aws`, `~/.kube`),
      system/Proxmox paths (`/etc`, `/etc/pve`, `/proc`, `/sys`, `/dev`, `/usr`, `/var`, `/root`),
      hidden path segments (`.`-prefixed like `.git`, `.env`, `.venv`), and binary files
      (ELF, PE/MZ, Mach-O, `.exe`, `.dll`, `.so`, `.pyc`, `.sqlite`, or NUL bytes).
    * Positive allowlist of non-executable text/source extensions and explicit relative file paths
      (max 16 files, <= 256 KiB each), pinned with pre-edit SHA-256 hashes.
- Isolated scratch/staging copy ONLY:
    * All proposed edits target an isolated per-run scratch copy (`scratch_root`), NEVER live source.
    * POSIX race-safe operations using `dir_fd` + `O_NOFOLLOW` + `os.fstat()` on opened FDs:
      rejects symlinks at every path component, rejects hardlinks (`st_nlink > 1`), rejects
      non-regular files, rejects foreign UIDs, rejects world-writable permissions, and guards
      against TOCTOU stale-base mutations via pre-write SHA-256 verification.
    * Saves an immutable pre-write backup snapshot before every atomic write (`O_CREAT|O_EXCL|O_NOFOLLOW`
      temp file in same `dir_fd` + `fsync` + `os.replace(..., src_dir_fd=..., dst_dir_fd=...)`),
      verifies post-write SHA-256, and automatically rolls back on any write/verification failure.
- Pure static validation ONLY:
    * Parses Python via `ast.parse()` and JSON via `json.loads()` in memory — ZERO execution of
      target/edited code, ZERO subprocess build hooks, ZERO executable permission bits.
- Optional separate consented promotion (`allow_promotion`, default False):
    * Disabled by default. Never runs during scratch apply. Requires a separate explicit operator
      promotion grant, re-verifies original source SHA-256 against the pinned pre-edit digest,
      saves a pre-promotion backup snapshot, writes atomically via `dir_fd`, and rolls back on failure.
    * When `project_kind == 'ankare_dev_source'`, additionally requires explicit `confirm_dev_merge=True`
      and still strictly forbids touching stable REHKC or archives.
"""
import ast
import copy
from datetime import datetime, timezone
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import uuid

from rea_operations import Operation, fingerprint
from rea_task_store import RecoveryRequired


SOURCE_EDIT_SCHEMA = 'rea.engineer-source-edit/1'

PROJECT_KIND_EXTERNAL = 'external_source_project'
PROJECT_KIND_ANKARE_DEV = 'ankare_dev_source'
VALID_PROJECT_KINDS = frozenset((PROJECT_KIND_EXTERNAL, PROJECT_KIND_ANKARE_DEV))

# Strict positive allowlist of non-executable source/text file extensions.
ALLOWED_SOURCE_EXTENSIONS = frozenset((
    '.py', '.c', '.h', '.cpp', '.hpp', '.rs', '.go',
    '.js', '.ts', '.jsx', '.tsx', '.json', '.md', '.txt',
    '.toml', '.ini', '.cfg', '.yml', '.yaml', '.css', '.html',
))

# Explicitly rejected binary/executable/database extensions.
BINARY_OR_FORBIDDEN_EXTENSIONS = frozenset((
    '.exe', '.dll', '.sys', '.so', '.dylib', '.o', '.a', '.obj', '.lib',
    '.bin', '.elf', '.com', '.msi', '.apk', '.jar', '.class', '.wasm',
    '.pyc', '.pyo', '.pyd', '.sqlite', '.sqlite3', '.db', '.db-wal', '.db-shm',
    '.sh', '.bash', '.zsh', '.bat', '.cmd', '.ps1', '.vbs',
    '.pem', '.key', '.p12', '.pfx', '.kdbx', '.env',
))

# Magic byte prefixes identifying binary targets (binary patching is a separate gated capability).
_BINARY_MAGICS = (
    b'\x7fELF',
    b'MZ',
    b'\xfe\xed\xfa\xce',
    b'\xfe\xed\xfa\xcf',
    b'\xce\xfa\xed\xfe',
    b'\xcf\xfa\xed\xfe',
    b'\xca\xfe\xba\xbe',
    b'SQLite format 3\x00',
    b'PK\x03\x04',
)

MAX_ALLOWED_FILES = 16
MAX_SOURCE_FILE_BYTES = 256 * 1024
MAX_PATCHES_PER_INVOCATION = 3
MAX_HUNKS_PER_PATCH = 8
MAX_DIFF_LINES = 400
MAX_HUNK_TEXT_CHARS = 16000

_HEX64 = re.compile(r'^[a-f0-9]{64}$')
_SAFE_SEGMENT_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$')

# Hard denylist path prefixes / directory names that can NEVER be edited or targeted.
_FORBIDDEN_SYSTEM_ROOTS = (
    '/etc', '/proc', '/sys', '/dev', '/boot', '/root', '/usr', '/var', '/lib', '/lib64', '/bin', '/sbin', '/run',
)
_FORBIDDEN_HOME_REL = (
    '.local/share/rehkc',
    '.config',
    '.ssh',
    '.gnupg',
    '.codex',
    '.gemini',
    '.aws',
    '.kube',
    '.pki',
    '.local/share/keyrings',
)
_FORBIDDEN_PATH_TOKENS = (
    '/etc/pve',
    '/.codex',
    '/.ssh',
    '/.gnupg',
    '.local/share/rehkc',
    'ankare-product-stage',
    'ankare-role-model-evaluation',
    'ankare-agentic-x64dbg',
    'ankare-full-lab-intervention',
    'ankare-opus-independent-qa',
    'ankare-argon-role-harness',
    'ankare-os-first-worker-onboarding',
    'ankare-proxmox-lab-wizard',
)
_FORBIDDEN_PATCH_INJECTION_PATTERNS = (
    '/etc/pve',
    '/.codex',
    '/.ssh',
    '.local/share/rehkc',
    'ankare-product-stage',
)

# Repository root of this running AnkaRe DEV tree (resolved once, used only for explicit DEV classification).
ANKARE_DEV_REPO_ROOT = Path(__file__).resolve().parents[1]


def _is_subpath(path: Path, ancestor: Path) -> bool:
    try:
        path.relative_to(ancestor)
        return True
    except ValueError:
        return False


def _open_dir_nofollow(dir_path: Path):
    """Open an existing directory strictly without following symlinks and verify ownership."""
    raw = str(dir_path)
    if not raw or '\x00' in raw:
        raise ValueError('Geçersiz dizin yolu')
    # Check every existing ancestor component for symlinks from filesystem root down to target.
    p = Path(raw)
    if not p.is_absolute():
        raise ValueError('Kaynak/scratch dizin yolu mutlak olmalıdır')
    # Reject '..' segments in input string.
    if '..' in p.parts:
        raise ValueError('Dizin yolunda ".." geçişi yasaktır')
    cur = Path(p.anchor)
    for part in p.parts[1:]:
        cur = cur / part
        st_l = os.lstat(cur)
        if stat.S_ISLNK(st_l.st_mode):
            raise RecoveryRequired(f'Symlink dizin bileşeni reddedildi: {cur}')
        if not stat.S_ISDIR(st_l.st_mode):
            raise RecoveryRequired(f'Dizin beklenirken dosya/özel düğüm bulundu: {cur}')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(raw, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise RecoveryRequired(f'Dizin değil: {raw}')
        if st.st_uid != os.getuid():
            raise RecoveryRequired(f'Dizin sahibi mevcut kullanıcı değil: {raw}')
        if st.st_mode & 0o002:
            raise RecoveryRequired(f'Herkese yazılabilir (world-writable) dizin reddedildi: {raw}')
        return fd
    except BaseException:
        os.close(fd)
        raise


def normalize_relative_source_path(rel_path: str, *, allowed_extensions=ALLOWED_SOURCE_EXTENSIONS) -> str:
    """Validate and normalize a relative POSIX source file path strictly against traversal/hidden/binary."""
    if not isinstance(rel_path, str) or not rel_path.strip() or len(rel_path) > 256:
        raise ValueError(f'Geçersiz göreli dosya yolu: {rel_path!r}')
    if '\\' in rel_path or '\x00' in rel_path or rel_path.startswith('/') or ':' in rel_path:
        raise ValueError(f'Güvenlik reddi: mutlak, ters eğik çizgili veya geçersiz dosya yolu ({rel_path!r})')
    parts = rel_path.split('/')
    if any(not seg or seg in ('.', '..') for seg in parts):
        raise ValueError(f'Güvenlik reddi: yol geçişi veya boş segment ({rel_path!r})')
    for seg in parts:
        if seg.startswith('.'):
            raise ValueError(f'Güvenlik reddi: gizli dosya/dizin segmenti yasaktır ({rel_path!r})')
        if seg in ('__pycache__', 'node_modules', '.git', '.venv', 'venv'):
            raise ValueError(f'Güvenlik reddi: yasaklı dizin segmenti ({seg!r})')
        if not _SAFE_SEGMENT_RE.fullmatch(seg):
            raise ValueError(f'Güvenlik reddi: izin verilmeyen dosya adı karakteri ({seg!r})')
    norm = '/'.join(parts)
    low = norm.lower()
    for bad in _FORBIDDEN_PATH_TOKENS:
        if bad in low:
            raise ValueError(f'Güvenlik reddi: korunan sınır kalıbı ({bad})')
    ext = Path(parts[-1]).suffix.lower()
    if ext in BINARY_OR_FORBIDDEN_EXTENSIONS:
        raise ValueError(
            f'İkili veya çalıştırılabilir dosya ({ext}) kaynak düzenleme modunda yasaktır; '
            'ikili yama ayrı ve kapalı bir yetenektir'
        )
    if ext not in allowed_extensions:
        raise ValueError(f'İzin verilmeyen dosya uzantısı ({ext or "(uzantısız)"}); izinli: {sorted(allowed_extensions)}')
    return norm


def validate_source_root(source_root, *, project_kind=PROJECT_KIND_EXTERNAL, allow_ankare_dev=False):
    """Validate an operator-selected source project directory against strict denylist & containment."""
    if project_kind not in VALID_PROJECT_KINDS:
        raise ValueError(f'Geçersiz kaynak proje türü: {project_kind!r}')
    if not isinstance(source_root, (str, Path)) or not str(source_root).strip():
        raise ValueError('Kaynak proje dizini seçilmelidir')
    raw_path = Path(str(source_root))
    if not raw_path.is_absolute():
        raise ValueError('Kaynak proje dizini mutlak yol olmalıdır')
    if '..' in raw_path.parts:
        raise ValueError('Kaynak proje yolunda ".." yasaktır')
    # Reject symlinked root or symlinked path components BEFORE resolving.
    fd = _open_dir_nofollow(raw_path)
    os.close(fd)
    resolved = raw_path.resolve(strict=True)
    res_str = str(resolved)
    res_low = res_str.lower()

    if resolved == Path('/'):
        raise RecoveryRequired('Kök dosya sistemi (/) kaynak proje olarak seçilemez')
    home = Path.home().resolve()
    if resolved == home:
        raise RecoveryRequired('Kullanıcı ana dizini ($HOME) doğrudan kaynak proje olarak seçilemez')
    for sys_root in _FORBIDDEN_SYSTEM_ROOTS:
        sr = Path(sys_root)
        if resolved == sr or _is_subpath(resolved, sr):
            raise RecoveryRequired(f'Sistem / Proxmox dizini kaynak proje olamaz: {res_str}')
    for rel_bad in _FORBIDDEN_HOME_REL:
        bad_dir = (home / rel_bad).resolve()
        if resolved == bad_dir or _is_subpath(resolved, bad_dir) or _is_subpath(bad_dir, resolved):
            raise RecoveryRequired(f'Korunan kurulum/yapılandırma/sır dizini seçilemez: {rel_bad}')
    for tok in _FORBIDDEN_PATH_TOKENS:
        if tok in res_low:
            raise RecoveryRequired(f'Korunan arşiv/sınır yolu kaynak proje olamaz ({tok})')

    # Explicit AnkaRe DEV distinction: NEVER allow silently editing AnkaRe DEV under external_source_project!
    dev_root = ANKARE_DEV_REPO_ROOT
    is_dev_tree = (resolved == dev_root or _is_subpath(resolved, dev_root) or _is_subpath(dev_root, resolved))
    if is_dev_tree:
        if project_kind != PROJECT_KIND_ANKARE_DEV or not allow_ankare_dev:
            raise RecoveryRequired(
                'AnkaRe DEV kaynak ağacı yalnız operatör açıkça "AnkaRe DEV kaynağı (izole scratch)" '
                'seçeneğini onayladığında hedeflenebilir; kendi kaynağını kendiliğinden seçemez'
            )
        if resolved != dev_root:
            raise RecoveryRequired('AnkaRe DEV kaynak hedefi tam depo kökü olmalıdır')
    else:
        if project_kind == PROJECT_KIND_ANKARE_DEV:
            raise RecoveryRequired('Seçilen dizin AnkaRe DEV depo kökü değil')
    return resolved


def validate_scratch_root(scratch_root, source_root):
    """Validate that scratch_root is strictly isolated from source_root and protected locations."""
    if not isinstance(scratch_root, (str, Path)) or not str(scratch_root).strip():
        raise ValueError('İzole scratch çalışma dizini gereklidir')
    s_path = Path(str(scratch_root))
    if not s_path.is_absolute() or '..' in s_path.parts:
        raise ValueError('Scratch dizini mutlak ve temiz bir yol olmalıdır')
    # Ensure no existing component in scratch_root is a symlink.
    cur = Path(s_path.anchor)
    for part in s_path.parts[1:]:
        cur = cur / part
        if cur.exists() or cur.is_symlink():
            st_l = os.lstat(cur)
            if stat.S_ISLNK(st_l.st_mode):
                raise RecoveryRequired(f'Symlink scratch dizin bileşeni reddedildi: {cur}')
            if not stat.S_ISDIR(st_l.st_mode):
                raise RecoveryRequired(f'Scratch yolu bir dizin değil: {cur}')
    src_resolved = Path(source_root).resolve(strict=True)
    # Resolve parent if scratch doesn't exist yet.
    if s_path.exists():
        scr_resolved = s_path.resolve(strict=True)
    else:
        parent_res = s_path.parent.resolve(strict=True)
        scr_resolved = parent_res / s_path.name
    if scr_resolved == src_resolved or _is_subpath(scr_resolved, src_resolved) or _is_subpath(src_resolved, scr_resolved):
        raise RecoveryRequired('Scratch dizini kaynak proje diziniyle örtüşemez (tam izolasyon zorunludur)')
    home = Path.home().resolve()
    for rel_bad in _FORBIDDEN_HOME_REL:
        bad_dir = (home / rel_bad).resolve()
        if scr_resolved == bad_dir or _is_subpath(scr_resolved, bad_dir):
            raise RecoveryRequired(f'Scratch dizini korunan alana yerleştirilemez: {rel_bad}')
    for sys_root in _FORBIDDEN_SYSTEM_ROOTS:
        sr = Path(sys_root)
        if scr_resolved == sr or _is_subpath(scr_resolved, sr):
            raise RecoveryRequired(f'Scratch dizini sistem alanına yerleştirilemez: {sys_root}')
    return scr_resolved


def _walk_parent_dirfd(root_fd: int, parts, *, create_dirs=False):
    """Walk directory segments relative to root_fd strictly with O_NOFOLLOW + ownership/mode checks."""
    cur_fd = os.dup(root_fd)
    try:
        for seg in parts:
            if create_dirs:
                try:
                    os.mkdir(seg, 0o700, dir_fd=cur_fd)
                except FileExistsError:
                    pass
            nxt_fd = os.open(seg, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt_fd
            st = os.fstat(cur_fd)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or (st.st_mode & 0o002):
                raise RecoveryRequired(f'Güvenli olmayan alt dizin tespit edildi: {seg!r}')
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def read_regular_text_file_nofollow(root_dir: Path, rel_path: str, *, allowed_extensions=ALLOWED_SOURCE_EXTENSIONS):
    """Race-safe O_NOFOLLOW + dir_fd + fstat read of a regular UTF-8 text source file.

    Returns (text, sha256_hex, size_bytes). Rejects symlinks, hardlinks (st_nlink > 1),
    non-regular files, world-writable files, binaries/NUL bytes, and oversized files.
    """
    norm = normalize_relative_source_path(rel_path, allowed_extensions=allowed_extensions)
    parts = norm.split('/')
    root_fd = _open_dir_nofollow(Path(root_dir))
    parent_fd = None
    file_fd = None
    try:
        parent_fd = _walk_parent_dirfd(root_fd, parts[:-1], create_dirs=False)
        file_fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent_fd)
        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            raise RecoveryRequired(f'Normal dosya değil (özel düğüm reddedildi): {norm}')
        if st.st_uid != os.getuid():
            raise RecoveryRequired(f'Dosya sahibi mevcut kullanıcı değil: {norm}')
        if st.st_nlink != 1:
            raise RecoveryRequired(f'Hardlink (st_nlink={st.st_nlink}) güvenlik nedeniyle reddedildi: {norm}')
        if st.st_mode & 0o002:
            raise RecoveryRequired(f'Herkese yazılabilir (world-writable) dosya reddedildi: {norm}')
        if st.st_size > MAX_SOURCE_FILE_BYTES:
            raise ValueError(f'Kaynak dosya boyut sınırını aşıyor ({st.st_size} > {MAX_SOURCE_FILE_BYTES}): {norm}')
        chunks = []
        total = 0
        while True:
            buf = os.read(file_fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > MAX_SOURCE_FILE_BYTES:
                raise ValueError(f'Kaynak dosya okuma boyut sınırını aştı: {norm}')
            chunks.append(buf)
        raw = b''.join(chunks)
    except OSError as exc:
        raise RecoveryRequired(f'Güvenli dosya okuma hatası ({norm}): {exc.strerror or exc}') from exc
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if parent_fd is not None:
            os.close(parent_fd)
        os.close(root_fd)

    if any(raw.startswith(m) for m in _BINARY_MAGICS) or b'\x00' in raw:
        raise RecoveryRequired(f'İkili dosya içeriği tespit edildi; kaynak düzenleme modunda reddedildi: {norm}')
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise RecoveryRequired(f'UTF-8 olmayan ikili/bozuk metin dosyası reddedildi: {norm}') from exc
    return text, hashlib.sha256(raw).hexdigest(), len(raw)


def write_regular_text_file_atomic_nofollow(
    root_dir: Path,
    rel_path: str,
    new_text: str,
    *,
    expected_base_sha256=None,
    create_parents=False,
    allowed_extensions=ALLOWED_SOURCE_EXTENSIONS,
):
    """Race-safe atomic text write inside root_dir via dir_fd + O_NOFOLLOW + fsync + os.replace.

    Never sets executable bits (mode 0o600). Re-verifies expected_base_sha256 on the live
    target file descriptor before replacement when provided.
    Returns (before_bytes_or_None, before_sha_or_None, after_sha, after_size).
    """
    norm = normalize_relative_source_path(rel_path, allowed_extensions=allowed_extensions)
    if not isinstance(new_text, str):
        raise ValueError('Yazılacak içerik metin olmalıdır')
    raw_new = new_text.encode('utf-8')
    if len(raw_new) > MAX_SOURCE_FILE_BYTES:
        raise ValueError(f'Yeni dosya içeriği boyut sınırını aşıyor ({len(raw_new)} > {MAX_SOURCE_FILE_BYTES})')
    if b'\x00' in raw_new or any(raw_new.startswith(m) for m in _BINARY_MAGICS):
        raise RecoveryRequired('İkili içerik yazımı kaynak düzenleme modunda reddedildi')
    after_sha = hashlib.sha256(raw_new).hexdigest()
    parts = norm.split('/')
    leaf = parts[-1]

    root_fd = _open_dir_nofollow(Path(root_dir))
    parent_fd = None
    tmp_name = f'.ankare-tmp-{uuid.uuid4().hex[:16]}'
    tmp_created = False
    try:
        parent_fd = _walk_parent_dirfd(root_fd, parts[:-1], create_dirs=create_parents)
        before_raw = None
        before_sha = None
        # Re-verify existing file (if expected_base_sha256 is set or file exists).
        try:
            old_fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent_fd)
        except FileNotFoundError:
            old_fd = None
            if expected_base_sha256 is not None:
                raise RecoveryRequired(f'Hedef dosya bulunamadı (beklenen temel SHA-256 uyuşmuyor): {norm}')
        if old_fd is not None:
            try:
                st = os.fstat(old_fd)
                if not stat.S_ISREG(st.st_mode):
                    raise RecoveryRequired(f'Hedef normal dosya değil: {norm}')
                if st.st_uid != os.getuid():
                    raise RecoveryRequired(f'Hedef dosya sahibi uyuşmuyor: {norm}')
                if st.st_nlink != 1:
                    raise RecoveryRequired(f'Hedef dosya hardlink (st_nlink={st.st_nlink}); yazma reddedildi: {norm}')
                if st.st_mode & 0o002:
                    raise RecoveryRequired(f'Herkese yazılabilir hedef dosya reddedildi: {norm}')
                if st.st_size > MAX_SOURCE_FILE_BYTES:
                    raise RecoveryRequired(f'Hedef dosya boyut sınırını aşıyor: {norm}')
                bufs = []
                tot = 0
                while True:
                    c = os.read(old_fd, 65536)
                    if not c:
                        break
                    tot += len(c)
                    if tot > MAX_SOURCE_FILE_BYTES:
                        raise RecoveryRequired(f'Hedef dosya okuma sınırı aşıldı: {norm}')
                    bufs.append(c)
                before_raw = b''.join(bufs)
                before_sha = hashlib.sha256(before_raw).hexdigest()
            finally:
                os.close(old_fd)
            if expected_base_sha256 is not None and before_sha != expected_base_sha256:
                raise RecoveryRequired(
                    f'Eski temel özet (stale base digest) tespit edildi ({norm}): '
                    f'beklenen={expected_base_sha256[:16]}…, mevcut={before_sha[:16]}…'
                )

        # Write atomically into a brand-new O_EXCL | O_NOFOLLOW temp file in the SAME parent_fd (0o600, non-exec).
        tmp_fd = os.open(tmp_name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=parent_fd)
        tmp_created = True
        try:
            view = memoryview(raw_new)
            written = 0
            while written < len(raw_new):
                n = os.write(tmp_fd, view[written:])
                if n <= 0:
                    raise OSError('Atomic write truncated')
                written += n
            os.fsync(tmp_fd)
        finally:
            os.close(tmp_fd)

        # Atomic rename within same parent_fd.
        os.replace(tmp_name, leaf, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        tmp_created = False
        try:
            os.fsync(parent_fd)
        except OSError:
            pass
        return before_raw, before_sha, after_sha, len(raw_new)
    except OSError as exc:
        raise RecoveryRequired(f'Atomik güvenli yazma hatası ({norm}): {exc.strerror or exc}') from exc
    finally:
        if tmp_created and parent_fd is not None:
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except OSError:
                pass
        if parent_fd is not None:
            os.close(parent_fd)
        os.close(root_fd)


def build_source_edit_config(
    source_root,
    allowed_files,
    scratch_root,
    *,
    project_kind=PROJECT_KIND_EXTERNAL,
    allow_ankare_dev=False,
    allowed_extensions=None,
    allow_promotion=False,
):
    """Build and pin a validated `rea.engineer-source-edit/1` configuration document.

    Reads every allowlisted file safely via O_NOFOLLOW + dir_fd + fstat to compute
    pre-edit pinned SHA-256 hashes. Does NOT mutate source_root.
    """
    resolved_src = validate_source_root(source_root, project_kind=project_kind, allow_ankare_dev=allow_ankare_dev)
    resolved_scr = validate_scratch_root(scratch_root, resolved_src)

    if allowed_extensions is None:
        exts = sorted(ALLOWED_SOURCE_EXTENSIONS)
    else:
        exts = sorted({str(e).lower() for e in allowed_extensions})
        if not exts or any(e not in ALLOWED_SOURCE_EXTENSIONS for e in exts):
            raise ValueError('İzin verilmeyen kaynak uzantı alt kümesi')
    exts_set = frozenset(exts)

    if not isinstance(allowed_files, (list, tuple)) or not 1 <= len(allowed_files) <= MAX_ALLOWED_FILES:
        raise ValueError(f'En az 1 ve en fazla {MAX_ALLOWED_FILES} kaynak dosya izin listesine eklenmelidir')
    norm_files = []
    seen = set()
    for rf in allowed_files:
        nf = normalize_relative_source_path(rf, allowed_extensions=exts_set)
        if nf in seen:
            raise ValueError(f'Yinelenen izinli dosya yolu: {nf}')
        seen.add(nf)
        norm_files.append(nf)
    norm_files.sort()

    pinned_hashes = {}
    for nf in norm_files:
        _text, digest, _sz = read_regular_text_file_nofollow(resolved_src, nf, allowed_extensions=exts_set)
        pinned_hashes[nf] = digest

    if type(allow_promotion) is not bool:
        raise ValueError('allow_promotion mantıksal (bool) olmalıdır')

    return {
        'schema': SOURCE_EDIT_SCHEMA,
        'project_kind': project_kind,
        'source_root': str(resolved_src),
        'scratch_root': str(resolved_scr),
        'allowed_extensions': exts,
        'allowed_files': norm_files,
        'pinned_file_hashes': pinned_hashes,
        'max_file_bytes': MAX_SOURCE_FILE_BYTES,
        'max_diff_lines': MAX_DIFF_LINES,
        'allow_promotion': allow_promotion,
        'binary_patching_enabled': False,
        'require_per_patch_approval': True,
    }


def validate_source_edit_config(doc):
    """Fail-closed validation of a pinned `rea.engineer-source-edit/1` policy block."""
    if not isinstance(doc, dict):
        raise ValueError('Geçersiz kaynak düzenleme yapılandırması')
    expected = {
        'schema', 'project_kind', 'source_root', 'scratch_root', 'allowed_extensions',
        'allowed_files', 'pinned_file_hashes', 'max_file_bytes', 'max_diff_lines',
        'allow_promotion', 'binary_patching_enabled', 'require_per_patch_approval',
    }
    if set(doc) != expected or doc.get('schema') != SOURCE_EDIT_SCHEMA:
        raise ValueError('Geçersiz kaynak düzenleme şeması')
    if doc.get('binary_patching_enabled') is not False:
        raise ValueError('İkili yama (binary patching) kaynak düzenleme modunda açılamaz')
    if doc.get('require_per_patch_approval') is not True:
        raise ValueError('Yama başına açık operatör onayı devre dışı bırakılamaz')
    if type(doc.get('allow_promotion')) is not bool:
        raise ValueError('allow_promotion bool olmalıdır')
    if type(doc.get('max_file_bytes')) is not int or not 1024 <= doc['max_file_bytes'] <= MAX_SOURCE_FILE_BYTES:
        raise ValueError('Geçersiz max_file_bytes sınırı')
    if type(doc.get('max_diff_lines')) is not int or not 10 <= doc['max_diff_lines'] <= MAX_DIFF_LINES:
        raise ValueError('Geçersiz max_diff_lines sınırı')

    kind = doc.get('project_kind')
    src_root = validate_source_root(
        doc.get('source_root'),
        project_kind=kind,
        allow_ankare_dev=(kind == PROJECT_KIND_ANKARE_DEV),
    )
    validate_scratch_root(doc.get('scratch_root'), src_root)

    exts = doc.get('allowed_extensions')
    if (not isinstance(exts, list) or not exts or len(exts) != len(set(exts))
            or any(not isinstance(e, str) or e not in ALLOWED_SOURCE_EXTENSIONS for e in exts)):
        raise ValueError('Geçersiz izinli uzantı listesi')
    exts_set = frozenset(exts)

    files = doc.get('allowed_files')
    if (not isinstance(files, list) or not 1 <= len(files) <= MAX_ALLOWED_FILES
            or len(files) != len(set(files))):
        raise ValueError('Geçersiz izinli dosya listesi')
    for rf in files:
        norm = normalize_relative_source_path(rf, allowed_extensions=exts_set)
        if norm != rf:
            raise ValueError(f'İzinli dosya yolu normalize değil: {rf!r}')

    pinned = doc.get('pinned_file_hashes')
    if not isinstance(pinned, dict) or set(pinned) != set(files):
        raise ValueError('Sabitlenmiş dosya SHA-256 eşlemesi izinli dosya listesiyle uyuşmuyor')
    for rf, h in pinned.items():
        if not isinstance(h, str) or not _HEX64.fullmatch(h):
            raise ValueError(f'Geçersiz sabit SHA-256 ({rf})')
    return copy.deepcopy(doc)


def stage_isolated_scratch(source_edit_config):
    """Materialize (or verify) the isolated scratch copy of ONLY the allowlisted pinned files.

    Re-verifies source_root files against `pinned_file_hashes` BEFORE staging so live source
    drift fails closed. Idempotent: if scratch already contains valid files (possibly already
    patched by earlier approved scratch edits), does NOT overwrite existing scratch files!
    Returns manifest dict with scratch_root and staged file metadata.
    """
    cfg = validate_source_edit_config(source_edit_config)
    src_root = Path(cfg['source_root'])
    scr_root = Path(cfg['scratch_root'])
    exts = frozenset(cfg['allowed_extensions'])

    # Create scratch_root safely with mode 0o700 (rejecting any symlink).
    if not scr_root.exists():
        scr_root.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.mkdir(scr_root, 0o700)
    validate_scratch_root(scr_root, src_root)
    fd_check = _open_dir_nofollow(scr_root)
    os.close(fd_check)

    staged = {}
    for rel in cfg['allowed_files']:
        # Check whether scratch already has this file (e.g., resuming an active run with prior scratch edits).
        scr_file = scr_root / rel
        if scr_file.exists() or scr_file.is_symlink():
            _txt, cur_sha, sz = read_regular_text_file_nofollow(scr_root, rel, allowed_extensions=exts)
            staged[rel] = {'status': 'existing_scratch', 'scratch_sha256': cur_sha, 'size': sz}
            continue
        # Copy strictly from source_root after verifying exact pinned_file_hashes!
        src_text, src_sha, src_sz = read_regular_text_file_nofollow(src_root, rel, allowed_extensions=exts)
        if src_sha != cfg['pinned_file_hashes'][rel]:
            raise RecoveryRequired(
                f'Kaynak dosya sabitlenmiş SHA-256 özetinden sapmış ({rel}); izole scratch kopyalama durduruldu'
            )
        _b, _bs, after_sha, after_sz = write_regular_text_file_atomic_nofollow(
            scr_root, rel, src_text, expected_base_sha256=None, create_parents=True, allowed_extensions=exts,
        )
        if after_sha != src_sha:
            raise RecoveryRequired(f'Scratch kopyalama SHA-256 doğrulaması başarısız: {rel}')
        staged[rel] = {'status': 'staged_fresh', 'scratch_sha256': after_sha, 'size': after_sz}
    return {
        'schema': 'rea.engineer-scratch-manifest/1',
        'scratch_root': str(scr_root),
        'source_root': str(src_root),
        'files': staged,
    }


def static_validate_source(rel_path: str, original_text: str, new_text: str):
    """Pure static policy & grammar check with ZERO code execution or subprocess spawning."""
    if not isinstance(new_text, str):
        return {'engine': 'static_policy', 'ok': False, 'error': 'Yeni içerik metin değil'}
    raw = new_text.encode('utf-8')
    if b'\x00' in raw or any(raw.startswith(m) for m in _BINARY_MAGICS):
        return {'engine': 'static_policy', 'ok': False, 'error': 'İkili içerik yasaktır'}
    if len(raw) > MAX_SOURCE_FILE_BYTES:
        return {'engine': 'static_policy', 'ok': False, 'error': 'Dosya boyut sınırı aşıldı'}

    # Check newly introduced forbidden boundary escape strings.
    orig_low = (original_text or '').lower()
    new_low = new_text.lower()
    for pat in _FORBIDDEN_PATCH_INJECTION_PATTERNS:
        if pat in new_low and pat not in orig_low:
            return {
                'engine': 'static_policy',
                'ok': False,
                'error': f'Yama korunan sınır yolu enjekte ediyor ({pat})',
            }

    ext = Path(rel_path).suffix.lower()
    if ext == '.py':
        try:
            ast.parse(new_text, filename=rel_path)
            return {'engine': 'python_ast_parse', 'ok': True, 'error': None}
        except SyntaxError as exc:
            return {
                'engine': 'python_ast_parse',
                'ok': False,
                'error': f'Python sözdizimi hatası (satır {exc.lineno}): {exc.msg}',
            }
    if ext == '.json':
        try:
            json.loads(new_text)
            return {'engine': 'json_parse', 'ok': True, 'error': None}
        except ValueError as exc:
            return {'engine': 'json_parse', 'ok': False, 'error': f'JSON sözdizimi hatası: {exc}'}
    return {'engine': 'text_utf8_static', 'ok': True, 'error': None}


def preview_patch_proposal(source_edit_config, patch_proposal, *, selected_hunk_indices=None):
    """Validate a typed model patch proposal against current isolated scratch and build deterministic unified diff.

    Returns dict with: admissible, rejection_reason, rel_path, expected_base_sha256,
    actual_scratch_sha256, proposed_sha256, unified_diff, diff_line_count, hunks (with per-hunk sha),
    syntax_check, new_text (NOT persisted in SQLite proposal to keep rows compact; recomputed cleanly).
    NEVER modifies any file on disk.
    """
    cfg = validate_source_edit_config(source_edit_config)
    exts = frozenset(cfg['allowed_extensions'])
    scr_root = Path(cfg['scratch_root'])

    if not isinstance(patch_proposal, dict):
        return {'admissible': False, 'rejection_reason': 'patch_not_object'}
    rel_raw = patch_proposal.get('rel_path')
    try:
        rel_path = normalize_relative_source_path(rel_raw, allowed_extensions=exts)
    except Exception as exc:
        return {'admissible': False, 'rejection_reason': f'invalid_rel_path:{str(exc)[:180]}', 'rel_path': str(rel_raw)}
    if rel_path not in cfg['allowed_files']:
        return {'admissible': False, 'rejection_reason': f'file_not_in_allowlist:{rel_path}', 'rel_path': rel_path}

    exp_sha = patch_proposal.get('expected_base_sha256')
    if not isinstance(exp_sha, str) or not _HEX64.fullmatch(exp_sha):
        return {'admissible': False, 'rejection_reason': 'invalid_expected_base_sha256', 'rel_path': rel_path}

    try:
        base_text, actual_sha, _sz = read_regular_text_file_nofollow(scr_root, rel_path, allowed_extensions=exts)
    except Exception as exc:
        return {'admissible': False, 'rejection_reason': f'scratch_read_failed:{str(exc)[:180]}', 'rel_path': rel_path}

    if actual_sha != exp_sha:
        return {
            'admissible': False,
            'rejection_reason': f'stale_base_digest:expected={exp_sha[:12]},actual={actual_sha[:12]}',
            'rel_path': rel_path,
            'expected_base_sha256': exp_sha,
            'actual_scratch_sha256': actual_sha,
        }

    raw_hunks = patch_proposal.get('hunks')
    if not isinstance(raw_hunks, list) or not 1 <= len(raw_hunks) <= MAX_HUNKS_PER_PATCH:
        return {'admissible': False, 'rejection_reason': 'invalid_hunk_count', 'rel_path': rel_path}

    # Determine which hunk indices are active (all for initial preview, or operator-selected subset).
    if selected_hunk_indices is None:
        chosen_indices = list(range(len(raw_hunks)))
    else:
        if (not isinstance(selected_hunk_indices, (list, tuple)) or not selected_hunk_indices
                or len(selected_hunk_indices) != len(set(selected_hunk_indices))
                or any(type(i) is not int or not 0 <= i < len(raw_hunks) for i in selected_hunk_indices)):
            return {'admissible': False, 'rejection_reason': 'invalid_selected_hunk_indices', 'rel_path': rel_path}
        chosen_indices = sorted(selected_hunk_indices)

    # Locate every hunk uniquely in base_text and check non-overlapping spans.
    located = []
    hunk_meta = []
    for idx, hk in enumerate(raw_hunks):
        if not isinstance(hk, dict):
            return {'admissible': False, 'rejection_reason': f'hunk_{idx}_not_object', 'rel_path': rel_path}
        orig = hk.get('expected_original')
        repl = hk.get('replacement')
        rat = hk.get('rationale', '')
        if (not isinstance(orig, str) or not orig or len(orig) > MAX_HUNK_TEXT_CHARS
                or not isinstance(repl, str) or len(repl) > MAX_HUNK_TEXT_CHARS
                or not isinstance(rat, str) or not 1 <= len(rat.strip()) <= 300):
            return {'admissible': False, 'rejection_reason': f'hunk_{idx}_invalid_fields', 'rel_path': rel_path}
        if orig == repl:
            return {'admissible': False, 'rejection_reason': f'hunk_{idx}_noop_edit', 'rel_path': rel_path}
        first = base_text.find(orig)
        if first < 0:
            return {'admissible': False, 'rejection_reason': f'hunk_{idx}_original_not_found', 'rel_path': rel_path}
        second = base_text.find(orig, first + 1)
        if second >= 0:
            return {'admissible': False, 'rejection_reason': f'hunk_{idx}_ambiguous_original_match', 'rel_path': rel_path}
        end = first + len(orig)
        start_line = base_text.count('\n', 0, first) + 1
        end_line = base_text.count('\n', 0, end) + 1
        hk_sha = fingerprint({'expected_original': orig, 'replacement': repl, 'rationale': rat.strip()})
        hunk_meta.append({
            'hunk_index': idx,
            'hunk_sha256': hk_sha,
            'start_line': start_line,
            'end_line': end_line,
            'rationale': rat.strip(),
            'expected_original': orig,
            'replacement': repl,
            'selected': idx in chosen_indices,
        })
        if idx in chosen_indices:
            located.append((first, end, idx, repl))

    located.sort(key=lambda t: t[0])
    for i in range(1, len(located)):
        if located[i][0] < located[i - 1][1]:
            return {'admissible': False, 'rejection_reason': 'overlapping_hunks', 'rel_path': rel_path}

    # Apply chosen hunks deterministically from end to start.
    new_text = base_text
    for start, end, _idx, repl in reversed(located):
        new_text = new_text[:start] + repl + new_text[end:]

    diff_lines = list(difflib.unified_diff(
        base_text.splitlines(keepends=True),
        new_text.splitlines(keepends=True),
        fromfile=f'a/{rel_path}',
        tofile=f'b/{rel_path}',
        n=3,
    ))
    if len(diff_lines) > cfg['max_diff_lines']:
        return {
            'admissible': False,
            'rejection_reason': f'diff_line_budget_exceeded:{len(diff_lines)}>{cfg["max_diff_lines"]}',
            'rel_path': rel_path,
        }
    unified_diff = ''.join(diff_lines)
    syntax = static_validate_source(rel_path, base_text, new_text)
    proposed_sha = hashlib.sha256(new_text.encode('utf-8')).hexdigest()

    return {
        'admissible': bool(syntax['ok']),
        'rejection_reason': None if syntax['ok'] else f'static_validation_failed:{syntax["error"]}',
        'rel_path': rel_path,
        'expected_base_sha256': exp_sha,
        'actual_scratch_sha256': actual_sha,
        'proposed_sha256': proposed_sha,
        'unified_diff': unified_diff,
        'diff_line_count': len(diff_lines),
        'hunks': hunk_meta,
        'selected_hunk_indices': chosen_indices,
        'syntax_check': syntax,
        'new_text': new_text,
    }


def _save_backup_snapshot(backup_dir: Path, tag: str, rel_path: str, before_bytes: bytes, before_sha: str):
    """Save an immutable pre-write backup file (mode 0o600, O_EXCL) + metadata JSON."""
    backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd_chk = _open_dir_nofollow(backup_dir)
    os.close(fd_chk)
    safe_name = rel_path.replace('/', '__')
    bak_name = f'{tag}_{before_sha[:12]}_{safe_name}.bak'
    bak_path = backup_dir / bak_name
    if not bak_path.exists():
        fd = os.open(str(bak_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        try:
            os.write(fd, before_bytes)
            os.fsync(fd)
        finally:
            os.close(fd)
    meta_path = backup_dir / f'{tag}_{before_sha[:12]}_{safe_name}.meta.json'
    if not meta_path.exists():
        meta = {
            'schema': 'rea.engineer-backup-snapshot/1',
            'rel_path': rel_path,
            'before_sha256': before_sha,
            'size_bytes': len(before_bytes),
            'backup_file': str(bak_path),
            'created_utc': datetime.now(timezone.utc).isoformat(),
        }
        mfd = os.open(str(meta_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        try:
            os.write(mfd, json.dumps(meta, ensure_ascii=False, indent=2).encode('utf-8'))
            os.fsync(mfd)
        finally:
            os.close(mfd)
    return str(bak_path)


def apply_patch_to_isolated_scratch(
    source_edit_config,
    patch_proposal,
    *,
    backup_dir: Path,
    backup_tag: str,
    selected_hunk_indices=None,
    _inject_post_write_failure=False,
):
    """Apply an operator-approved patch atomically to the ISOLATED SCRATCH COPY ONLY.

    Saves pre-write backup snapshot, re-checks base SHA-256 & static syntax, writes atomically
    via dir_fd + O_NOFOLLOW, verifies post-write SHA-256, and rolls back automatically on failure.
    NEVER touches `source_root`.
    """
    cfg = validate_source_edit_config(source_edit_config)
    exts = frozenset(cfg['allowed_extensions'])
    scr_root = Path(cfg['scratch_root'])

    preview = preview_patch_proposal(cfg, patch_proposal, selected_hunk_indices=selected_hunk_indices)
    if not preview.get('admissible'):
        raise RecoveryRequired(
            'Yama izole scratch alanına uygulanamadı: ' + str(preview.get('rejection_reason') or 'inadmissible')
        )
    rel_path = preview['rel_path']
    exp_sha = preview['expected_base_sha256']
    new_text = preview['new_text']
    expected_after_sha = preview['proposed_sha256']

    # Read exact bytes via no-follow FD and save immutable pre-write backup BEFORE any write.
    before_text, live_sha, _sz = read_regular_text_file_nofollow(scr_root, rel_path, allowed_extensions=exts)
    if live_sha != exp_sha:
        raise RecoveryRequired(
            f'TOCTOU / eski temel özet tespit edildi ({rel_path}): beklenen={exp_sha[:12]}, mevcut={live_sha[:12]}'
        )
    before_bytes = before_text.encode('utf-8')
    backup_path = _save_backup_snapshot(Path(backup_dir), backup_tag, rel_path, before_bytes, live_sha)

    try:
        _braw, bsha, after_sha, after_size = write_regular_text_file_atomic_nofollow(
            scr_root,
            rel_path,
            new_text,
            expected_base_sha256=exp_sha,
            create_parents=False,
            allowed_extensions=exts,
        )
        if _inject_post_write_failure:
            raise RecoveryRequired('Simulated post-write verification failure for rollback test')
        # Re-read and verify post-write SHA-256 + static grammar.
        verify_text, verify_sha, _vsz = read_regular_text_file_nofollow(scr_root, rel_path, allowed_extensions=exts)
        verify_syn = static_validate_source(rel_path, before_text, verify_text)
        if verify_sha != expected_after_sha or verify_sha != after_sha or not verify_syn['ok']:
            raise RecoveryRequired(f'Yazma sonrası bütünlük/sözdizimi doğrulaması başarısız: {rel_path}')
    except Exception as exc:
        # Automatic rollback from pre-write backup snapshot!
        try:
            write_regular_text_file_atomic_nofollow(
                scr_root, rel_path, before_text, expected_base_sha256=None, create_parents=False, allowed_extensions=exts,
            )
            rolled_back = True
        except Exception:
            rolled_back = False
        raise RecoveryRequired(
            f'Scratch yama yazımı başarısız (geri alma={rolled_back}; yedek={backup_path}): {exc}'
        ) from exc

    return {
        'schema': 'rea.engineer-scratch-apply/1',
        'applied_to': 'isolated_scratch_only',
        'live_source_modified': False,
        'rel_path': rel_path,
        'scratch_root': str(scr_root),
        'before_sha256': bsha,
        'after_sha256': after_sha,
        'after_size_bytes': after_size,
        'backup_path': backup_path,
        'selected_hunk_indices': preview['selected_hunk_indices'],
        'unified_diff': preview['unified_diff'],
        'diff_line_count': preview['diff_line_count'],
        'syntax_check': preview['syntax_check'],
    }


def promote_scratch_file_to_source(
    source_edit_config,
    rel_path: str,
    *,
    expected_scratch_sha256: str,
    backup_dir: Path,
    backup_tag: str,
    confirm_dev_merge: bool = False,
    _inject_post_write_failure: bool = False,
):
    """Explicitly promote ONE verified scratch file to the operator-selected source_root.

    Default DISABLED (`allow_promotion=False` in policy fails closed).
    For `ankare_dev_source`, additionally requires `confirm_dev_merge=True`.
    Re-verifies original source file STILL matches `pinned_file_hashes[rel_path]` (stale source
    fails closed), saves pre-promotion backup snapshot, writes atomically via dir_fd + O_NOFOLLOW,
    verifies post-write SHA-256, and rolls back automatically on failure.
    """
    cfg = validate_source_edit_config(source_edit_config)
    if cfg.get('allow_promotion') is not True:
        raise RecoveryRequired(
            'Canlı kaynağa aktarma (promotion) varsayılan olarak KAPALIDIR; '
            'yalnız izole scratch kopyasında yama hazırlanır'
        )
    if cfg['project_kind'] == PROJECT_KIND_ANKARE_DEV and confirm_dev_merge is not True:
        raise RecoveryRequired(
            'AnkaRe DEV kaynak ağacına aktarma için ayrı açık operatör birleştirme onayı (confirm_dev_merge) gereklidir'
        )
    exts = frozenset(cfg['allowed_extensions'])
    norm = normalize_relative_source_path(rel_path, allowed_extensions=exts)
    if norm not in cfg['allowed_files']:
        raise RecoveryRequired(f'Dosya izin listesinde değil: {norm}')
    if not isinstance(expected_scratch_sha256, str) or not _HEX64.fullmatch(expected_scratch_sha256):
        raise ValueError('Geçersiz beklenen scratch SHA-256')

    scr_root = Path(cfg['scratch_root'])
    src_root = Path(cfg['source_root'])
    pinned_src_sha = cfg['pinned_file_hashes'][norm]

    # Verify scratch file matches exact verified applied scratch SHA-256.
    scr_text, scr_sha, _ssz = read_regular_text_file_nofollow(scr_root, norm, allowed_extensions=exts)
    if scr_sha != expected_scratch_sha256:
        raise RecoveryRequired(
            f'Scratch dosya özeti doğrulanmış yama sonucuyla uyuşmuyor ({norm}): '
            f'beklenen={expected_scratch_sha256[:12]}, mevcut={scr_sha[:12]}'
        )
    # Verify original source file has NOT drifted since policy pin.
    orig_text, orig_sha, _osz = read_regular_text_file_nofollow(src_root, norm, allowed_extensions=exts)
    if orig_sha != pinned_src_sha:
        raise RecoveryRequired(
            f'Orijinal kaynak dosya sabitlenmiş özetten sapmış (stale source digest, {norm}): '
            f'sabit={pinned_src_sha[:12]}, mevcut={orig_sha[:12]}'
        )
    syn = static_validate_source(norm, orig_text, scr_text)
    if not syn['ok']:
        raise RecoveryRequired(f'Aktarma öncesi statik doğrulama başarısız: {syn["error"]}')

    # Save immutable pre-promotion backup of original source file!
    promo_backup_dir = Path(backup_dir) / 'promotion-backups'
    backup_path = _save_backup_snapshot(promo_backup_dir, backup_tag, norm, orig_text.encode('utf-8'), orig_sha)

    try:
        _braw, bsha, after_sha, after_size = write_regular_text_file_atomic_nofollow(
            src_root,
            norm,
            scr_text,
            expected_base_sha256=pinned_src_sha,
            create_parents=False,
            allowed_extensions=exts,
        )
        if _inject_post_write_failure:
            raise RecoveryRequired('Simulated promotion post-write failure for rollback test')
        _vt, vsha, _vsz = read_regular_text_file_nofollow(src_root, norm, allowed_extensions=exts)
        if vsha != scr_sha or vsha != after_sha:
            raise RecoveryRequired(f'Aktarma sonrası SHA-256 doğrulaması başarısız: {norm}')
    except Exception as exc:
        try:
            write_regular_text_file_atomic_nofollow(
                src_root, norm, orig_text, expected_base_sha256=None, create_parents=False, allowed_extensions=exts,
            )
            rolled_back = True
        except Exception:
            rolled_back = False
        raise RecoveryRequired(
            f'Kaynağa aktarma başarısız (geri alma={rolled_back}; yedek={backup_path}): {exc}'
        ) from exc

    return {
        'schema': 'rea.engineer-source-promotion/1',
        'promoted_to': str(src_root),
        'project_kind': cfg['project_kind'],
        'rel_path': norm,
        'before_source_sha256': bsha,
        'after_source_sha256': after_sha,
        'after_size_bytes': after_size,
        'backup_path': backup_path,
        'syntax_check': syn,
    }


def collect_scratch_context_for_model(source_edit_config, *, max_total_chars=12000):
    """Read bounded, UTF-8 text excerpts + exact SHA-256 digests of allowlisted scratch files for model input."""
    cfg = validate_source_edit_config(source_edit_config)
    stage_isolated_scratch(cfg)
    scr_root = Path(cfg['scratch_root'])
    exts = frozenset(cfg['allowed_extensions'])
    files_out = []
    remaining = max_total_chars
    for rel in cfg['allowed_files']:
        text, sha, sz = read_regular_text_file_nofollow(scr_root, rel, allowed_extensions=exts)
        per_file_cap = max(800, remaining // max(1, len(cfg['allowed_files']) - len(files_out)))
        truncated = len(text) > per_file_cap
        excerpt = text[:per_file_cap]
        remaining = max(0, remaining - len(excerpt))
        files_out.append({
            'rel_path': rel,
            'current_scratch_sha256': sha,
            'size_bytes': sz,
            'line_count': len(text.splitlines()),
            'content': excerpt,
            'truncated': truncated,
        })
    return files_out


def register_engineer_code_edit_operations(registry):
    """Register scoped scratch patch apply & optional promotion operations in RunCoordinator registry."""
    from rea_model_adapter import object_schema
    from rea_run_coordinator import local_discovery

    apply_schema = object_schema({
        'proposal_ref': {'type': 'integer', 'minimum': 1},
        'patch_index': {'type': 'integer', 'minimum': 0},
        'approval_ref': {'type': 'integer', 'minimum': 1},
        'rel_path': {'type': 'string', 'minLength': 1, 'maxLength': 256},
        'patch_sha256': {'type': 'string', 'minLength': 64, 'maxLength': 64},
    })
    promote_schema = object_schema({
        'proposal_ref': {'type': 'integer', 'minimum': 1},
        'patch_index': {'type': 'integer', 'minimum': 0},
        'promotion_approval_ref': {'type': 'integer', 'minimum': 1},
        'rel_path': {'type': 'string', 'minLength': 1, 'maxLength': 256},
        'scratch_sha256': {'type': 'string', 'minLength': 64, 'maxLength': 64},
    })
    if 'engineer.apply_patch' not in registry.operations:
        registry.register(Operation(
            'engineer.apply_patch',
            '1',
            apply_schema,
            None,
            effect='temporary',
            resource='engineer_scratch',
            discover=local_discovery,
            recover=None,
            max_attempts=1,
            verification='Isolated scratch O_NOFOLLOW atomic apply with pre-write backup, SHA-256 pin & static AST validation',
            rollback='Automatic rollback from immutable pre-write backup snapshot on write/verification error',
        ))
    if 'engineer.promote_patch' not in registry.operations:
        registry.register(Operation(
            'engineer.promote_patch',
            '1',
            promote_schema,
            None,
            effect='temporary',
            resource='engineer_promotion',
            discover=local_discovery,
            recover=None,
            max_attempts=1,
            verification='Explicit operator-approved promotion from verified scratch to pinned source with backup & rollback',
            rollback='Automatic rollback from immutable pre-promotion backup snapshot on write/verification error',
        ))
