# Fixed, reviewed, strictly read-only Linux POSIX RE tool catalog discovery (never executes tools; Python 3).
import datetime, hashlib, json, os, platform, socket, stat, sys
from pathlib import Path

raw = sys.stdin.read(65537)
if len(raw) > 65536:
    raise SystemExit('Input budget')
q = json.loads(raw)
if not isinstance(q, dict) or q.get('schema') != 'rea.lab-linux-tools-discover-query/1' or not q.get('nonce'):
    raise SystemExit('Bad query')
if platform.system() != 'Linux':
    raise SystemExit('Non-Linux host refused')

TRUSTED_ROOTS = ('/usr/bin', '/bin', '/usr/sbin', '/sbin', '/usr/local/bin', '/usr/lib', '/opt')
BAD_SEGMENTS = {'tmp', 'var', 'dev', 'downloads', 'desktop'}

def under_trusted(path_str):
    if not path_str.startswith('/') or '..' in path_str.split('/'):
        return False
    low = path_str.lower()
    if any(low.startswith(bad) for bad in ('/tmp/', '/var/tmp/', '/dev/shm/', '/home/', '/root/')):
        return False
    return any(path_str == r or path_str.startswith(r + '/') for r in TRUSTED_ROOTS)

def sha256_file(path_obj):
    h = hashlib.sha256()
    with open(path_obj, 'rb') as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()

def inspect_candidate(cand_path, source, allowed_names):
    row = {'path': cand_path, 'state': 'unavailable', 'source': source}
    try:
        p = Path(cand_path)
        if not p.exists():
            return row
        resolved = str(p.resolve(strict=True))
        st = os.stat(resolved)
        if not stat.S_ISREG(st.st_mode):
            row['state'] = 'blocked'
            row['blocked_reason'] = 'not_regular_file'
            return row
        if not os.access(resolved, os.X_OK):
            row['state'] = 'blocked'
            row['blocked_reason'] = 'not_executable'
            return row
        if st.st_mode & 0o002:
            row['state'] = 'blocked'
            row['blocked_reason'] = 'world_writable'
            return row
        if not under_trusted(resolved):
            row['state'] = 'blocked'
            row['blocked_reason'] = 'untrusted_root'
            return row
        cand_name = p.name
        res_name = Path(resolved).name
        if allowed_names and cand_name not in allowed_names and res_name not in allowed_names:
            row['state'] = 'blocked'
            row['blocked_reason'] = 'wrong_binary_name'
            return row
        row['state'] = 'available'
        row['path'] = cand_path
        row['resolved_path'] = resolved
        row['size_bytes'] = int(st.st_size)
        row['mode_octal'] = oct(stat.S_IMODE(st.st_mode))
        if st.st_size <= 67108864:
            row['sha256'] = sha256_file(resolved)
        else:
            row['sha256'] = None
        return row
    except OSError:
        row['state'] = 'blocked'
        row['blocked_reason'] = 'stat_or_read_error'
        return row

catalog = q.get('catalog')
if not isinstance(catalog, list) or len(catalog) > 64:
    raise SystemExit('Bad catalog')

path_dirs = []
for d in os.environ.get('PATH', '/usr/local/bin:/usr/bin:/bin').split(':'):
    d = d.strip()
    if d and under_trusted(d) and Path(d).is_dir() and d not in path_dirs:
        path_dirs.append(d)

items = []
for spec in catalog:
    if not isinstance(spec, dict) or not isinstance(spec.get('id'), str):
        continue
    tid = spec['id']
    allowed = set(spec.get('exe_names') or ())
    cands_in = []
    for p in spec.get('paths') or ():
        cands_in.append((str(p), 'catalog_literal'))
    for d in path_dirs:
        for name in spec.get('exe_names') or ():
            cands_in.append((os.path.join(d, str(name)), 'trusted_path'))
    seen = set()
    cands_out = []
    primary = None
    blocked_any = False
    for cp, src in cands_in:
        if cp in seen:
            continue
        seen.add(cp)
        res = inspect_candidate(cp, src, allowed)
        if res['state'] == 'unavailable' and src == 'trusted_path':
            continue
        cands_out.append(res)
        if res['state'] == 'available' and primary is None:
            primary = res
        elif res['state'] == 'blocked':
            blocked_any = True
    state = 'available' if primary is not None else ('blocked' if blocked_any else 'unavailable')
    items.append({
        'id': tid,
        'category': str(spec.get('category') or ''),
        'state': state,
        'resolved_path': primary['resolved_path'] if primary else None,
        'symlink_path': primary['path'] if (primary and primary['path'] != primary['resolved_path']) else None,
        'discovery_source': primary['source'] if primary else None,
        'version': '',
        'sha256': primary.get('sha256') if primary else None,
        'size_bytes': primary.get('size_bytes') if primary else None,
        'candidates': cands_out[:12],
    })

uid = os.getuid()
account = os.environ.get('USER') or f'uid:{uid}'
resp = {
    'schema': 'rea.lab-linux-tools-discover/1',
    'nonce': str(q['nonce']),
    'echo': str(q.get('echo', '')),
    'observed_utc': datetime.datetime.now(datetime.timezone.utc).isoformat().replace('+00:00', 'Z'),
    'host_name': socket.gethostname()[:128],
    'account': str(account)[:128],
    'elevated': bool(uid == 0),
    'data': {
        'discovery_mode': 'linux_posix_trusted_v1',
        'runtime_executed': False,
        'tools': items,
    },
}
sys.stdout.write(json.dumps(resp, separators=(',', ':'), sort_keys=True))
