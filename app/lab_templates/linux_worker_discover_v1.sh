# Fixed, reviewed, strictly read-only Linux AnkaRe Worker installation discovery (zero writes/installs; Python 3).
import datetime, hashlib, json, os, platform, socket, stat, sys
from pathlib import Path

raw = sys.stdin.read(8193)
if len(raw) > 8192:
    raise SystemExit('Input budget')
q = json.loads(raw)
if not isinstance(q, dict) or q.get('schema') != 'rea.lab-linux-worker-discover-query/1' or not q.get('nonce'):
    raise SystemExit('Bad query')
if platform.system() != 'Linux':
    raise SystemExit('Non-Linux host refused')

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()

os_rel = {}
try:
    p = Path('/etc/os-release')
    if p.is_file():
        for ln in p.read_text(encoding='utf-8', errors='replace').splitlines()[:64]:
            if '=' in ln and not ln.lstrip().startswith('#'):
                k, v = ln.split('=', 1)
                os_rel[k.strip()] = v.strip().strip('"').strip("'")[:160]
except OSError:
    pass

search_bases = [
    Path('/var/lib'),
    Path('/opt'),
    Path.home() / '.local' / 'share',
]
candidates = []
seen = set()
for base in search_bases:
    if not base.is_dir():
        continue
    try:
        for child in sorted(base.iterdir()):
            name = child.name
            if not name.startswith('rea-lab-'):
                continue
            try:
                r = str(child.resolve())
            except OSError:
                continue
            if r in seen or not child.is_dir() or child.is_symlink():
                continue
            seen.add(r)
            manifest_path = child / 'installation-manifest.json'
            client_path = child / 'client-profile.json'
            sock_path = child / 'worker.sock'
            cand = {
                'root': r,
                'manifest_present': manifest_path.is_file() and not manifest_path.is_symlink(),
                'client_profile_present': client_path.is_file() and not client_path.is_symlink(),
                'socket_present': sock_path.exists() and stat.S_ISSOCK(sock_path.lstat().st_mode),
                'manifest_sha256': None,
                'client_profile_sha256': None,
                'expected_worker_id': None,
                'expected_machine_id': None,
                'expected_worker_manifest': None,
                'ready': False,
                'error': None,
            }
            if cand['manifest_present']:
                try:
                    cand['manifest_sha256'] = sha256_file(manifest_path)
                    mdoc = json.loads(manifest_path.read_text(encoding='utf-8'))
                    if isinstance(mdoc, dict):
                        cand['expected_worker_id'] = mdoc.get('worker_id')
                        cand['expected_machine_id'] = mdoc.get('machine_id')
                        cand['expected_worker_manifest'] = mdoc.get('worker_manifest_sha256')
                except Exception as exc:
                    cand['error'] = 'manifest_read_error: ' + type(exc).__name__
            if cand['client_profile_present']:
                try:
                    cand['client_profile_sha256'] = sha256_file(client_path)
                except Exception as exc:
                    cand['error'] = 'client_profile_read_error: ' + type(exc).__name__
            if cand['socket_present']:
                try:
                    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    s.settimeout(2)
                    s.connect(str(sock_path))
                    s.close()
                    cand['ready'] = True
                except OSError:
                    cand['ready'] = False
                    cand['error'] = cand['error'] or 'unix_socket_not_listening'
            candidates.append(cand)
    except OSError:
        continue

uid = os.getuid()
account = os.environ.get('USER') or f'uid:{uid}'
resp = {
    'schema': 'rea.lab-linux-worker-discover/1',
    'nonce': str(q['nonce']),
    'echo': str(q.get('echo', '')),
    'observed_utc': datetime.datetime.now(datetime.timezone.utc).isoformat().replace('+00:00', 'Z'),
    'host_os': {
        'os': 'Linux',
        'architecture': platform.machine() or 'unknown',
        'kernel': platform.release() or 'unknown',
        'distro': os_rel.get('PRETTY_NAME') or os_rel.get('NAME') or 'Linux',
        'distro_id': os_rel.get('ID') or 'unknown',
        'version_id': os_rel.get('VERSION_ID') or 'unknown',
        'host_name': socket.gethostname()[:128],
        'account': str(account)[:128],
        'elevated': bool(uid == 0),
    },
    'candidates': candidates[:16],
}
sys.stdout.write(json.dumps(resp, separators=(',', ':'), sort_keys=True))
