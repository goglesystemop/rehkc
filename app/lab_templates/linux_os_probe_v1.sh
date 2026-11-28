# Fixed, reviewed, strictly read-only Linux guest OS identity, package-manager & NIC probe (Python 3).
import datetime, hashlib, json, os, platform, shutil, socket, subprocess, sys
from pathlib import Path

raw = sys.stdin.read(8193)
if len(raw) > 8192:
    raise SystemExit('Input budget')
q = json.loads(raw)
if not isinstance(q, dict) or q.get('schema') != 'rea.lab-linux-os-probe-query/1' or not q.get('nonce'):
    raise SystemExit('Bad query')

errs = []
complete = True

sys_name = platform.system() or 'unknown'
if sys_name != 'Linux':
    raise SystemExit('Non-Linux host refused')

os_rel = {}
try:
    p = Path('/etc/os-release')
    if p.is_file():
        for line in p.read_text(encoding='utf-8', errors='replace').splitlines()[:64]:
            if '=' not in line or line.lstrip().startswith('#'):
                continue
            k, v = line.split('=', 1)
            os_rel[k.strip()] = v.strip().strip('"').strip("'")[:160]
    else:
        complete = False
        errs.append('/etc/os-release missing')
except OSError:
    complete = False
    errs.append('/etc/os-release unreadable')

ram_bytes = None
try:
    for line in Path('/proc/meminfo').read_text(encoding='utf-8', errors='replace').splitlines()[:32]:
        if line.startswith('MemTotal:'):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                ram_bytes = int(parts[1]) * 1024
            break
except OSError:
    errs.append('/proc/meminfo unreadable')

pms = {}
for pm in ('apt', 'dpkg', 'dnf', 'yum', 'pacman', 'apk', 'zypper', 'snap', 'flatpak'):
    found = None
    for root in ('/usr/bin', '/bin', '/usr/sbin', '/sbin', '/usr/local/bin'):
        cand = Path(root) / pm
        try:
            st = cand.stat()
            if cand.is_file() and os.access(str(cand), os.X_OK) and not (st.st_mode & 0o002):
                found = str(cand.resolve())
                break
        except OSError:
            continue
    pms[pm] = {'available': found is not None, 'path': found}

nics = []
try:
    net_root = Path('/sys/class/net')
    ipv4_by_if = {}
    ip_bin = shutil.which('ip') or '/usr/sbin/ip'
    if Path(ip_bin).is_file():
        try:
            proc = subprocess.run([ip_bin, '-o', '-4', 'addr', 'show'], capture_output=True, text=True, timeout=3)
            if proc.returncode == 0:
                for ln in proc.stdout.splitlines()[:64]:
                    parts = ln.split()
                    if len(parts) >= 4 and parts[2] == 'inet':
                        ipv4_by_if.setdefault(parts[1], []).append(parts[3][:64])
        except Exception:
            errs.append('ip addr query failed')
    for iface in sorted(net_root.iterdir()):
        name = iface.name[:32]
        state = 'unknown'
        try:
            state = (iface / 'operstate').read_text(encoding='utf-8', errors='replace').strip()[:16]
        except OSError:
            pass
        nics.append({
            'name': name,
            'operstate': state,
            'ipv4': ipv4_by_if.get(name, [])[:4],
        })
except OSError:
    errs.append('/sys/class/net unreadable')

uid = os.getuid()
account = os.environ.get('USER') or ''
if not account:
    try:
        import pwd
        account = pwd.getpwuid(uid).pw_name
    except Exception:
        account = f'uid:{uid}'

resp = {
    'schema': 'rea.lab-linux-os-probe/1',
    'nonce': str(q['nonce']),
    'echo': str(q.get('echo', '')),
    'observed_utc': datetime.datetime.now(datetime.timezone.utc).isoformat().replace('+00:00', 'Z'),
    'python_version': platform.python_version(),
    'data': {
        'os': 'Linux',
        'architecture': platform.machine() or 'unknown',
        'kernel': platform.release() or 'unknown',
        'kernel_version': platform.version()[:160],
        'distro': os_rel.get('PRETTY_NAME') or os_rel.get('NAME') or 'Linux',
        'distro_id': os_rel.get('ID') or 'unknown',
        'version_id': os_rel.get('VERSION_ID') or 'unknown',
        'version_codename': os_rel.get('VERSION_CODENAME') or '',
        'host_name': socket.gethostname()[:128],
        'account': str(account)[:128],
        'uid': int(uid),
        'elevated': bool(uid == 0),
        'cpu_count': int(os.cpu_count() or 0),
        'ram_bytes': ram_bytes,
        'package_managers': pms,
        'network_interfaces': nics[:16],
    },
    'coverage': {
        'complete': bool(complete),
        'truncated': False,
        'errors': errs[:32],
    },
}
sys.stdout.write(json.dumps(resp, separators=(',', ':'), sort_keys=True))
