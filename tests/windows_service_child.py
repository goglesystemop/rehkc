"""Source-known SCM fixture child; no network, unknown executable or shell."""
import hashlib,json,sys,time
from pathlib import Path
mode,target,release=sys.argv[1:4];target=Path(target);release=Path(release)
if mode=='wait':
    deadline=time.monotonic()+100
    while not release.exists():
        if time.monotonic()>deadline:raise TimeoutError('Known service fixture release deadline')
        time.sleep(.02)
elif mode=='delay':time.sleep(2)
else:raise ValueError('Fixed fixture mode required')
print(json.dumps(dict(sha256=hashlib.sha256(target.read_bytes()).hexdigest(),mode=mode)))
