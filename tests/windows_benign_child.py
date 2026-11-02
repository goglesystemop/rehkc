"""Source-known W2b-A fixture. No network, target execution, service or host changes."""
import hashlib,json,os
from pathlib import Path
import sys,time
sys.stdout.reconfigure(encoding='utf-8')
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_lab_platform import get_platform
mode=sys.argv[1]
if mode=='wait':
    target,release,pidfile=map(Path,sys.argv[2:5]);storage=get_platform().storage
    with os.fdopen(storage.open_file(pidfile,os.O_CREAT|os.O_EXCL|os.O_WRONLY),'w') as f:
        json.dump(get_platform().processes.identity(),f);storage.flush_file(f)
    until=time.monotonic()+25
    while not release.exists():
        if time.monotonic()>until:raise TimeoutError('Source-known fixture release deadline')
        time.sleep(.02)
    print(json.dumps(dict(sha256=hashlib.sha256(target.read_bytes()).hexdigest(),source='known Python fixture')))
elif mode=='flood':
    while True:os.write(1,b'x'*4096)
elif mode=='sleep':time.sleep(20)
elif mode=='echo':print('Türkçe ıİşŞğĞçÇöÖüÜ')
elif mode=='lock':
    try:fd=get_platform().storage.acquire_lock(Path(sys.argv[2]),False)
    except BlockingIOError:print('locked')
    else:get_platform().storage.release_lock(fd);print('unlocked')
elif mode=='memory':
    try:allocation=bytearray(64*1024**2)
    except MemoryError:print('job memory limit enforced')
    else:raise AssertionError('Job memory limit not enforced')
else:raise ValueError('Unknown fixed fixture mode')
