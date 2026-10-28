"""Versioned guest evidence and a bounded content-addressed artifact store.

Guest data is untrusted observations, never host instructions or proof of equivalence.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile

VERSION = 'rea.trace/1'
CATEGORIES = ('process', 'file', 'registry', 'network', 'api', 'syscall',
              'memory', 'execution', 'exception', 'termination')


def validate_trace(trace, *, job_id, target_sha256, guest_os):
    if set(trace) != {'version','job_id','target_sha256','guest_os','collector','coverage','events'}:
        raise ValueError('Trace envelope fields invalid')
    if (trace['version'] != VERSION or trace['job_id'] != job_id
            or trace['target_sha256'] != target_sha256 or trace['guest_os'] != guest_os):
        raise ValueError('Trace identity/version mismatch')
    if not isinstance(trace['collector'], str) or not re.fullmatch(r'[a-zA-Z0-9_.-]{1,100}',trace['collector']):
        raise ValueError('Invalid collector identity')
    coverage = trace['coverage']
    if not isinstance(coverage,dict) or set(coverage) != set(CATEGORIES):
        raise ValueError('Trace must declare coverage for every event category')
    for item in coverage.values():
        if (not isinstance(item,dict) or set(item)!={'status','reason'}
            or item['status'] not in ('collected','partial','unavailable')
            or not isinstance(item['reason'],str) or len(item['reason'])>1000
            or (item['status']!='collected' and not item['reason'].strip())):
            raise ValueError('Invalid trace coverage')
    events = trace['events']
    if not isinstance(events,list) or len(events)>1000:
        raise ValueError('Trace event budget exceeded')
    last_time=-1;seen=set();counts={kind:0 for kind in CATEGORIES}
    for event in events:
        if not isinstance(event,dict) or set(event)!={'id','time_ns','pid','kind','data'}:
            raise ValueError('Invalid event fields')
        if not isinstance(event['id'],str) or not re.fullmatch(r'[a-zA-Z0-9_.-]{1,100}',event['id']) or event['id'] in seen:
            raise ValueError('Event identity invalid or repeated')
        seen.add(event['id'])
        if type(event['time_ns']) is not int or not 0<=event['time_ns']<2**63 or event['time_ns']<last_time:
            raise ValueError('Event times must be ordered relative monotonic observations')
        last_time=event['time_ns']
        if type(event['pid']) is not int or not 0<=event['pid']<2**32 or event['kind'] not in CATEGORIES:
            raise ValueError('Event process/category invalid')
        if not isinstance(event['data'],dict) or len(json.dumps(event['data'],allow_nan=False).encode())>4096:
            raise ValueError('Event data exceeds budget')
        if coverage[event['kind']]['status']=='unavailable':
            raise ValueError('Events contradict declared unavailable coverage')
        counts[event['kind']]+=1
    if len(json.dumps(trace,allow_nan=False).encode())>4*1024**2:
        raise ValueError('Trace envelope exceeds 4 MiB')
    return {'version':VERSION,'event_counts':counts,'coverage':coverage,
            'collector':trace['collector'],'untrusted_guest_data':True,
            'semantic_equivalence_verified':False}


class ArtifactStore:
    """No guest paths are used on the host; object names are computed SHA256 only."""
    def __init__(self,root,per_object=64*1024**2,total=256*1024**2):
        self.root=Path(root).absolute()
        self.root.mkdir(mode=0o700,parents=True,exist_ok=True)
        info=self.root.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077:
            raise ValueError('Artifact directory must be private, owned and not a symlink')
        self.per_object,self.total=per_object,total

    def put(self,stream,check=lambda:None):
        # Cross-process lock covers quota checks, publication and failed temporary cleanup.
        import fcntl
        fd=os.open(self.root/'.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        path=None
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            used=sum(info.st_size for p in self.root.iterdir() for info in (p.lstat(),) if stat.S_ISREG(info.st_mode))
            with tempfile.NamedTemporaryFile(dir=self.root,prefix='incoming-',delete=False) as output:
                path=Path(output.name);digest=hashlib.sha256();size=0
                while True:
                    check();block=stream.read(65536)
                    if not block:break
                    if not isinstance(block,bytes):raise ValueError('Artifact stream must yield bytes')
                    size+=len(block)
                    if size>self.per_object or used+size>self.total:
                        raise ValueError('Artifact storage budget exhausted')
                    digest.update(block);output.write(block)
                output.flush();os.fsync(output.fileno())
            key=digest.hexdigest();destination=self.root/key
            if destination.exists() or destination.is_symlink():
                if self.verify({'sha256':key,'bytes':size}):path.unlink();path=None
            else:
                os.link(path,destination,follow_symlinks=False);path.unlink();path=None
            return {'sha256':key,'bytes':size,'store':'sandbox-artifacts/1'}
        finally:
            if path is not None:path.unlink(missing_ok=True)
            os.close(fd)

    def verify(self,reference):
        key=reference.get('sha256','');size=reference.get('bytes')
        if not isinstance(key,str) or not re.fullmatch(r'[0-9a-f]{64}',key) or type(size) is not int or size<0:
            raise ValueError('Artifact reference invalid')
        fd=os.open(self.root/key,os.O_RDONLY|os.O_NOFOLLOW)
        with os.fdopen(fd,'rb') as stream:
            info=os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_size!=size:
                raise ValueError('Artifact object metadata mismatch')
            digest=hashlib.file_digest(stream,'sha256').hexdigest()
        if digest!=key:raise ValueError('Artifact integrity mismatch')
        return True
