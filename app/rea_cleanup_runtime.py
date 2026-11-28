"""Pinned REA 6.7.0 MCP overlay: exclude only positively verified kernel threads from token reads."""
import hashlib
import json
import shutil
import sys
from pathlib import Path
from rea_lab_platform import get_platform
from rehkc_paths import data_dir

BUNDLE_SHA='32485c2a8aa066dc1285d9de0fa168f6919007e1b33feda051b861628d68261c'
LAUNCHER_SHA='abc7d46d3849b063d577fd0ee72e4fbb23655d2ae8c89a2852e390a93cc65972'

def environment_patch(reader, parser):
    before = f'''          if (platform === "linux")
            return {parser}(await {reader}(`/proc/${{pid}}/environ`, {{
              encoding: "utf8",
              signal
            }}));'''
    after = f'''          if (platform === "linux") {{
            try {{
              return {parser}(await {reader}(`/proc/${{pid}}/environ`, {{encoding:"utf8",signal}}));
            }} catch (cause) {{
              if (cause?.code !== "EACCES" && cause?.code !== "EPERM") throw cause;
              try {{
                const before = await {reader}(`/proc/${{pid}}/stat`, {{encoding:"utf8",signal}});
                const status = await {reader}(`/proc/${{pid}}/status`, {{encoding:"utf8",signal}});
                const after = await {reader}(`/proc/${{pid}}/stat`, {{encoding:"utf8",signal}});
                const parse = text => {{
                  const cut=text.lastIndexOf(") ");
                  if(cut<0 || Number(text.slice(0,text.indexOf(" ")))!==pid) return null;
                  const fields=text.slice(cut+2).trim().split(/\\s+/);
                  if(fields.length<20 || !/^[0-9]+$/.test(fields[6]) || !/^[0-9]+$/.test(fields[19])) return null;
                  return {{group:fields[2],flags:BigInt(fields[6]),birth:fields[19]}};
                }};
                const first=parse(before),last=parse(after);
                if(first && last && first.birth===last.birth && first.group==="0" && last.group==="0" &&
                   (first.flags & 2097152n)!==0n && (last.flags & 2097152n)!==0n &&
                   status.match(/^Pid:\\s+(\\d+)$/m)?.[1]===String(pid) && /^Kthread:\\s+1$/m.test(status)) {{
                  signal?.throwIfAborted();
                  return Object.create(null); // positively verified kernel thread: no userspace environment
                }}
              }} catch (inspectionFailure) {{ signal?.throwIfAborted(); }}
              throw cause; // unreadable userspace/unknown identity remains unsafe
            }}
          }}'''
    return before, after


def patch_bundle(raw):
    if hashlib.sha256(raw).hexdigest()!=BUNDLE_SHA:raise ValueError('Unsupported native bundle for cleanup overlay')
    text=raw.decode()
    for reader,parser in [('readFile','parseProcessEnvironment'),('readFile5','parseProcessEnvironment2')]:
        before,after=environment_patch(reader,parser)
        if text.count(before)!=1:raise ValueError('Kernel observation patch anchor mismatch')
        text=text.replace(before,after)
    return text.encode()


def mcp_command(binary):
    """Unknown engines retain their own launch contract. Supported input stays read-only."""
    original=[str(binary),'--mcp']
    if not sys.platform.startswith('linux'):return original,{}
    path=Path(binary).resolve();root=path.parent
    manifest=root/'doctor-runtime/bundle-manifest.json'
    if not path.is_file() or not manifest.is_file():return original,{}
    if hashlib.sha256(path.read_bytes()).hexdigest()!=LAUNCHER_SHA:return original,{}
    spec=json.loads(manifest.read_text())
    if spec.get('bundle_sha256')!=BUNDLE_SHA:return original,{}
    from rea_runtime import _verified
    source=Path(_verified(root/'rea.bin',root));patched=patch_bundle(source.read_bytes())
    key=hashlib.sha256(str(root).encode()+patched).hexdigest()
    storage=get_platform().storage;base=storage.private_directory(data_dir()/'native-runtime')
    with storage.lock(base/(key+'.lock')):
        destination=base/key
        if not destination.exists():
            pending=base/(key+'.pending')
            if pending.exists():
                storage.private_directory(pending)
                shutil.rmtree(pending)
            temporary=storage.private_directory(pending)
            try:
                shutil.copytree(root,temporary/'app',symlinks=True)
                script=temporary/'app/doctor-runtime/scripts/entry-cleanup.mjs'
                script.write_bytes(patched)
                storage.atomic_replace(temporary,destination);storage.flush_directory(base)
            except BaseException:
                shutil.rmtree(temporary);raise
        app=destination/'app';_verified(app/'rea.bin',app)
        script=app/'doctor-runtime/scripts/entry-cleanup.mjs'
        if script.read_bytes()!=patched:raise ValueError('Cleanup overlay integrity mismatch')
        return [str(app/'rea.bin'),str(script),'--mcp'],{'BUN_BE_BUN':'1'}
