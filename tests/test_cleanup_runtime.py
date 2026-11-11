"""Pinned overlay contracts and actual JavaScript cleanup state transitions."""
import hashlib,json,os,shutil,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
import rea_cleanup_runtime as r

class CleanupTests(unittest.TestCase):
 def test_hash_and_anchor_fail_closed(self):
  with self.assertRaises(ValueError):r.patch_bundle(b'changed native bundle')
  for raw in (b'no anchor',r.environment_patch('readFile','parseProcessEnvironment')[0].encode()):
   with patch.object(r,'BUNDLE_SHA',hashlib.sha256(raw).hexdigest()),self.assertRaises(ValueError):r.patch_bundle(raw)
 def test_unknown_engine_preserves_launch_and_no_cache(self):
  with tempfile.TemporaryDirectory() as d:
   path=Path(d)/'engine';path.write_text('unrelated')
   self.assertEqual(r.mcp_command(path),([str(path),'--mcp'],{}));self.assertEqual(len(list(Path(d).iterdir())),1)
 def test_private_overlay_is_immutable_and_tamper_is_rejected(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);app=root/'source';script=app/'doctor-runtime/scripts/entry-binary.mjs';script.parent.mkdir(parents=True)
   raw=('\n'.join(r.environment_patch(a,b)[0] for a,b in [('readFile','parseProcessEnvironment'),('readFile5','parseProcessEnvironment2')])).encode();script.write_bytes(raw)
   engine=app/'rea-engine';engine.write_bytes(b'fixture wrapper');(app/'rea.bin').write_bytes(b'fixture binary')
   (app/'doctor-runtime/bundle-manifest.json').write_text(json.dumps({'bundle_sha256':hashlib.sha256(raw).hexdigest()}))
   original={str(p.relative_to(app)):p.read_bytes() for p in app.rglob('*') if p.is_file()}
   def verified(binary,base):return str(Path(base)/'doctor-runtime/scripts/entry-binary.mjs')
   with patch.object(r,'BUNDLE_SHA',hashlib.sha256(raw).hexdigest()),patch.object(r,'LAUNCHER_SHA',hashlib.sha256(engine.read_bytes()).hexdigest()),patch('rea_runtime._verified',side_effect=verified),patch.dict(os.environ,REHKC_DATA_DIR=str(root/'data')):
    command,env=r.mcp_command(engine);self.assertEqual(env,{'BUN_BE_BUN':'1'})
    self.assertEqual(r.mcp_command(engine),(command,env))
    self.assertEqual(original,{str(p.relative_to(app)):p.read_bytes() for p in app.rglob('*') if p.is_file()})
    patched=Path(command[1]);self.assertIn('positively verified kernel thread',patched.read_text())
    patched.write_text('tampered')
    with self.assertRaises(ValueError):r.mcp_command(engine)
 def test_native_kernel_proof_and_unreadable_userspace_fail_closed(self):
  node=shutil.which('node')
  if not node:self.skipTest('Node unavailable; native Bun acceptance reported separately')
  body=r.environment_patch('readFile','parseProcessEnvironment')[1]
  harness=r'''const platform='linux';const pid=42;const signal=undefined;
 const denied=Object.assign(new Error('denied'),{code:'EACCES'});
 const stat=(flags=2097152,birth='100',group='0')=>'42 (name with ) spaces) '+['I','2',group,'0','0','0',String(flags),...Array(12).fill('0'),birth].join(' ');
 let options={},count=0;
 const parseProcessEnvironment=x=>({REA_PROCESS_RUN_ID:x});
 async function readFile(path){
  if(path.endsWith('environ')){if(options.readable)return 'owned-token';throw denied;}
  if(path.endsWith('status'))return 'Pid: '+(options.wrongPid?'99':'42')+'\nKthread: '+(options.user?'0':'1')+'\n';
  count++;return stat(options.flags??2097152,options.reused&&count===2?'101':'100',options.group??'0');
 }
 async function environment(){PATCH}
 const output=[];
 for(const value of [{},{user:true},{flags:0},{group:'42'},{reused:true},{wrongPid:true},{readable:true}]){
  options=value;count=0;try{output.push(await environment());}catch(e){output.push(e===denied?'denied':'wrong-error');}
 }
 console.log(JSON.stringify(output));'''.replace('PATCH',body)
  with tempfile.TemporaryDirectory() as d:
   path=Path(d)/'test.mjs';path.write_text(harness)
   result=subprocess.run([node,str(path)],capture_output=True,text=True,check=True,timeout=10)
  values=json.loads(result.stdout)
  self.assertEqual(values,[{},'denied','denied','denied','denied','denied',{'REA_PROCESS_RUN_ID':'owned-token'}])

if __name__=='__main__':unittest.main()
