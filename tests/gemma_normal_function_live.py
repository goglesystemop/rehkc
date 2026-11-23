"""One real Gemma normal task; observations only, no tournament or model routing."""
import argparse,json,os,sys,threading,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]

def child(work,args):
 from unittest.mock import patch
 from rea_model_adapter import LocalModelAdapter
 from rea_agent_tools import AgentTools
 from rea_analysis import StaticAnalysis
 from rea_run_coordinator import RunCoordinator
 from rea_llm_orchestration import main
 from decision_repair_live import append
 request=LocalModelAdapter.request;complete=LocalModelAdapter.complete;native=AgentTools.execute;execute=RunCoordinator.execute;command=StaticAnalysis.command;trace=threading.local()
 assert '--functional-only' in args and args[args.index('--model')+1]=='gemma4-12b'
 assert not any(v in args for v in ('--decision-policy','--quality-policy','--allow-cloud','--cloud-model'))
 def operation(c,key,inv,**kw):
  old=getattr(trace,'operation',None);trace.operation=c.run_id+'/'+key
  try:return execute(c,key,inv,**kw)
  finally:trace.operation=old
 def http(a,path,payload,check=lambda:None,timeout=120):
  assert a.model=='gemma4-12b'
  assert path not in ('/api/v1/models/load','/api/pull','/api/v1/models/unload')
  append(work/'http.jsonl',dict(path=path,model=a.model,operation=getattr(trace,'operation',None)))
  return request(a,path,payload,check,timeout)
 def infer(a,messages,schema,**kw):
  assert a.model=='gemma4-12b';response=complete(a,messages,schema,**kw);assert response['model']=='gemma4-12b'
  append(work/'responses.jsonl',dict(role=json.loads(messages[-1]['content'])['role'],model=a.model,response=response));return response
 def tool(t,ctx,action):append(work/'native.jsonl',dict(action=action,operation=getattr(trace,'operation',None)));return native(t,ctx,action)
 def decode(t,*a,**kw):
  if kw.get('operation')=='Independent claim disassembly':append(work/'decoder.jsonl',dict(operation=getattr(trace,'operation',None)))
  return command(t,*a,**kw)
 with patch.object(LocalModelAdapter,'request',http),patch.object(LocalModelAdapter,'complete',infer),patch.object(AgentTools,'execute',tool),patch.object(RunCoordinator,'execute',operation),patch.object(StaticAnalysis,'command',decode):main(args,static_ui=True)

if '--child' in sys.argv:
 child(Path(sys.argv[2]),sys.argv[3:]);raise SystemExit()

def main():
 import subprocess,sqlite3
 from decision_repair_live import lines
 from hybrid_resume_proof import snapshot
 p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--target',type=Path,required=True);p.add_argument('--engine',required=True);p.add_argument('--context',type=int,default=8192);a=p.parse_args()
 a.work=a.work.resolve();a.work.mkdir(mode=0o700,parents=True,exist_ok=False)
 env=dict(os.environ,REHKC_CONFIG_DIR=str(a.work/'config'),REHKC_DATA_DIR=str(a.work/'data'),REHKC_TOOLS_DIR=str(a.work/'tools'))
 args=[sys.executable,'-B',str(Path(__file__).resolve()),'--child',str(a.work),str(a.target.resolve()),'--state',str(a.work/'state.sqlite'),'--engine',a.engine,
       '--provider','lmstudio','--base','http://127.0.0.1:1234','--model','gemma4-12b','--context',str(a.context),'--output-tokens','1024','--timeout','1200','--functional-only',
       '--goal','Use ghidra_decompile with procedure transform. Explain only the observed static function. Include a typed function_return claim for input 4 with ABI sysv_amd64_int32_1arg. Cite evidence. No execution or whole-program equivalence.']
 with (a.work/'first.json').open('wb') as out,(a.work/'first.stderr').open('wb') as err:r=subprocess.run([*args,'--durable'],env=env,stdout=out,stderr=err,timeout=1300)
 assert r.returncode==0,(a.work/'first.stderr').read_text()[-2000:]
 report=json.loads((a.work/'first.json').read_text());run=report['run_id'];assert report['durable_state']=='completed' and not report['goal_verified']
 rows=report['evidence'];assert {'planner','analyst','critic'}<={e['agent'] for e in rows if e['kind']=='agent_decision'}
 assert any(e['kind']=='tool_result' and e['payload']['action']['operation']=='ghidra_decompile' and e['payload']['result']['engine']=='ghidra' for e in rows)
 outcomes=[e for e in rows if e['kind']=='model_outcome'];assert outcomes and not report['model_outcomes']['error']
 assert all(e['payload']['origin']=='functional_validation' for e in outcomes)
 assert not any(e['kind'] in ('model_evaluation_result','model_evaluation_finished','model_function_check') for e in rows)
 assert not any(e['path'] in ('/api/v1/models','/api/tags','/api/show') for e in lines(a.work/'http.jsonl'))
 before=snapshot(a.work/'state.sqlite',run);count={f:len(lines(a.work/f)) for f in ('responses.jsonl','native.jsonl','decoder.jsonl')}
 for i in range(2):
  r=subprocess.run([*args,'--resume',run],env=env,capture_output=True,timeout=120)
  (a.work/f'resume-{i}.json').write_bytes(r.stdout);(a.work/f'resume-{i}.stderr').write_bytes(r.stderr)
  assert r.returncode==0 and snapshot(a.work/'state.sqlite',run)==before,r.stderr.decode()[-1000:]
  assert {f:len(lines(a.work/f)) for f in count}==count
 proof=dict(purpose='functional_validation',run_id=run,status='passed',state_path=str(a.work/'state.sqlite'),counts=count,snapshot=before,
   role_evidence={role:[e['id'] for e in rows if e['agent']==role and e['kind']=='agent_decision'] for role in ('planner','analyst','critic')},
   passive_outcomes=[dict(id=e['id'],payload=e['payload']) for e in outcomes],model='gemma4-12b',model_switching=False,benchmark_requests=0,repeat_resume=2,goal_verified=False)
 (a.work/'proof.json').write_text(json.dumps(proof,ensure_ascii=False,indent=2));print(json.dumps(dict(status='passed',run_id=run,counts=count)),flush=True)
if __name__=='__main__':main()
