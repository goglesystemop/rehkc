"""Real Qt + local-model static acceptance; test gate pauses before analyst inference."""
import argparse,json,os,sys,time,sqlite3,subprocess
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]

def child(gate,args):
 from rea_llm_orchestration import LlmAnalysis,main
 original=LlmAnalysis._decide
 def decide(self,role,*a,**kw):
  if role=='analyst' and not (gate/'release').exists():
   (gate/'ready').write_text(self.master.run_id)
   while not (gate/'release').exists():time.sleep(.05)
  return original(self,role,*a,**kw)
 with patch.object(LlmAnalysis,'_decide',decide):main(args,static_ui=True)

if '--gate-child' in sys.argv:
 child(Path(sys.argv[2]),sys.argv[3:]);raise SystemExit()

from PyQt5.QtWidgets import QApplication
from PyQt5.QtCore import QProcess
from rehkc_goal_ui import GoalDialog
from rehkc_goal_state import read_state
from hybrid_resume_proof import snapshot

def wait(app,predicate,timeout=1800):
 until=time.monotonic()+timeout
 while time.monotonic()<until:
  app.processEvents()
  if predicate():return
  time.sleep(.05)
 raise TimeoutError('GUI acceptance deadline')

SOURCES=[('arithmetic','int transform(int x){return x*3+7;} int main(void){return transform(4);}',
 'Analyze transform using ghidra_decompile with procedure transform. Explain the arithmetic and reject the claim that it always returns zero. Cite evidence. Do not claim general equivalence.'),
 ('branch','int classify(int x){if(x<5)return -1;return x+9;} int main(void){return classify(2);}',
 'Analyze classify using ghidra_decompile with procedure classify. Explain both branches. Evaluate and reject the claim that it always returns zero, based on evidence.'),
 ('loop','int checksum(int x){int s=0;for(int i=0;i<4;i++)s+=x+i;return s;} int main(void){return checksum(3);}',
 'Analyze checksum using ghidra_decompile with procedure checksum. Explain the loop and expected result for input 3. Reject the claim that it always returns zero using evidence.')]

def main():
 p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--model',required=True);p.add_argument('--engine',required=True);a=p.parse_args()
 a.work=a.work.resolve();a.work.mkdir(mode=0o700,parents=True,exist_ok=False)
 os.environ.update(QT_QPA_PLATFORM='offscreen',REHKC_CONFIG_DIR=str(a.work/'config'),REHKC_DATA_DIR=str(a.work/'data'),REHKC_TOOLS_DIR=str(a.work/'tools'))
 app=QApplication([]);app.setQuitOnLastWindowClosed(False);results=[]
 for index,(name,source,goal) in enumerate(SOURCES):
  work=a.work/name;work.mkdir(mode=0o700)
  src=work/'sample.c';src.write_text(source+'\n');target=work/'sample.elf'
  subprocess.run(['cc','-g','-O0','-fno-inline','-no-pie','-o',str(target),str(src)],check=True)
  d=GoalDialog(target=str(target),engine=a.engine);d.goal_edit.setText(goal);d.model.setText(a.model);d.show()
  if index==0:
   normal=d._command
   d._command=lambda args:(sys.executable,['-B',str(Path(__file__).resolve()),'--gate-child',str(work),*args])
  d.start_button.click()
  if index==0:
   wait(app,lambda:(work/'ready').exists() or not d.is_running)
   assert (work/'ready').exists(),d.log_text.toPlainText()
   d._refresh();before=read_state(d.state_path)
   completed={k:v for k,v in before['tasks'].items() if v['state']=='completed'}
   evidence={e['id']:e for e in before['evidence']}
   assert any('planner' in k for k in completed),completed
   record=d.job_dir/'run.json';d.process.kill();wait(app,lambda:not d.is_running);d.close()
   d=GoalDialog();d.open_record(record);d.show();d.resume_button.click()
  wait(app,lambda:not d.is_running)
  d._refresh();state=read_state(d.state_path)
  (work/'stderr.log').write_text(d.log_text.toPlainText());(work/'stdout.json').write_bytes(d._output)
  assert state and state['state']=='completed' and state['report'],d.log_text.toPlainText()
  decisions=[e for e in state['evidence'] if e['kind']=='agent_decision']
  assert {'planner','analyst','critic'}<={e['payload']['role'] for e in decisions}
  assert not state['report']['model_failures'],state['report']
  assert any(e['kind']=='tool_result' and e['payload']['action']['operation']=='ghidra_decompile' for e in state['evidence'])
  assert all(not e['kind'].startswith(('frida_','x64dbg_')) for e in state['evidence'])
  if index==0:
   assert all(state['tasks'][k]==v for k,v in completed.items())
   assert all(next(e for e in state['evidence'] if e['id']==ident)==value for ident,value in evidence.items())
  snap=snapshot(d.state_path,d.run_id);report=state['report'];d.resume_button.click();wait(app,lambda:not d.is_running)
  assert snapshot(d.state_path,d.run_id)==snap
  d._refresh();assert d.snapshot['report']==report
  assert d.evidence_table.rowCount()==len(state['evidence'])
  d.grab().save(str(work/'screen.png'))
  result=dict(name=name,run_id=d.run_id,state_path=str(d.state_path),roles=sorted({e['payload']['role'] for e in decisions}),
      report=report,model_identities=[e['payload'].get('identity') for e in state['evidence'] if e['kind']=='model_request'],
      evidence_refs={str(e['id']):e['kind'] for e in state['evidence']},snapshot=snap,repeat_unchanged=True,
      sigkill_resume=index==0,preserved_completed_tasks=list(completed) if index==0 else [])
  results.append(result);(a.work/'proof.json').write_text(json.dumps(results,ensure_ascii=False,indent=2)+'\n')
  print(json.dumps(dict(name=name,run_id=d.run_id,model_decisions=len(decisions),repeat_unchanged=True)),flush=True)
  d.close()
if __name__=='__main__':main()
