"""Visible Wayland QTest acceptance; real LLM/Ghidra, labeled primary fault.
Uses the reviewed critic live harness for receipt cuts, not fabricated fallback replies.
"""
import argparse,json,os,sys,time,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
def transport_child(work,case,args):
 from unittest.mock import patch
 from critic_routing_live import append
 from rea_llm_orchestration import LlmAnalysis,main
 from rea_model_adapter import LocalModelAdapter
 from rea_run_coordinator import RunCoordinator
 from rea_agent_tools import AgentTools
 from rea_analysis import StaticAnalysis
 import threading
 trace=threading.local();execute=RunCoordinator.execute;request=LocalModelAdapter.request;native=AgentTools.execute;decide=LlmAnalysis.decide;command=StaticAnalysis.command
 procedure={'arithmetic':'transform','branch':'classify','loop':'checksum'}[case]
 def operation(c,key,invocation,**kw):
  old=getattr(trace,'operation',None);trace.operation=c.run_id+'/'+key
  try:
   value=execute(c,key,invocation,**kw)
   response=value.get('response',{}) if isinstance(value,dict) else {}
   if invocation.operation=='routing.inference' and response.get('model')=='gemma4:12b' and 'rationale' in response.get('value',{}) and not (work/'killed').exists():
    (work/'ready.json').write_text(json.dumps(dict(run_id=c.run_id,operation=key,cut='alternative response receipt before decision completion')))
    while True:time.sleep(.05)
   return value
  finally:trace.operation=old
 def http(model,path,payload,check=lambda:None,timeout=120):
  if path in ('/api/chat','/v1/chat/completions'):append(work/'http-calls.jsonl',dict(model=model.model,provider=model.provider,operation=getattr(trace,'operation',None)))
  return request(model,path,payload,check,timeout)
 def tool(tools,ctx,action):
  append(work/'native-calls.jsonl',dict(run_id=ctx.master.run_id,action=action));result=native(tools,ctx,action)
  if action['operation']=='ghidra_decompile':
   closed=tools.close();append(work/'cleanup.jsonl',dict(confirmed=closed));assert closed;tools._pool=None
  return result
 def admitted(loop,role,instruction,**kw):
  if role in ('planner','analyst'):kw['allowed_actions']=[dict(operation='ghidra_decompile',procedure=procedure)]
  return decide(loop,role,instruction,**kw)
 def decode(service,*a,**kw):
  if kw.get('operation')=='Independent claim disassembly':append(work/'decoder-calls.jsonl',dict(operation=getattr(trace,'operation',None)))
  return command(service,*a,**kw)
 with patch.object(RunCoordinator,'execute',operation),patch.object(LocalModelAdapter,'request',http),patch.object(AgentTools,'execute',tool),patch.object(LlmAnalysis,'decide',admitted),patch.object(StaticAnalysis,'command',decode):main(args,static_ui=True)

if '--child' in sys.argv:
 if os.environ.get('REA_GUI_TRANSPORT_TEST')=='1':transport_child(Path(sys.argv[2]),sys.argv[3],sys.argv[4:])
 else:
  from critic_routing_live import child
  child(Path(sys.argv[2]),sys.argv[3],sys.argv[4:])
 raise SystemExit()

def main():
 p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--engine',required=True);p.add_argument('--policy',type=Path,required=True);p.add_argument('--cases',nargs='*');p.add_argument('--simple-goal',action='store_true');a=p.parse_args()
 a.work=a.work.resolve();a.work.mkdir(parents=True,mode=0o700,exist_ok=False)
 os.environ.update(QT_QPA_PLATFORM='wayland',REHKC_CONFIG_DIR=str(a.work/'config'),REHKC_DATA_DIR=str(a.work/'data'),REHKC_TOOLS_DIR=str(a.work/'tools'))
 from PyQt5.QtCore import Qt,QTimer
 from PyQt5.QtWidgets import QApplication,QFileDialog,QDialogButtonBox,QTabWidget,QLineEdit
 from PyQt5.QtTest import QTest
 from rehkc_goal_ui import GoalDialog
 from hybrid_resume_proof import snapshot
 from goal_ui_live import SOURCES
 from decision_repair_live import lines
 QApplication.setAttribute(Qt.AA_DontUseNativeDialogs,True);app=QApplication([]);app.setQuitOnLastWindowClosed(False)
 proof=dict(platform=app.platformName(),session=os.environ.get('XDG_SESSION_TYPE'),interaction='QTest in visible exposed Wayland widgets; Qt file picker, not portal',cases=[])
 def save():(a.work/'proof.json').write_text(json.dumps(proof,ensure_ascii=False,indent=2))
 def wait(fn,timeout=1300):
  until=time.monotonic()+timeout
  while time.monotonic()<until:
   app.processEvents()
   if fn():return
   time.sleep(.04)
  raise TimeoutError('GUI acceptance deadline')
 def click(button):QTest.mouseClick(button,Qt.LeftButton);app.processEvents()
 def choose(button,path):
  def accept():
   d=app.activeModalWidget()
   if not isinstance(d,QFileDialog):QTimer.singleShot(50,accept);return
   assert d.windowHandle().isExposed()
   d.setDirectory(str(path.parent));d.selectFile(str(path));app.processEvents()
   def finish():
    d.findChild(QLineEdit,'fileNameEdit').setText(str(path))
    buttons=d.findChild(QDialogButtonBox)
    button=next(b for b in buttons.buttons() if buttons.buttonRole(b)==QDialogButtonBox.AcceptRole)
    QTest.mouseClick(button,Qt.LeftButton)
   QTimer.singleShot(250,finish)
  QTimer.singleShot(150,accept);click(button)
 assert app.platformName().startswith('wayland')
 for case,source,_ in SOURCES:
  if a.cases and case not in a.cases:continue
  w=a.work/case;w.mkdir(mode=0o700);(w/'sample.c').write_text(source);target=w/'sample.elf'
  subprocess.run(['cc','-g','-O0','-fno-inline','-no-pie','-o',str(target),str(w/'sample.c')],check=True)
  proc={'arithmetic':'transform','branch':'classify','loop':'checksum'}[case];inputs={'arithmetic':[4],'branch':[2,8],'loop':[3]}[case]
  d=GoalDialog(target=str(target),engine=a.engine);d.setWindowTitle('REHKC GELİŞTİRME — Kontrollü model geçişi — '+case);d.show()
  wait(lambda:d.windowHandle() and d.windowHandle().isExposed(),10)
  d.model.setText('dolphin3.0-llama3.1-8b');d.goal_edit.setText(f'Analyze {proc} with ghidra_decompile, procedure {proc}. In critic state typed function_return claims for integer inputs {inputs}; ABI sysv_amd64_int32_1arg, causal evidence refs. State limited scope, no general equivalence.')
  if a.simple_goal:d.goal_edit.setText(f'Use ghidra_decompile for {proc}. Describe only its observed static pseudocode and cite evidence. No execution, dynamic behavior, exact source recovery or whole-program equivalence is requested.')
  choose(d.policy_button,a.policy.resolve());assert d.routing_policy and 'critic' in d.policy_summary.text()
  d.grab().save(str(w/'fields.png'))
  def command(args):return sys.executable,['-B',str(Path(__file__).resolve()),'--child',str(w),case,*args]
  d._command=command;click(d.start_button);wait(lambda:(w/'ready.json').exists() or not d.is_running)
  assert (w/'ready.json').exists(),(d.status_label.text(),d.process.errorString(),d.log_text.toPlainText(),d._errors.decode(errors='replace'),d.process.arguments())
  d._refresh();assert d.snapshot and d.snapshot['linked_runs'];run=d.run_id;record=d.job_dir/'run.json'
  before={e['id']:e for e in d.snapshot['evidence']};d.grab().save(str(w/'before-cut.png'))
  d.process.kill();wait(lambda:not d.is_running);(w/'killed').touch();d.close()
  view=GoalDialog();view.show();view.open_record(record);assert view.run_id==run,view.status_label.text()
  view._command=command;click(view.resume_button);wait(lambda:not view.is_running)
  view._refresh();assert view.process.exitCode()==0,view.log_text.toPlainText();s=view.snapshot
  assert s and s['state']=='completed' and s['linked_runs']
  after={e['id']:e for e in s['evidence']};assert all(after[k]==v for k,v in before.items())
  assert any(e['kind']=='agent_decision' and e['payload'].get('source_child_run') for e in s['evidence'])
  counts=lambda:[len(lines(w/f)) for f in ('http-calls.jsonl','decoder-calls.jsonl','native-calls.jsonl')]
  count=counts();snap=snapshot(view.state_path,run)
  ghidra=[e['id'] for e in s['evidence'] if e['kind']=='tool_result' and e['payload']['action']['operation']=='ghidra_decompile']
  assert ghidra and count[2]==1 and not s['report']['goal_verified']
  assert all(e['confirmed'] for e in lines(w/'cleanup.jsonl'))
  for repeat in range(2):
   click(view.resume_button);wait(lambda:not view.is_running);view._refresh()
   assert view.process.exitCode()==0 and view.run_id==run and counts()==count and snapshot(view.state_path,run)==snap
  # Offline open never launches the CLI or probes a model.
  view.close();offline=GoalDialog();offline.show();offline.open_record(record);assert offline.snapshot['report']==s['report']
  assert offline.process.processId()==0
  tabs=offline.findChild(QTabWidget);tabs.setCurrentIndex(tabs.count()-1);app.processEvents()
  assert 'critic_quality_assessment' in offline.routing_text.toPlainText()
  offline.grab().save(str(w/'routing.png'));offline.close()
  proof['cases'].append(dict(case=case,run_id=run,state_path=str(view.state_path),record=str(record),counts=count,linked=s['linked_runs'],goal_verified=False,status=s['report']['status'],ghidra_evidence=ghidra,evidence_preserved=True,repeat_resume=2,offline=True,cut=json.loads((w/'ready.json').read_text()),native_cleanup=lines(w/'cleanup.jsonl')));save()
 proof['status']='passed';save();print(json.dumps(proof),flush=True)
if __name__=='__main__':main()
