"""Gemma-only functional acceptance. Not a tournament or performance comparison.
No model reply mutation. Normal-goal passive telemetry is a separate final run.
"""
import json,os,sys,time,threading
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]

def worker(gate,args):
 from unittest.mock import patch
 from rea_run_coordinator import RunCoordinator
 from rea_model_adapter import LocalModelAdapter
 from rea_agent_tools import AgentTools
 from rea_analysis import StaticAnalysis
 from rea_model_evaluation import main
 from decision_repair_live import append
 first_profile=json.loads(Path(args[args.index('--policy')+1]).read_text())['profiles'][0]['id']
 assert '--functional-only' in args
 assert all(p['model']=='gemma4-12b' for p in json.loads(Path(args[args.index('--policy')+1]).read_text())['profiles'])
 old_exec=RunCoordinator.execute;old_once=RunCoordinator.once;request=LocalModelAdapter.request;infer=LocalModelAdapter.complete;native=AgentTools.execute;command=StaticAnalysis.command;close=AgentTools.close;trace=threading.local()
 def stop(c,name):
  if (gate/('killed-'+name)).exists():return
  (gate/('ready-'+name+'.json')).write_text(json.dumps(dict(run_id=c.run_id,cut=name,operation=getattr(trace,'operation',None))))
  while True:time.sleep(.03)
 def execute(c,key,inv,**kw):
  before=getattr(trace,'operation',None);trace.operation=c.run_id+'/'+key
  try:
   value=old_exec(c,key,inv,**kw)
   if inv.operation=='routing.inference':stop(c,'receipt')
   return value
  finally:trace.operation=before
 def once(c,key,callback,**kw):
  value=old_once(c,key,callback,**kw)
  if key=='evaluation/score/'+first_profile+'/analysis/transform':stop(c,'score')
  return value
 def http(a,path,payload,check=lambda:None,timeout=120):
  assert a.model=='gemma4-12b'
  assert path not in ('/api/v1/models/load','/api/pull','/api/v1/models/unload')
  append(gate/'http.jsonl',dict(path=path,model=a.model,operation=getattr(trace,'operation',None)))
  return request(a,path,payload,check,timeout)
 def complete(a,*args,**kw):
  assert a.model=='gemma4-12b'
  r=infer(a,*args,**kw);assert r['model']=='gemma4-12b';append(gate/'responses.jsonl',dict(model=a.model,operation=getattr(trace,'operation',None),response=r));return r
 def tool(t,ctx,action):append(gate/'native.jsonl',dict(operation=getattr(trace,'operation',None),action=action));return native(t,ctx,action)
 def decode(t,*a,**kw):
  if kw.get('operation')=='Independent claim disassembly':append(gate/'decoder.jsonl',dict(operation=getattr(trace,'operation',None)))
  return command(t,*a,**kw)
 def drain(t):
  r=close(t);append(gate/'cleanup.jsonl',dict(confirmed=r));return r
 with patch.object(RunCoordinator,'execute',execute),patch.object(RunCoordinator,'once',once),patch.object(LocalModelAdapter,'request',http),patch.object(LocalModelAdapter,'complete',complete),patch.object(AgentTools,'execute',tool),patch.object(StaticAnalysis,'command',decode),patch.object(AgentTools,'close',drain):main(args)

if '--worker' in sys.argv:
 worker(Path(sys.argv[2]),sys.argv[3:]);raise SystemExit()

def main():
 import argparse
 p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--policy',type=Path,required=True);p.add_argument('--engine',required=True);a=p.parse_args()
 a.work=a.work.resolve();a.work.mkdir(mode=0o700,parents=True,exist_ok=False)
 os.environ.update(QT_QPA_PLATFORM='wayland',REHKC_CONFIG_DIR=str(a.work/'config'),REHKC_DATA_DIR=str(a.work/'data'),REHKC_TOOLS_DIR=str(a.work/'tools'))
 from PyQt5.QtWidgets import QApplication,QFileDialog,QDialogButtonBox,QLineEdit
 from PyQt5.QtCore import Qt,QTimer
 from PyQt5.QtTest import QTest
 from rehkc_model_evaluation_ui import ModelEvaluationDialog
 from rea_model_evaluation import read_report,recommend
 from hybrid_resume_proof import snapshot
 from decision_repair_live import lines
 QApplication.setAttribute(Qt.AA_DontUseNativeDialogs,True);app=QApplication([]);app.setQuitOnLastWindowClosed(False)
 proof=dict(purpose='functional_validation',tournament_data=False,platform=app.platformName(),session=os.environ.get('XDG_SESSION_TYPE'),interaction='Visible exposed Wayland Qt widgets with QTest; no portal or human clicks',cuts=[])
 def resources():
  import re
  mem={k:int(v) for k,v in re.findall(r'^(MemAvailable|SwapFree):\s+(\d+)',Path('/proc/meminfo').read_text(),re.M)}
  gpu=[]
  for total in Path('/sys/class/drm').glob('card*/device/mem_info_vram_total'):
   used=total.with_name('mem_info_vram_used');gpu.append(dict(total=int(total.read_text()),used=int(used.read_text())))
  with (a.work/'resources.jsonl').open('a') as f:f.write(json.dumps(dict(time=time.time(),mem_kib=mem,gpu=gpu))+'\n')
  return mem,gpu
 monitor=QTimer();monitor.setInterval(2000);monitor.timeout.connect(resources);monitor.start();resources()
 def save():(a.work/'proof.json').write_text(json.dumps(proof,ensure_ascii=False,indent=2))
 def wait(fn,timeout=1850):
  until=time.monotonic()+timeout
  while time.monotonic()<until:
   app.processEvents()
   if fn():return
   time.sleep(.03)
  raise TimeoutError('Evaluation GUI deadline')
 def click(button):QTest.mouseClick(button,Qt.LeftButton);app.processEvents()
 def hook(d):
  native_start=d.process.start
  def start():
   args=d.process.arguments();d.process.setArguments(['-B',str(Path(__file__).resolve()),'--worker',str(a.work),*args[4:]]);native_start()
  d.process.start=start
 def counts():return {f:len(lines(a.work/f)) for f in ('responses.jsonl','native.jsonl','decoder.jsonl')}
 d=ModelEvaluationDialog(engine=a.engine,functional_only=True);d.show();wait(lambda:d.windowHandle() and d.windowHandle().isExposed(),10)
 assert app.platformName().startswith('wayland')
 def picker():
  dialog=app.activeModalWidget()
  if not isinstance(dialog,QFileDialog):QTimer.singleShot(50,picker);return
  dialog.setDirectory(str(a.policy.resolve().parent));dialog.selectFile(str(a.policy.resolve()))
  def done():
   dialog.findChild(QLineEdit,'fileNameEdit').setText(str(a.policy.resolve()));buttons=dialog.findChild(QDialogButtonBox)
   button=next(b for b in buttons.buttons() if buttons.buttonRole(b)==QDialogButtonBox.AcceptRole);QTest.mouseClick(button,Qt.LeftButton)
  QTimer.singleShot(200,done)
 QTimer.singleShot(100,picker);click(d.select_button);hook(d);click(d.start_button)
 for name in ('receipt','score'):
  wait(lambda:(a.work/('ready-'+name+'.json')).exists() or d.process.state()==d.process.NotRunning)
  assert (a.work/('ready-'+name+'.json')).exists(),d.details.toPlainText()
  d.refresh();state=d.work/'evaluation.sqlite';run=d.run_id;assert run
  ready=json.loads((a.work/('ready-'+name+'.json')).read_text());assert ready['run_id']==run
  import sqlite3
  db=sqlite3.connect(state);old={i:p for i,p in db.execute('select id,payload from evidence')};db.close()
  d.grab().save(str(a.work/(name+'.png')));before=counts();d.process.kill();wait(lambda:d.process.state()==d.process.NotRunning);(a.work/('killed-'+name)).touch();d.close()
  d=ModelEvaluationDialog(functional_only=True);d.show();d.open_record(state);assert d.run_id==run,d.status.text();hook(d);click(d.resume_button)
  proof['cuts'].append(dict(cut=name,run_id=run,before=before,evidence_before=old));save()
 wait(lambda:d.process.state()==d.process.NotRunning);d.refresh();assert d.process.exitCode()==0,d.details.toPlainText()
 state=d.work/'evaluation.sqlite';value=read_report(state);assert value['state']=='completed' and value['report'] and value['report']['origin']=='functional_validation';before=snapshot(state,run);counter=counts()
 db=sqlite3.connect(state);assert db.execute("SELECT count(*) FROM evidence WHERE kind IN ('model_evaluation_result','model_evaluation_finished')").fetchone()[0]==0;db.close()
 assert counter['native.jsonl']==3 and all(c['confirmed'] for c in lines(a.work/'cleanup.jsonl'))
 assert {r['model'] for r in lines(a.work/'responses.jsonl')}=={p['model'] for p in json.loads(a.policy.read_text())['profiles']}
 for i in range(2):
  click(d.resume_button);wait(lambda:d.process.state()==d.process.NotRunning);assert d.process.exitCode()==0
  assert snapshot(state,run)==before and counts()==counter
 # Actual unhooked production GUI resume, then offline detail view.
 d.close();d=ModelEvaluationDialog(functional_only=True);d.show();d.open_record(state);assert d.table.rowCount()==3*len(json.loads(a.policy.read_text())['profiles'])
 click(d.resume_button);wait(lambda:d.process.state()==d.process.NotRunning);assert d.process.exitCode()==0,d.details.toPlainText()
 assert snapshot(state,run)==before
 db=sqlite3.connect(state);now=dict(db.execute('select id,payload from evidence'));db.close()
 for cut in proof['cuts']:assert all(now[int(k)]==v for k,v in cut.pop('evidence_before').items())
 d.refresh();d.grab().save(str(a.work/'completed.png'));d.close()
 proof.update(status='passed',run_id=run,state_path=str(state),report=value['report'],snapshot=before,counts=counter,repeated_resume=2,production_gui_resume=True,normal_tasks_triggered=0)
 monitor.stop();resources();save();print(json.dumps(dict(status='passed',run_id=run,counts=counter)),flush=True)
if __name__=='__main__':main()
