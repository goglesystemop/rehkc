"""Opt-in visible KDE/Wayland acceptance. QTest events, real Qt file dialogs and LLM."""
import argparse,json,os,sys,time,hashlib
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]

def main():
 p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--engine',type=Path,required=True);p.add_argument('--target',type=Path,required=True);p.add_argument('--keep-open',action='store_true');a=p.parse_args()
 a.work=a.work.resolve();a.work.mkdir(parents=True,mode=0o700,exist_ok=False)
 for key,folder in [('REHKC_CONFIG_DIR','config'),('REHKC_DATA_DIR','data'),('REHKC_TOOLS_DIR','tools'),('XDG_CACHE_HOME','cache')]:os.environ[key]=str(a.work/folder)
 for key in ('QT_PLUGIN_PATH','QT_QPA_PLATFORM_PLUGIN_PATH'):os.environ.pop(key,None)
 os.environ['QT_QPA_PLATFORM']='wayland';os.environ['REA_BIN_PATH']=str(a.engine.resolve())
 config=a.work/'config';config.mkdir(mode=0o700)
 (config/'gui_settings.json').write_text(json.dumps(dict(provider='lmstudio',model='gemma4-12b',server_base='http://127.0.0.1:1234',api_key='',rea_bin=str(a.engine.resolve()))))
 from PyQt5.QtCore import Qt,QTimer,QPoint,QProcess
 from PyQt5.QtWidgets import QApplication,QFileDialog,QDialogButtonBox,QTabWidget,QLineEdit
 from PyQt5.QtTest import QTest
 from rea_gui import ReaMainWindow,CONFIG_DIR,SESSION_DIR
 from rehkc_goal_state import read_state
 from hybrid_resume_proof import snapshot
 from rea_model_adapter import LocalModelAdapter
 from unittest.mock import patch
 QApplication.setAttribute(Qt.AA_DontUseNativeDialogs,True)
 app=QApplication([sys.argv[0]])
 app.setApplicationName('REHKC development KDE acceptance');app.setDesktopFileName('rehkc-development-kde')
 app.setQuitOnLastWindowClosed(False)
 proof=dict(schema='rea.goal-kde-live/1',status='incomplete',qt_platform=app.platformName(),session=os.environ.get('XDG_SESSION_TYPE'),source=str(ROOT),config=CONFIG_DIR,sessions=SESSION_DIR,engine=str(a.engine),events=[])
 windows=[]
 def save():
  temp=a.work/'proof.pending';temp.write_text(json.dumps(proof,ensure_ascii=False,indent=2)+'\n');temp.replace(a.work/'proof.json')
 def wait(predicate,timeout=1800):
  until=time.monotonic()+timeout
  while time.monotonic()<until:
   app.processEvents()
   if predicate():return
   time.sleep(.025)
  raise TimeoutError('Visible GUI readiness deadline')
 def exposed(widget):
  wait(lambda:widget.windowHandle() and widget.windowHandle().isExposed(),10)
  assert widget.isVisible() and app.platformName().startswith('wayland')
 def window():
  w=ReaMainWindow();w.setWindowTitle('REHKC GELİŞTİRME — KDE canlı kabul — 9bd0d19');w.show();windows.append(w);exposed(w)
  bar=w.menuBar();menu_action=next(x for x in bar.actions() if x.text()=='Otonom analiz')
  QTest.mouseClick(bar,Qt.LeftButton,pos=bar.actionGeometry(menu_action).center());app.processEvents()
  menu=menu_action.menu();action=next(x for x in menu.actions() if x.objectName()=='goal_analysis')
  wait(menu.isVisible,3);QTest.mouseClick(menu,Qt.LeftButton,pos=menu.actionGeometry(action).center())
  wait(lambda:w.goal_dialog is not None,3);d=w.goal_dialog;exposed(d)
  return w,d
 def select(button,path):
  result=[]
  def accept():
   dialog=app.activeModalWidget()
   if not isinstance(dialog,QFileDialog):QTimer.singleShot(50,accept);return
   (a.work/'picker-state.json').write_text(json.dumps(dict(type=type(dialog).__name__,visible=dialog.isVisible(),exposed=dialog.windowHandle().isExposed())))
   assert dialog.windowHandle().isExposed()
   dialog.setDirectory(str(path.parent));dialog.selectFile(str(path));app.processEvents()
   buttons=dialog.findChild(QDialogButtonBox)
   accepted=next(b for b in buttons.buttons() if buttons.buttonRole(b)==QDialogButtonBox.AcceptRole)
   def finish_picker():
    dialog.findChild(QLineEdit,'fileNameEdit').setText(str(path))
    (a.work/'picker-selection.json').write_text(json.dumps(dict(expected=str(path),selected=dialog.selectedFiles(),filters=dialog.nameFilters())))
    assert dialog.selectedFiles()==[str(path)]
    QTest.mouseClick(accepted,Qt.LeftButton);result.append(str(path))
   QTimer.singleShot(300,finish_picker)
  QTimer.singleShot(100,accept);QTest.mouseClick(button,Qt.LeftButton)
  assert result==[str(path)]
  proof.setdefault('real_qt_dialog_selections',[]).append(str(path))
 def enter(edit,text):
  edit.setFocus();QTest.keyClick(edit,Qt.Key_A,Qt.ControlModifier);QTest.keyClicks(edit,text);assert edit.text()==text
 try:
  assert proof['session']=='wayland' and proof['qt_platform'].startswith('wayland')
  w,d=window();proof['main_and_dialog_exposed']=True
  assert not d.cloud_model.text() and d.provider.currentText()=='lmstudio' and d.model.text()=='gemma4-12b'
  QTest.mouseClick(d.start_button,Qt.LeftButton);assert d.job_dir is None and 'Başlatılamadı' in d.status_label.text()
  proof['missing_input_error_visible']=d.status_label.text()
  select(d.browse_target,a.target.resolve());select(d.browse_engine,a.engine.resolve())
  goal='Analyze transform using ghidra_decompile with procedure transform. Explain x*3+7 from evidence and reject the claim that it always returns zero. Cite evidence and avoid general equivalence claims.'
  enter(d.goal_edit,goal);enter(d.model,'gemma4-12b')
  d.grab().save(str(a.work/'fields.png'))
  ticks=[0];heartbeat=QTimer();heartbeat.timeout.connect(lambda:ticks.__setitem__(0,ticks[0]+1));heartbeat.start(50)
  QTest.mouseClick(d.start_button,Qt.LeftButton);wait(lambda:d.is_running or bool(d._output),5)
  last=None
  def finished():
   nonlocal last
   if d.snapshot:
    progress=dict(run_id=d.run_id,state=d.snapshot['state'],completed=d.progress.value(),known_tasks=d.progress.maximum(),evidence=len(d.snapshot['evidence']))
    if progress!=last:
     proof['events'].append(progress);last=progress;save()
   return not d.is_running
  wait(finished);heartbeat.stop();d._refresh()
  assert d.process.exitCode()==0 and d.snapshot and d.snapshot['state']=='completed',d.log_text.toPlainText()
  s=d.snapshot;run=d.run_id;state=Path(d.state_path);record=d.job_dir/'run.json'
  assert not s['report']['model_failures']
  roles={e['agent'] for e in s['evidence'] if e['kind']=='agent_decision'}
  assert {'planner','analyst','critic'}<=roles
  ghidra=[e for e in s['evidence'] if e['kind']=='tool_result' and e['payload']['action']['operation']=='ghidra_decompile'];assert ghidra
  assert not s['report']['goal_verified'] and s['report']['status']=='partial'
  proof.update(run_id=run,state_path=str(state),report=s['report'],roles=sorted(roles),ghidra_evidence=[e['id'] for e in ghidra],timer_ticks=ticks[0])
  assert ticks[0]>10
  d.grab().save(str(a.work/'completed.png'));before=snapshot(state,run);original_stdout=json.loads(d._output);assert original_stdout['native_cleanup_confirmed']
  d.close();w.close();app.processEvents()
  with patch.object(ReaMainWindow,'_refresh_models'),patch.object(ReaMainWindow,'_refresh_command_catalog'),patch.object(ReaMainWindow,'_poll_model_memory'):
   reopened,view=window()
  with patch.object(LocalModelAdapter,'complete',side_effect=AssertionError('Offline view must not call model')),patch.object(view,'_command',side_effect=AssertionError('Offline view must not launch worker')):
   select(view.open_button,record);assert view.run_id==run and view.snapshot['report']==s['report']
   tabs=view.findChild(QTabWidget);QTest.mouseClick(tabs.tabBar(),Qt.LeftButton,pos=tabs.tabBar().tabRect(1).center())
   critic=next(e for e in s['evidence'] if e['kind']=='agent_decision' and e['agent']=='critic')
   row=next(i for i in range(view.evidence_table.rowCount()) if view.evidence_table.item(i,1).text()==str(critic['id']))
   view.evidence_table.scrollToItem(view.evidence_table.item(row,0));app.processEvents()
   QTest.mouseClick(view.evidence_table.viewport(),Qt.LeftButton,pos=view.evidence_table.visualItemRect(view.evidence_table.item(row,0)).center())
   assert json.loads(view.evidence_text.toPlainText())==critic
   view.grab().save(str(a.work/'offline-evidence.png'))
   assert snapshot(state,run)==before
  proof['offline']=dict(same_run=True,same_report=True,critic_evidence=critic['id'],model_calls=0,worker_launches=0,snapshot_unchanged=True)
  QTest.mouseClick(view.resume_button,Qt.LeftButton);wait(lambda:view.is_running or view.process.exitCode()!=0,5);wait(lambda:not view.is_running)
  view._refresh();assert view.process.exitCode()==0 and view.run_id==run and snapshot(state,run)==before
  proof.update(status='passed',repeat_snapshot_unchanged=True,snapshot=before,qt_dialogs='real Qt widgets on Wayland; not KDE portal dialogs',interaction='QTest synthetic events in visible exposed windows; no human clicks')
  view.grab().save(str(a.work/'resumed.png'));save();print(json.dumps(dict(status='passed',run_id=run,qt_platform=app.platformName())),flush=True)
  if a.keep_open:
   app.setQuitOnLastWindowClosed(True);app.exec_()
 except BaseException as exc:
  proof['error']=type(exc).__name__+': '+str(exc);save()
  for win in windows:
   if win.goal_dialog:
    win.goal_dialog.grab().save(str(a.work/'failure.png'))
    if win.goal_dialog.is_running:win.goal_dialog.pause()
  raise
 finally:
  for win in windows:win.close()
if __name__=='__main__':main()
