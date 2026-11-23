"""Visible Wayland UI-only acceptance. Fixture catalogue; all Python networking denied."""
import json,os,sys,socket
from pathlib import Path
from unittest.mock import patch
root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'app'))
work=root.parent/'ankare-role-notice-20261119/kde-final';work.mkdir(parents=True,exist_ok=False)
for key,folder in [('REHKC_DATA_DIR','data'),('REHKC_CONFIG_DIR','config'),('REHKC_TOOLS_DIR','tools'),('XDG_CACHE_HOME','cache')]:os.environ[key]=str(work/folder)
os.environ['QT_QPA_PLATFORM']='wayland'
from PyQt5.QtWidgets import QApplication
from PyQt5.QtCore import Qt
from PyQt5.QtTest import QTest
from rehkc_goal_ui import GoalDialog
from rea_operations import fingerprint
app=QApplication([])
assert app.platformName().startswith('wayland') and os.environ.get('XDG_CURRENT_DESKTOP')=='KDE'
def catalogue():
    result=[]
    for i in range(5):
        p=dict(provider='lmstudio',base='http://127.0.0.1:1234',model='fixture-'+str(i),context=16384,runtime=dict(id='fixture-'+str(i),config=dict(context_length=16384)))
        result.append(dict(id=fingerprint(p),profile=p,label='UI fixture'))
    return result
def key(widget,k):widget.setFocus();QTest.keyClick(widget,k);app.processEvents()
def consistent(panel):assert panel.notice.text().endswith(panel.explanation())
windows=[]
with patch.object(socket.socket,'connect',side_effect=AssertionError('No network permitted')):
    d=GoalDialog();windows.append(d);d.show();assert QTest.qWaitForWindowExposed(d)
    d.model.setText('fixture-0');p=d.role_panel;p.set_catalog(catalogue());row=p.rows['planner']
    d.form_scroll.ensureWidgetVisible(p.table);app.processEvents()
    key(row['mode'],Qt.Key_End);key(row['model'],Qt.Key_End);key(row['pin'],Qt.Key_Space)
    consistent(p);assert 'fixture-4 [sabit]' in p.notice.text().splitlines()[0]
    p.apply_default();consistent(p);assert row['mode'].currentData()=='manual'
    cloud=dict(id='cloud-fixture',label='UI fixture only; not verified provider',profile=dict(provider='chatgpt',model='cloud-fixture',base=None))
    p.set_catalog([cloud]);key(row['provider'],Qt.Key_End);consistent(p)
    assert 'ChatGPT OAuth / cloud-fixture' in p.notice.text().splitlines()[0]
    assert 'fixture-4' not in p.notice.text().splitlines()[0]
    key(row['provider'],Qt.Key_Home);key(row['model'],Qt.Key_End)
    p._catalogue_result(catalogue(),'Fixture metadata refresh');consistent(p)
    for field,name in ((d.target_edit,'inert.elf'),(d.engine_edit,'inert-engine')):
        path=work/name;path.write_bytes(b'Inert fixture, never executed');field.setText(str(path))
    d.goal_edit.setText('UI persistence only');p.enabled_box.setChecked(True)
    with patch.object(d,'_launch') as launch:d.start();launch.assert_called_once()
    assert d.job_dir and p.locked,d.status_label.text();consistent(p)
    saved=d.record['role_policy'];assert p.document(saved['target_sha256'])==saved
    view=GoalDialog();windows.append(view);view.show();assert QTest.qWaitForWindowExposed(view)
    view.open_record(d.job_dir/'run.json');consistent(view.role_panel)
    assert view.role_panel.locked and view.role_panel.document(saved['target_sha256'])==saved
    view.form_scroll.ensureWidgetVisible(view.role_panel.table);app.processEvents();view.grab().save(str(work/'saved-reopened.png'))
    # Read the previous REAL accepted run without executing/resuming it: new UI
    # source changes the existing code pin, so inference is intentionally forbidden.
    previous=json.loads((root.parent/'ankare-role-panel-live-20261119/live-2/proof.json').read_text())
    old=GoalDialog();windows.append(old);old.show();assert QTest.qWaitForWindowExposed(old)
    old.open_record(previous['record']);assert old.run_id==previous['run_id'],old.status_label.text()
    consistent(old.role_panel);assert old.role_panel.locked
    assert old.role_panel.document(previous['role_policy']['target_sha256'])==previous['role_policy']
    assert 'analyst: manuel seçim → ChatGPT OAuth / gpt-6.1-sol [sabit]' in old.role_panel.notice.text()
    old.form_scroll.ensureWidgetVisible(old.role_panel.table);app.processEvents();old.grab().save(str(work/'real-record-offline.png'));old.role_panel.grab().save(str(work/'notice-and-table.png'))
    (work/'proof.json').write_text(json.dumps(dict(status='passed',platform=app.platformName(),desktop=os.environ.get('XDG_CURRENT_DESKTOP'),catalogue='UI fixtures, no discovery or HTTP',network_calls=0,inference=0,oauth_refresh=0,worker_launch_intercepted_for_new_fixture=True,old_run=old.run_id,old_run_executed=False,old_record_locked=True),indent=2))
for w in windows:w.close()
print('KDE Wayland UI acceptance passed; networking denied, inference zero')
