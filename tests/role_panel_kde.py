"""Opt-in real Wayland form acceptance: catalogue GET only, NO inference/native dispatch.

Start writes the actual immutable UI record, but worker launch is intercepted.
This proves UI persistence/locking, not a live multi-model analysis.
"""
import argparse,copy,json,os,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'app')]


def main():
    p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--proof',type=Path,required=True)
    p.add_argument('--auth',type=Path,required=True);p.add_argument('--target',type=Path,required=True);p.add_argument('--engine',type=Path,required=True)
    a=p.parse_args();a.work=a.work.resolve();a.work.mkdir(mode=0o700,parents=True,exist_ok=False)
    for key,folder in [('REHKC_CONFIG_DIR','config'),('REHKC_DATA_DIR','data'),('REHKC_TOOLS_DIR','tools'),('XDG_CACHE_HOME','cache')]:os.environ[key]=str(a.work/folder)
    for key in ('QT_PLUGIN_PATH','QT_QPA_PLATFORM_PLUGIN_PATH'):os.environ.pop(key,None)
    os.environ['QT_QPA_PLATFORM']='wayland';os.environ['REA_BIN_PATH']=str(a.engine.resolve())
    config=a.work/'config';config.mkdir(mode=0o700)
    (config/'gui_settings.json').write_text(json.dumps(dict(provider='lmstudio',model='gemma4-12b',server_base='http://127.0.0.1:1234',api_key='',rea_bin=str(a.engine.resolve()))))
    from PyQt5.QtCore import Qt,QTimer,QPoint
    from PyQt5.QtWidgets import QApplication,QFileDialog,QDialogButtonBox,QLineEdit,QCheckBox
    from PyQt5.QtTest import QTest
    from unittest.mock import patch
    from rea_gui import ReaMainWindow,CONFIG_DIR,SESSION_DIR
    from rea_model_adapter import LocalModelAdapter
    from rea_cloud_adapter import ChatGPTModelAdapter
    from rehkc_goal_ui import GoalDialog
    QApplication.setAttribute(Qt.AA_DontUseNativeDialogs,True)
    app=QApplication([sys.argv[0]]);app.setQuitOnLastWindowClosed(False);app.setDesktopFileName('ankare-development-role-panel')
    result=dict(status='incomplete',qt_platform=app.platformName(),session=os.environ.get('XDG_SESSION_TYPE'),desktop=os.environ.get('XDG_CURRENT_DESKTOP'),
                config=CONFIG_DIR,sessions=SESSION_DIR,model_inference=0,native_dispatch=0,launch_intercepted=True,requests=[],events=[])
    windows=[];original_request=LocalModelAdapter.request
    def request(adapter,path,payload,*args,**kwargs):
        assert payload is None and path=='/api/v1/models',(path,payload)
        result['requests'].append(dict(method='GET',path=path));return original_request(adapter,path,payload,*args,**kwargs)
    def save(): (a.work/'proof.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    def wait(predicate,seconds=12):
        end=time.monotonic()+seconds
        while time.monotonic()<end:
            app.processEvents()
            if predicate():return
            time.sleep(.02)
        raise TimeoutError('Qt condition not ready')
    def click(widget):
        d.form_scroll.ensureWidgetVisible(widget);app.processEvents()
        pos=QPoint(8,widget.height()//2) if isinstance(widget,QCheckBox) else widget.rect().center()
        QTest.mouseClick(widget,Qt.LeftButton,pos=pos);app.processEvents()
    def choose(button,path,directory=False):
        done=[]
        def select():
            dialog=app.activeModalWidget()
            if not isinstance(dialog,QFileDialog):QTimer.singleShot(50,select);return
            assert dialog.windowHandle().isExposed()
            dialog.setDirectory(str(path if directory else path.parent));dialog.selectFile(str(path));app.processEvents()
            def accept():
                field=dialog.findChild(QLineEdit,'fileNameEdit')
                if field:field.setText(str(path))
                buttons=dialog.findChild(QDialogButtonBox)
                button=next(b for b in buttons.buttons() if buttons.buttonRole(b)==QDialogButtonBox.AcceptRole)
                QTest.mouseClick(button,Qt.LeftButton);done.append(str(path))
            QTimer.singleShot(150,accept)
        QTimer.singleShot(100,select);click(button);assert done==[str(path)]
        result['events'].append(dict(qt_file_dialog=str(path),directory=directory))
    def combo(role,key,value):
        row=panel.rows[role];widget=row[key];index=widget.findData(value);assert index>=0
        # Actual Qt key events on the visible table cell, no model API calls.
        column={'mode':1,'provider':2,'model':3}[key]
        d.form_scroll.ensureWidgetVisible(panel.table)
        panel.table.scrollTo(panel.table.model().index(list(panel.rows).index(role),column));app.processEvents()
        widget.setFocus();QTest.keyClick(widget,Qt.Key_Home)
        for _ in range(index):QTest.keyClick(widget,Qt.Key_Down)
        assert widget.currentData()==value
    try:
        assert result['qt_platform'].startswith('wayland') and result['session']=='wayland'
        with patch.object(ReaMainWindow,'_refresh_models'),patch.object(ReaMainWindow,'_refresh_command_catalog'),patch.object(ReaMainWindow,'_poll_model_memory'),\
             patch.object(LocalModelAdapter,'complete',side_effect=AssertionError('No model inference permitted')),\
             patch.object(ChatGPTModelAdapter,'complete',side_effect=AssertionError('No cloud inference permitted')),\
             patch.object(LocalModelAdapter,'request',request):
            w=ReaMainWindow();windows.append(w);w.setWindowTitle('AnkaRe GELİŞTİRME — Rol paneli — inference yok');w.show()
            wait(lambda:w.windowHandle() and w.windowHandle().isExposed())
            bar=w.menuBar();action=next(x for x in bar.actions() if x.text()=='Otonom analiz')
            QTest.mouseClick(bar,Qt.LeftButton,pos=bar.actionGeometry(action).center());app.processEvents();menu=action.menu()
            goal_action=next(x for x in menu.actions() if x.objectName()=='goal_analysis');wait(menu.isVisible)
            QTest.mouseClick(menu,Qt.LeftButton,pos=menu.actionGeometry(goal_action).center());wait(lambda:w.goal_dialog is not None)
            d=w.goal_dialog;wait(lambda:d.windowHandle() and d.windowHandle().isExposed());panel=d.role_panel
            result['main_menu_and_dialog_exposed']=True
            choose(d.browse_target,a.target.resolve());choose(d.browse_engine,a.engine.resolve())
            d.goal_edit.setFocus();QTest.keyClicks(d.goal_edit,'Evaluate transform(4), use Ghidra; form acceptance only')
            click(panel.refresh_button);wait(lambda:panel.worker is not None and not panel.worker.isRunning(),15)
            wait(lambda:any(e['profile']['provider']=='lmstudio' for e in panel.catalog.values()))
            result['loaded_local_models']=[e['profile']['model'] for e in panel.catalog.values()]
            assert 'gemma4-12b' in result['loaded_local_models']
            choose(panel.auth_button,a.auth.resolve(),directory=True);assert panel.auth_directory==a.auth.resolve()
            choose(panel.proof_button,a.proof.resolve());assert any(e['profile']['provider']=='chatgpt' for e in panel.catalog.values()),panel.notice.text()
            for role in ('analyst','analyst-review'):
                combo(role,'mode','manual');combo(role,'provider','chatgpt');row=panel.rows[role]
                assert row['model'].currentText().startswith('gpt-6.1-sol')
                panel.table.scrollTo(panel.table.model().index(list(panel.rows).index(role),6));app.processEvents()
                row['pin'].setFocus();QTest.keyClick(row['pin'],Qt.Key_Space);assert row['pin'].isChecked()
            click(panel.default_button)
            assert all(panel.rows[r]['mode'].currentData()=='manual' for r in ('analyst','analyst-review'))
            for row in panel.rows.values():
                assert not row['authority'].isEnabled() and not row['authority'].isChecked() and not row['thinking'].isEnabled()
                assert all(row['provider'].itemData(i)!='codex-cli' for i in range(row['provider'].count()))
            for grant in (panel.goal_grant,panel.scope_grant,panel.excerpt_grant):click(grant);assert grant.isChecked()
            click(panel.enabled_box);assert panel.enabled_box.isChecked() and not d.policy_button.isEnabled()
            d.form_scroll.ensureWidgetVisible(panel.table);app.processEvents();d.grab().save(str(a.work/'assignments.png'))
            panel.grab().save(str(a.work/'panel.png'));w.grab().save(str(a.work/'main.png'))
            with patch.object(d,'_launch') as launch:
                QTest.mouseClick(d.start_button,Qt.LeftButton);app.processEvents();launch.assert_called_once()
            assert d.job_dir is not None,d.status_label.text()
            record=copy.deepcopy(d.record);policy=copy.deepcopy(record['role_policy']);record_path=d.job_dir/'run.json'
            frozen=(record_path.read_bytes(),(d.job_dir/'role-policy.json').read_bytes())
            assert panel.locked and not panel.rows['critic']['calls'].isEnabled()
            assert all(not row['model'].isEnabled() for row in panel.rows.values())
            # Backend launch admission reads the frozen record, not mutable widgets.
            panel.rows['critic']['calls'].setValue(1)
            with patch.object(d.process,'start') as start:d._launch();start.assert_called_once()
            assert d.record==record and frozen==(record_path.read_bytes(),(d.job_dir/'role-policy.json').read_bytes())
            view=GoalDialog();windows.append(view);view.show();wait(lambda:view.windowHandle() and view.windowHandle().isExposed())
            view.open_record(record_path);assert view.record==record and view.role_panel.locked,view.status_label.text()
            assert view.role_panel.document(policy['target_sha256'])==policy
            view.form_scroll.ensureWidgetVisible(view.role_panel.table);app.processEvents();view.grab().save(str(a.work/'reopened.png'))
            result.update(status='passed',role_policy=policy,record=str(record_path),reopen_exact=True,ui_mutation_cannot_change_run=True,
                          authority_disabled=True,thinking_only_verified_default=True,interaction='Visible KDE Wayland Qt QTest events; actual Qt file dialogs. No native worker started.')
            save();print(json.dumps(dict(status=result['status'],qt_platform=app.platformName(),metadata_gets=len(result['requests']))),flush=True)
    except BaseException as exc:
        result['error']=type(exc).__name__+': '+str(exc);save()
        if 'd' in locals():d.grab().save(str(a.work/'dialog-failure.png'))
        for win in windows:
            if win.isVisible():win.grab().save(str(a.work/'failure.png'))
        raise
    finally:
        for win in windows:win.close()
        app.processEvents()


if __name__=='__main__':main()
