"""Opt-in single real GUI run; no launch/adapter interception or alternate CLI.

Run under strace -f -ttt -e trace=connect to independently witness call-free
completed resume. The trace records socket destinations only, never tokens.
"""
import argparse,copy,hashlib,json,os,shutil,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]


def main():
    p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--proof',type=Path,required=True)
    p.add_argument('--auth',type=Path,required=True);p.add_argument('--sample',type=Path,required=True);p.add_argument('--engine',type=Path,required=True)
    a=p.parse_args();a.work=a.work.resolve();a.work.mkdir(mode=0o700,parents=True,exist_ok=False)
    # Read the existing engine receipt before isolating development UI storage.
    from rehkc_tools import apply_environment
    assert apply_environment(),'Managed tool receipt unavailable; do not install or discover new tools'
    for key in ('GHIDRA_INSTALL_DIR','JAVA_HOME'):assert Path(os.environ[key]).is_dir()
    for name in ('known.elf','known.c'):shutil.copyfile(a.sample/name,a.work/name)
    target=a.work/'known.elf';digest=hashlib.sha256(target.read_bytes()).hexdigest()
    for key,folder in [('REHKC_CONFIG_DIR','config'),('REHKC_DATA_DIR','data'),('REHKC_TOOLS_DIR','tools'),('XDG_CACHE_HOME','cache')]:os.environ[key]=str(a.work/folder)
    for key in ('QT_PLUGIN_PATH','QT_QPA_PLATFORM_PLUGIN_PATH'):os.environ.pop(key,None)
    os.environ['QT_QPA_PLATFORM']='wayland';os.environ['REA_BIN_PATH']=str(a.engine.resolve())
    config=a.work/'config';config.mkdir(mode=0o700)
    (config/'gui_settings.json').write_text(json.dumps(dict(provider='lmstudio',model='gemma4-12b',server_base='http://127.0.0.1:1234',api_key='',rea_bin=str(a.engine.resolve()))))
    from PyQt5.QtCore import Qt,QTimer,QPoint
    from PyQt5.QtWidgets import QApplication,QFileDialog,QDialogButtonBox,QLineEdit,QCheckBox,QTabWidget
    from PyQt5.QtTest import QTest
    from unittest.mock import patch
    from rea_gui import ReaMainWindow
    from rehkc_goal_ui import GoalDialog
    from rea_operations import fingerprint
    from hybrid_resume_proof import snapshot
    QApplication.setAttribute(Qt.AA_DontUseNativeDialogs,True)
    app=QApplication([sys.argv[0]]);app.setQuitOnLastWindowClosed(False);app.setDesktopFileName('ankare-development-mixed-live')
    result=dict(schema='ankare.role-panel-live/1',status='incomplete',qt_platform=app.platformName(),desktop=os.environ.get('XDG_CURRENT_DESKTOP'),
                session=os.environ.get('XDG_SESSION_TYPE'),target_sha256=digest,worker_launch_intercepted=False,adapter_intercepted=False,
                events=[],processes=[],resumes=[],engine_environment={k:os.environ[k] for k in ('GHIDRA_INSTALL_DIR','JAVA_HOME')})
    windows=[]
    def save():
        temp=a.work/'proof.pending';temp.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n');temp.replace(a.work/'proof.json')
    def wait(predicate,seconds=15):
        end=time.monotonic()+seconds
        while time.monotonic()<end:
            app.processEvents()
            if predicate():return
            time.sleep(.04)
        raise TimeoutError('Qt/live worker readiness deadline')
    def click(widget):
        d.form_scroll.ensureWidgetVisible(widget);app.processEvents()
        pos=QPoint(8,widget.height()//2) if isinstance(widget,QCheckBox) else widget.rect().center()
        QTest.mouseClick(widget,Qt.LeftButton,pos=pos);app.processEvents()
    def enter(edit,text):
        d.form_scroll.ensureWidgetVisible(edit);edit.setFocus();QTest.keyClick(edit,Qt.Key_A,Qt.ControlModifier);QTest.keyClicks(edit,text);assert edit.text()==text
    def choose(button,path,directory=False):
        done=[]
        def select():
            picker=app.activeModalWidget()
            if not isinstance(picker,QFileDialog):QTimer.singleShot(50,select);return
            if not picker.windowHandle() or not picker.windowHandle().isExposed():QTimer.singleShot(50,select);return
            picker.setDirectory(str(path if directory else path.parent));picker.selectFile(str(path));app.processEvents()
            def accept():
                field=picker.findChild(QLineEdit,'fileNameEdit')
                if field:field.setText(str(path))
                buttons=picker.findChild(QDialogButtonBox);ok=next(b for b in buttons.buttons() if buttons.buttonRole(b)==QDialogButtonBox.AcceptRole)
                QTest.mouseClick(ok,Qt.LeftButton);done.append(str(path))
            QTimer.singleShot(150,accept)
        QTimer.singleShot(100,select);click(button);assert done==[str(path)]
        result['events'].append(dict(qt_file_dialog=str(path),directory=directory))
    def combo(role,key,value):
        row=panel.rows[role];widget=row[key];index=widget.findData(value);assert index>=0
        d.form_scroll.ensureWidgetVisible(panel.table);panel.table.scrollTo(panel.table.model().index(list(panel.rows).index(role),{'mode':1,'provider':2,'model':3}[key]));app.processEvents()
        widget.setFocus();QTest.keyClick(widget,Qt.Key_Home)
        for _ in range(index):QTest.keyClick(widget,Qt.Key_Down)
        assert widget.currentData()==value
    def record_process(phase):
        wait(lambda:d.process.processId()!=0 or not d.is_running)
        row=dict(phase=phase,pid=int(d.process.processId()),started=time.time(),program=d.process.program(),arguments=d.process.arguments())
        assert row['program']==sys.executable and 'rea_goal_analysis.py' in row['arguments'][3],row
        result['processes'].append(row);save();return row
    def finish(row):
        last=[None]
        def done():
            if d.snapshot:
                progress=dict(phase=row['phase'],run_id=d.run_id,state=d.snapshot['state'],evidence=len(d.snapshot['evidence']),consumed=d.snapshot['consumed'])
                if progress!=last[0]:result['events'].append(progress);last[0]=progress;save()
            return not d.is_running
        wait(done,1200);d._refresh();row.update(finished=time.time(),exit_code=d.process.exitCode())
        (a.work/(row['phase']+'-stdout.json')).write_bytes(d._output);(a.work/(row['phase']+'-stderr.log')).write_bytes(d._errors)
        save();assert row['exit_code']==0,d.log_text.toPlainText()
        assert d.snapshot and d.snapshot['state']=='completed',d.status_label.text()
        return json.loads(d._output)
    try:
        assert result['session']=='wayland' and result['qt_platform'].startswith('wayland')
        save()
        # Disable unrelated main-window timers; actual GoalDialog launch and every
        # adapter/worker operation below remain the production implementations.
        with patch.object(ReaMainWindow,'_refresh_models'),patch.object(ReaMainWindow,'_refresh_command_catalog'),patch.object(ReaMainWindow,'_poll_model_memory'):
            w=ReaMainWindow();windows.append(w);w.setWindowTitle('AnkaRe GELİŞTİRME — Gerçek karma rol kabulü');w.show();wait(lambda:w.windowHandle() and w.windowHandle().isExposed())
            bar=w.menuBar();action=next(x for x in bar.actions() if x.text()=='Otonom analiz')
            QTest.mouseClick(bar,Qt.LeftButton,pos=bar.actionGeometry(action).center());app.processEvents();menu=action.menu();wait(menu.isVisible)
            goal_action=next(x for x in menu.actions() if x.objectName()=='goal_analysis');QTest.mouseClick(menu,Qt.LeftButton,pos=menu.actionGeometry(goal_action).center())
            wait(lambda:w.goal_dialog is not None);d=w.goal_dialog;panel=d.role_panel;wait(lambda:d.windowHandle() and d.windowHandle().isExposed())
            choose(d.browse_target,target);choose(d.browse_engine,a.engine.resolve())
            goal=('Analyze exactly transform(4) in this known-source ELF. Ghidra is mandatory, no alternative engines. '
                  'Use ghidra_decompile with procedure transform; headers/strings are already collected. '
                  'After decompilation, state a typed function_return claim for transform with arguments [4], '
                  'ABI sysv_amd64_int32_1arg and the return derived from binary evidence. Cite observations. '
                  'Do not execute the target or claim whole-program equivalence.')
            enter(d.goal_edit,goal);proc,arg=d.task_form.fields(0);enter(proc,'transform');enter(arg,'4')
            engine=d.task_form.engine;engine.setFocus();QTest.keyClick(engine,Qt.Key_Home)
            for _ in range(engine.findData('ghidra')):QTest.keyClick(engine,Qt.Key_Down)
            assert engine.currentData()=='ghidra' and not any(b.isChecked() for b in d.task_form.alternatives.values())
            click(panel.refresh_button);wait(lambda:panel.worker and not panel.worker.isRunning(),20)
            wait(lambda:any(e['profile']['model']=='gemma4-12b' for e in panel.catalog.values()))
            result['model_before']=[copy.deepcopy(e['profile']) for e in panel.catalog.values()]
            choose(panel.auth_button,a.auth.resolve(),directory=True);choose(panel.proof_button,a.proof.resolve())
            budgets={'planner':2,'analyst':1,'analyst-review':1,'critic':2,'semantic':1,'critic-final':1}
            for role,provider in [('planner','lmstudio'),('analyst','chatgpt'),('analyst-review','chatgpt'),('critic','lmstudio')]:
                combo(role,'mode','manual');combo(role,'provider',provider);row=panel.rows[role]
                model='gemma4-12b' if provider=='lmstudio' else 'gpt-6.1-sol'
                index=next(i for i in range(row['model'].count()) if row['model'].itemText(i)==model);combo(role,'model',row['model'].itemData(index))
                panel.table.scrollTo(panel.table.model().index(list(panel.rows).index(role),6));app.processEvents();row['pin'].setFocus();QTest.keyClick(row['pin'],Qt.Key_Space);assert row['pin'].isChecked()
            for role,limit in budgets.items():
                spin=panel.rows[role]['calls'];panel.table.scrollTo(panel.table.model().index(list(panel.rows).index(role),5));app.processEvents()
                spin.setFocus();QTest.keyClick(spin,Qt.Key_A,Qt.ControlModifier);QTest.keyClicks(spin,str(limit));QTest.keyClick(spin,Qt.Key_Tab);assert spin.value()==limit
            for grant in (panel.goal_grant,panel.scope_grant,panel.excerpt_grant):click(grant);assert grant.isChecked()
            click(panel.enabled_box);policy=panel.document(digest)
            sums={'lmstudio':0,'chatgpt':0}
            for row in policy['roles'].values():sums[policy['profiles'][row['profile']]['provider']]+=row['calls']
            assert sums=={'lmstudio':6,'chatgpt':2} and sum(budgets.values())==8
            assert all(not r['authority'].isEnabled() and not r['authority'].isChecked() and not r['thinking'].isEnabled() for r in panel.rows.values())
            result.update(role_policy=policy,task_contract=d.task_form.build(digest),model_limits=dict(local=6,cloud=2,total=8,native=2))
            d.form_scroll.ensureWidgetVisible(panel.table);app.processEvents();panel.grab().save(str(a.work/'selected-roles.png'));d.grab().save(str(a.work/'before-start.png'));save()
            QTest.mouseClick(d.start_button,Qt.LeftButton);app.processEvents();assert d.job_dir,d.status_label.text()
            first_row=record_process('first');first=finish(first_row);run=d.run_id;state_path=d.state_path
            result.update(run_id=run,state_path=str(state_path),record=str(d.job_dir/'run.json'))
            assert d.record['role_policy']==policy and d.snapshot['configuration']['role_policy']==policy
            assert d.snapshot['configuration']['native_dispatch_limit']==2 and panel.locked
            result['first_snapshot']=snapshot(state_path,run);result['report']=d.snapshot['report'];save()
            rows=d.snapshot['evidence'];receipts=[e for e in rows if e['kind']=='routing_inference_receipt']
            actual={'local':0,'cloud':0};details=[]
            for e in receipts:
                r=e['payload']['result'];assert r['ok'];response=r['response'];profile=e['payload']['profile'];transport=response['transport']
                provider=transport['provider'];actual['local' if provider=='lmstudio' else 'cloud']+=1
                expected='gpt-6.1-sol' if profile in ('analyst','analyst-review') else 'gemma4-12b'
                assert response['model']==expected
                if provider=='chatgpt':assert response['provenance']['terminal_event']=='response.completed'
                details.append(dict(role=profile,evidence=e['id'],model=response['model'],transport=transport,usage=response['usage'],provenance=response.get('provenance')))
            result.update(actual_inference=actual,inference_receipts=details)
            assert actual['local']<=6 and actual['cloud']<=2 and sum(actual.values())<=8
            assert sum(actual.values())==d.snapshot['consumed']['model_calls']
            tool=[e for e in rows if e['kind']=='tool_result'];native=[e for e in tool if e['payload']['action']['operation'] not in ('headers','strings')]
            assert len(native)<=2;result['native_evidence']=[e['id'] for e in native]
            result['critic_text_corrections']=[e['id'] for e in rows if e['kind']=='model_request' and e['payload']['input'].get('critic_scope',{}).get('review_purpose')=='text_claim_correction']
            result['finite_satisfied']=d.snapshot['report']['task_contract']['coverage']['satisfied']
            result['critic_assessment']=d.snapshot['report']['critic_assessment'];result['goal_verified']=d.snapshot['report']['goal_verified']
            d.grab().save(str(a.work/'completed.png'));save()
            for i in (1,2):
                QTest.mouseClick(d.resume_button,Qt.LeftButton);app.processEvents();row=record_process('resume-'+str(i));reply=finish(row)
                after=snapshot(state_path,run);assert after==result['first_snapshot'] and reply['run_id']==run
                result['resumes'].append(dict(index=i,run_id=run,snapshot=after,unchanged=True));save()
            tabs=d.findChild(QTabWidget);QTest.mouseClick(tabs.tabBar(),Qt.LeftButton,pos=tabs.tabBar().tabRect(1).center());app.processEvents()
            evidence=native[0] if native else None
            if evidence:
                row=next(i for i in range(d.evidence_table.rowCount()) if d.evidence_table.item(i,1).text()==str(evidence['id']))
                d.evidence_table.scrollToItem(d.evidence_table.item(row,0));app.processEvents();QTest.mouseClick(d.evidence_table.viewport(),Qt.LeftButton,pos=d.evidence_table.visualItemRect(d.evidence_table.item(row,0)).center())
                assert json.loads(d.evidence_text.toPlainText())==evidence
            d.grab().save(str(a.work/'evidence-resumed.png'))
            # Reopen saved record through production reader, no model preparation.
            view=GoalDialog();windows.append(view);view.show();view.open_record(d.job_dir/'run.json');assert view.run_id==run and view.record==d.record and view.role_panel.locked
            assert snapshot(state_path,run)==result['first_snapshot'];result['reopened_same_run']=True
            view.form_scroll.ensureWidgetVisible(view.role_panel.table);app.processEvents();view.grab().save(str(a.work/'reopened.png'))
            result['status']='completed_acceptance';result['finished']=time.time();save()
            print(json.dumps(dict(status=result['status'],run_id=run,inference=actual,critic=result['critic_assessment']['assessment'],finite=result['finite_satisfied'],goal_verified=result['goal_verified'],resumes=len(result['resumes']))),flush=True)
    except BaseException as exc:
        result['error']=type(exc).__name__+': '+str(exc)
        if 'd' in locals():
            result.update(record=str(d.job_dir/'run.json') if d.job_dir else None,run_id=d.run_id)
            d.grab().save(str(a.work/'failure.png'))
            if d.is_running:d.pause();wait(lambda:not d.is_running,20)
            if d.job_dir:
                (a.work/'failed-worker-stdout.txt').write_bytes(d._output);(a.work/'failed-worker-stderr.txt').write_bytes(d._errors)
        save();raise
    finally:
        for win in windows:win.close()
        app.processEvents()


if __name__=='__main__':main()
