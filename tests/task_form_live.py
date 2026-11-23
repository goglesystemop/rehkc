"""Opt-in actual KDE/Wayland QTest acceptance of the JSON-free development form.
Uses one already loaded Gemma and source-known ELF; no tournament or install.
"""
import argparse,json,os,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]

if '--worker' in sys.argv:
    from task_contract_live import child
    work=Path(sys.argv[2]);args=sys.argv[3:]
    child(work,'--resume' not in args,args);raise SystemExit()


def main():
    import subprocess
    from task_contract_live import loaded,lines,snapshot
    from test_claim_validation import SOURCE
    p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True)
    p.add_argument('--engine',type=Path,required=True);p.add_argument('--ghidra-install',type=Path,required=True);a=p.parse_args()
    work=a.work.resolve();work.mkdir(parents=True,mode=0o700,exist_ok=False)
    os.environ.update(QT_QPA_PLATFORM='wayland',REHKC_CONFIG_DIR=str(work/'config'),
        REHKC_DATA_DIR=str(work/'data'),REHKC_TOOLS_DIR=str(work/'tools'),GHIDRA_INSTALL_DIR=str(a.ghidra_install.resolve()))
    proof=dict(purpose='functional_gui_acceptance',tournament_data=False,platform='pending',
        session=os.environ.get('XDG_SESSION_TYPE'),desktop=os.environ.get('XDG_CURRENT_DESKTOP'),
        interaction='Visible exposed native Wayland Qt widgets with QTest; no offscreen or human-click claim')
    try:pin=loaded()
    except (OSError,RuntimeError) as exc:pin=None;proof['live_blocked']=str(exc)
    if pin:(work/'model-before.json').write_text(json.dumps(pin,ensure_ascii=False,indent=2))
    (work/'known.c').write_text(SOURCE)
    subprocess.run(['cc','-O0','-no-pie','-o',str(work/'known.elf'),str(work/'known.c')],check=True,capture_output=True)
    from PyQt5.QtCore import Qt
    from PyQt5.QtWidgets import QApplication
    from PyQt5.QtTest import QTest
    from rehkc_goal_ui import GoalDialog
    QApplication.setAttribute(Qt.AA_DontUseNativeDialogs,True)
    app=QApplication([]);app.setQuitOnLastWindowClosed(False);proof['platform']=app.platformName()
    assert proof['platform'].startswith('wayland') and proof['desktop']=='KDE'
    d=None
    def wait(fn,timeout=30):
        until=time.monotonic()+timeout
        while time.monotonic()<until:
            app.processEvents()
            if fn():return
            time.sleep(.03)
        raise TimeoutError('GUI acceptance deadline: '+(d.status_label.text() if d else 'window'))
    def visible(widget):
        if d.form_scroll.isAncestorOf(widget):d.form_scroll.ensureWidgetVisible(widget,8,8)
        app.processEvents();assert widget.isVisible()
        if d.form_scroll.isAncestorOf(widget):
            assert d.form_scroll.viewport().rect().contains(widget.mapTo(d.form_scroll.viewport(),widget.rect().center()))
    def click(widget):visible(widget);QTest.mouseClick(widget,Qt.LeftButton);app.processEvents()
    def fill(edit,text):
        click(edit);QTest.keyClick(edit,Qt.Key_A,Qt.ControlModifier);QTest.keyClicks(edit,text);app.processEvents()
        assert edit.text()==text
    def create():
        dialog=GoalDialog();dialog.setWindowTitle('AnkaRe GELİŞTİRME — Görev formu kabul testi')
        geometry=app.primaryScreen().availableGeometry();dialog.resize(min(1150,geometry.width()-60),min(930,geometry.height()-50))
        dialog.show();wait(lambda:dialog.windowHandle() and dialog.windowHandle().isExposed(),10)
        def command(argv):return sys.executable,['-E','-s','-B',str(Path(__file__).resolve()),'--worker',str(work),*argv,'--functional-only']
        dialog._command=command
        return dialog
    def counts():return {n:len(lines(work/n)) for n in ('http.jsonl','responses.jsonl','native.jsonl','decoder.jsonl')}
    try:
        d=create();f=d.task_form
        fill(d.target_edit,str(work/'known.elf'));fill(d.engine_edit,str(a.engine.resolve()))
        fill(d.goal_edit,'Explain checksum for the exact requested input using the required engine. Cite observed evidence and typed claims.')
        fill(d.model,'gemma4-12b')
        proc,arg=f.fields(0);fill(proc,'checksum')
        click(d.start_button)
        assert d.job_dir is None and not d.is_running and 'Girdi gerekli' in d.status_label.text()
        assert counts()=={n:0 for n in counts()}
        d.grab().save(str(work/'invalid-input.png'));proof['invalid_input_blocked_before_worker']=True
        fill(arg,'3');visible(f.engine);f.engine.setFocus()
        QTest.keyClick(f.engine,Qt.Key_Home);QTest.keyClick(f.engine,Qt.Key_Down);app.processEvents()
        assert f.engine.currentData()=='ghidra'
        click(f.alternatives['radare2']);assert 'radare2' in f.summary.text()
        click(f.alternatives['radare2']);assert not f.alternatives['radare2'].isChecked()
        click(f.add_button);fill(f.fields(1)[0],'classify');fill(f.fields(1)[1],'2')
        assert 'classify(2)' in f.summary.text();click(f.remove_button);assert f.table.rowCount()==1
        assert 'checksum(3)' in f.summary.text() and not d.contract_edit.text()
        visible(f.summary);d.grab().save(str(work/'form-ready.png'))
        proof['form']=dict(procedure='checksum',arguments=[3],required_engine='ghidra',alternatives=[],user_json_file=False,
            row_add_remove=True,explicit_alternative_toggle=True)
        if pin is None:
            proof['status']='partial';(work/'proof.json').write_text(json.dumps(proof,ensure_ascii=False,indent=2));return
        click(d.start_button);wait(lambda:d.is_running or d.job_dir is not None,10)
        assert d.job_dir and d.record['task_contract']['functions']==[dict(procedure='checksum',arguments=[3])]
        assert d.record['task_contract']['required_engine']=='ghidra' and not d.record['task_contract']['alternative_engines']
        assert f.fields(0)[0].isReadOnly() and not f.engine.isEnabled()
        record_path=d.job_dir/'run.json';proof['record_path']=str(record_path)
        wait(lambda:(work/'ready.json').exists() or not d.is_running,1000)
        if not (work/'ready.json').exists():raise RuntimeError('No safe cleanup/checkpoint gate: '+d.log_text.toPlainText()[-2500:])
        ready=json.loads((work/'ready.json').read_text())
        def final_ready():
            d._refresh();return d.snapshot is not None and d.snapshot.get('report') is not None
        wait(final_ready,10);run=d.run_id;assert run==ready['run_id'] and ready['cleanup']
        report=d.snapshot['report'];proof['original_report']=report
        if not report.get('task_contract',{}).get('coverage',{}).get('satisfied'):
            (work/'release').write_text('allow normal close after insufficient');wait(lambda:not d.is_running)
            proof.update(status='failed',reason='Real model did not meet finite contract; result retained',run_id=run)
            (work/'proof.json').write_text(json.dumps(proof,ensure_ascii=False,indent=2));return
        assert all(c['confirmed'] for c in lines(work/'cleanup.jsonl'))
        assert all(p['exit_code'] is not None for c in lines(work/'cleanup.jsonl') for p in c['child_pids'])
        before=snapshot(d.state_path,run);counter=counts();record=d.record.copy()
        assert ready['pid']==d.process.processId()
        d.grab().save(str(work/'before-cut.png'));d.process.kill();wait(lambda:not d.is_running)
        assert d.process.exitStatus()==d.process.CrashExit
        proof['cut']=dict(signal='SIGKILL via QProcess.kill',run_id=run,pid=ready['pid'],native_cleanup_confirmed=True)
        d.close();d=create();d.open_record(record_path)
        assert d.run_id==run and d.record==record
        assert d.task_form.fields(0)[0].text()=='checksum' and d.task_form.fields(0)[1].text()=='3'
        assert d.task_form.engine.currentData()=='ghidra' and d.task_form.fields(0)[1].isReadOnly()
        d._refresh();proof['resumes']=[]
        for repeat in range(3):
            click(d.resume_button);wait(lambda:d.is_running,10);wait(lambda:not d.is_running,180)
            d._refresh();assert d.process.exitCode()==0,d.log_text.toPlainText()[-2000:]
            assert counts()==counter and not (work/'resume-rejected-dispatch.jsonl').exists()
            after=snapshot(d.state_path,run)
            for table in ('evidence','durable_tasks','durable_attempts','durable_imports'):
                assert after[table]==before[table],(table,before[table],after[table])
            assert d.snapshot['report']['task_contract']==report['task_contract']
            proof['resumes'].append(dict(repeat=repeat,run_id=run,counts=counts(),snapshot=after))
        # Reopen the completed record, inspect real provider evidence offline.
        d.close();d=create();d.open_record(record_path);wait(lambda:d.snapshot is not None)
        tabs=d.report_text.parentWidget().parentWidget();QTest.mouseClick(tabs.tabBar(),Qt.LeftButton,pos=tabs.tabBar().tabRect(1).center());app.processEvents()
        ref=next(e['id'] for e in d.snapshot['evidence'] if e['kind']=='tool_result' and e['payload']['action']['operation']=='ghidra_decompile')
        row=next(i for i in range(d.evidence_table.rowCount()) if d.evidence_table.item(i,1).text()==str(ref))
        item=d.evidence_table.item(row,1);d.evidence_table.scrollToItem(item);app.processEvents()
        QTest.mouseClick(d.evidence_table.viewport(),Qt.LeftButton,pos=d.evidence_table.visualItemRect(item).center());app.processEvents()
        assert 'task_binding' in d.evidence_text.toPlainText() and 'ghidra' in d.evidence_text.toPlainText()
        assert counts()==counter;d.grab().save(str(work/'completed-evidence.png'))
        assert loaded()==pin
        proof.update(status='passed',run_id=run,state_path=str(d.state_path),counts=counter,
            offline_evidence_ref=ref,model='gemma4-12b',model_config_unchanged=True,
            goal_verified=False,native_cleanup=lines(work/'cleanup.jsonl'))
        (work/'proof.json').write_text(json.dumps(proof,ensure_ascii=False,indent=2))
        print(json.dumps(dict(status='passed',run_id=run,counts=counter,platform=proof['platform'])),flush=True)
    finally:
        if d:
            if d.is_running:
                (work/'release').write_text('GUI supervisor cleanup')
                d.process.terminate();d.process.waitForFinished(10000)
                if d.is_running:d.process.kill();d.process.waitForFinished(5000)
            d.close()
        app.quit()


if __name__=='__main__':main()
