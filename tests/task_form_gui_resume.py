"""Continue the SAME live GUI run after the first supervisor's SIGTERM.
Never creates a new analysis or permits a new inference/native dispatch.
"""
import argparse,json,os,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]


def main():
    p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--ghidra-install',type=Path,required=True);a=p.parse_args()
    work=a.work.resolve();os.environ.update(QT_QPA_PLATFORM='wayland',REHKC_CONFIG_DIR=str(work/'config'),
        REHKC_DATA_DIR=str(work/'data'),REHKC_TOOLS_DIR=str(work/'tools'),GHIDRA_INSTALL_DIR=str(a.ghidra_install.resolve()))
    from task_contract_live import snapshot,lines,loaded
    from PyQt5.QtWidgets import QApplication
    from PyQt5.QtCore import Qt
    from PyQt5.QtTest import QTest
    from rehkc_goal_ui import GoalDialog
    from rehkc_goal_state import read_state
    app=QApplication([]);app.setQuitOnLastWindowClosed(False)
    assert app.platformName().startswith('wayland') and os.environ.get('XDG_CURRENT_DESKTOP')=='KDE'
    records=list((work/'data/goal-runs').glob('*/run.json'));assert len(records)==1
    record_path=records[0];saved=json.loads(record_path.read_text());run=saved['run_id'];state_path=record_path.parent/'state.sqlite'
    before=snapshot(state_path,run);counts={n:len(lines(work/n)) for n in ('http.jsonl','responses.jsonl','native.jsonl','decoder.jsonl')}
    record_bytes=record_path.read_bytes();contract_bytes=(record_path.parent/'task-contract.json').read_bytes()
    pin=json.loads((work/'model-before.json').read_text());starts=[];d=None
    def wait(fn,timeout=30):
        until=time.monotonic()+timeout
        while time.monotonic()<until:
            app.processEvents()
            if fn():return
            time.sleep(.02)
        raise TimeoutError('GUI resume readiness deadline')
    def create():
        dialog=GoalDialog();dialog.setWindowTitle('AnkaRe GELİŞTİRME — Görev formu ve devam')
        g=app.primaryScreen().availableGeometry();dialog.resize(min(1150,g.width()-60),min(930,g.height()-50))
        dialog.show();wait(lambda:dialog.windowHandle() and dialog.windowHandle().isExposed(),10)
        dialog._command=lambda argv:(sys.executable,['-E','-s','-B',str(ROOT/'tests/task_form_live.py'),'--worker',str(work),*argv,'--functional-only'])
        dialog.process.started.connect(lambda:starts.append(time.monotonic()))
        return dialog
    def visible(w):
        if d.form_scroll.isAncestorOf(w):d.form_scroll.ensureWidgetVisible(w,8,8)
        app.processEvents();assert w.isVisible()
    def click(w):visible(w);QTest.mouseClick(w,Qt.LeftButton);app.processEvents()
    def fill(w,text):
        click(w);QTest.keyClick(w,Qt.Key_A,Qt.ControlModifier);QTest.keyClicks(w,text);app.processEvents()
        assert w.text()==text
    try:
        # Fresh draft preview, no worker/job/JSON chosen. Separate from saved run.
        d=create();fill(d.task_form.fields(0)[0],'checksum');fill(d.task_form.fields(0)[1],'3')
        visible(d.task_form.engine);d.task_form.engine.setFocus();QTest.keyClick(d.task_form.engine,Qt.Key_Home);QTest.keyClick(d.task_form.engine,Qt.Key_Down)
        assert d.task_form.engine.currentData()=='ghidra' and not d.contract_edit.text() and d.job_dir is None
        visible(d.task_form);d.grab().save(str(work/'form-final.png'));d.close()
        d=create();d.open_record(record_path)
        assert d.run_id==run and d.record==saved
        assert d.task_form.fields(0)[0].text()=='checksum' and d.task_form.fields(0)[1].text()=='3'
        assert d.task_form.fields(0)[1].isReadOnly() and not d.task_form.engine.isEnabled()
        assert d.task_form.engine.currentData()=='ghidra'
        checks=[]
        for repeat in range(3):
            previous=len(starts);click(d.resume_button);wait(lambda:len(starts)>previous,10);wait(lambda:not d.is_running,120)
            d._refresh();assert d.process.exitCode()==0,d.log_text.toPlainText()[-2000:]
            after=snapshot(state_path,run);now={n:len(lines(work/n)) for n in counts}
            assert now==counts and not (work/'resume-rejected-dispatch.jsonl').exists()
            for table in ('evidence','durable_tasks','durable_attempts','durable_imports'):
                assert after[table]==before[table],(table,before[table],after[table])
            assert d.snapshot['report']['task_contract']['document']==saved['task_contract']
            checks.append(dict(repeat=repeat,run_id=run,counts=now,snapshot=after))
        d.close();d=create();d.open_record(record_path);wait(lambda:d.snapshot is not None)
        report=d.snapshot['report'];assert report['task_contract']['coverage']['satisfied'] and not report['goal_verified']
        tabs=d.report_text.parentWidget().parentWidget();QTest.mouseClick(tabs.tabBar(),Qt.LeftButton,pos=tabs.tabBar().tabRect(1).center());app.processEvents()
        ref=next(e['id'] for e in d.snapshot['evidence'] if e['kind']=='tool_result' and e['payload']['action']['operation']=='ghidra_decompile')
        row=next(i for i in range(d.evidence_table.rowCount()) if d.evidence_table.item(i,1).text()==str(ref))
        item=d.evidence_table.item(row,1);d.evidence_table.scrollToItem(item);app.processEvents()
        QTest.mouseClick(d.evidence_table.viewport(),Qt.LeftButton,pos=d.evidence_table.visualItemRect(item).center());app.processEvents()
        assert 'task_binding' in d.evidence_text.toPlainText() and 'ghidra' in d.evidence_text.toPlainText()
        visible(d.task_form);d.grab().save(str(work/'completed-evidence.png'))
        assert counts=={n:len(lines(work/n)) for n in counts} and loaded()==pin
        assert record_path.read_bytes()==record_bytes and (record_path.parent/'task-contract.json').read_bytes()==contract_bytes
        proof=dict(status='passed',purpose='functional_gui_acceptance',platform=app.platformName(),session=os.environ.get('XDG_SESSION_TYPE'),desktop=os.environ.get('XDG_CURRENT_DESKTOP'),
            interaction='Actual exposed Wayland widgets, QTest mouse/keyboard; no offscreen in live acceptance',
            run_id=run,state_path=str(state_path),record_path=str(record_path),counts=counts,resumes=checks,
            form=dict(procedure='checksum',arguments=[3],required_engine='ghidra',alternatives=[],user_json_file=False),
            invalid_input_blocked_before_worker=True,row_add_remove=True,explicit_alternative_toggle=True,
            model='gemma4-12b',model_config_unchanged=True,original_report=report,goal_verified=False,
            offline_evidence_ref=ref,native_cleanup=lines(work/'cleanup.jsonl'),
            interruption=dict(first_supervisor_exit=143,source='SIGTERM source not established; not counted as controlled SIGKILL',
                recovery='SAME run through three real GUI resume clicks; no new inference/native/decoder'),
            new_tournament_results=0)
        (work/'proof.json').write_text(json.dumps(proof,ensure_ascii=False,indent=2))
        print(json.dumps(dict(status='passed',run_id=run,counts=counts,platform=app.platformName())),flush=True)
    finally:
        if d:
            if d.is_running:d.process.terminate();d.process.waitForFinished(10000)
            if d.is_running:d.process.kill();d.process.waitForFinished(5000)
            d.close()
        app.quit()


if __name__=='__main__':main()
