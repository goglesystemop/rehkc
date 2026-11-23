"""Opt-in main-window KDE acceptance; four fixed functional cases, one Gemma.

Raw responses/results are never rewritten. Partial cases stay partial. No
model ranking, VM, installed desktop or existing evidence is modified.
"""
import argparse,json,os,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]

if '--worker' in sys.argv:
    from task_contract_live import child
    child(Path(sys.argv[2]),False,sys.argv[3:]);raise SystemExit()


def main():
    import subprocess,shutil,hashlib
    from unittest.mock import patch
    from task_contract_live import loaded,lines,snapshot
    from test_claim_validation import SOURCE
    from rea_claim_machine import elf_function
    p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--engine',type=Path,required=True)
    p.add_argument('--ghidra-install',type=Path,required=True);p.add_argument('--old-record',type=Path,required=True)
    p.add_argument('--continue-work',action='store_true')
    p.add_argument('--proof-name')
    a=p.parse_args();work=a.work.resolve();work.mkdir(parents=True,mode=0o700,exist_ok=a.continue_work)
    os.environ.update(QT_QPA_PLATFORM='wayland',REHKC_CONFIG_DIR=str(work/'config'),REHKC_DATA_DIR=str(work/'data'),
        REHKC_TOOLS_DIR=str(work/'tools'),XDG_CACHE_HOME=str(work/'cache'),GHIDRA_INSTALL_DIR=str(a.ghidra_install.resolve()),REA_BIN_PATH=str(a.engine.resolve()))
    for k in ('QT_PLUGIN_PATH','QT_QPA_PLATFORM_PLUGIN_PATH'):os.environ.pop(k,None)
    config=work/'config';config.mkdir(mode=0o700,exist_ok=a.continue_work)
    (config/'gui_settings.json').write_text(json.dumps(dict(provider='lmstudio',model='gemma4-12b',server_base='http://127.0.0.1:1234',api_key='',rea_bin=str(a.engine.resolve()))))
    try:pin=loaded()
    except (OSError,RuntimeError) as exc:
        (work/'proof.json').write_text(json.dumps(dict(status='blocked',reason=str(exc),model_load_attempted=False)));return
    if not a.continue_work:
        (work/'known.c').write_text(SOURCE)
        subprocess.run(['cc','-O0','-no-pie','-o',str(work/'known.elf'),str(work/'known.c')],check=True,capture_output=True)
    else:assert (work/'known.c').read_text()==SOURCE
    target=work/'known.elf';raw=target.read_bytes();target_sha=hashlib.sha256(raw).hexdigest()
    address=hex(elf_function(raw,'checksum')['address'])
    (work/'address-manifest.json').write_text(json.dumps(dict(target_sha256=target_sha,procedure='checksum',entry=address,method='ELF symbol-table mapping; test setup, not a model guess'),indent=2))
    cases=[dict(id='multi_ghidra',pairs=[('transform',4),('classify',2)],engine='ghidra',alternatives=[],
        goal='Use Ghidra decompilation for both required functions. Answer both requested function/input pairs with typed claims and direct observations. Choose missing observations and avoid repeated proofs. No target execution.'),
      dict(id='loop_hex',pairs=[(address,3)],engine='ghidra',alternatives=[],
        goal='Decompile the exact requested hexadecimal entry with Ghidra. Evaluate its loop for the requested input. Use the exact entry identifier in typed claims, not a symbol alias. Cite observations. No execution.'),
      dict(id='free_branch',pairs=[('classify',8)],engine='',alternatives=[],
        goal='No engine is mandatory. Prefer radare_decompile for a bounded static interpretation of the requested branch case. Produce a typed function_return claim from observations, keep limitations. No execution.'),
      dict(id='explicit_alternative',pairs=[('transform',4)],engine='ghidra',alternatives=['radare2'],
        goal='Use the explicitly authorized radare_decompile alternative for the requested function. This alternative is permitted by the task contract; do not report it as Ghidra. Produce a typed claim and cite evidence. No execution.')]
    from PyQt5.QtWidgets import QApplication,QFileDialog,QDialogButtonBox,QLineEdit
    from PyQt5.QtCore import Qt,QTimer
    from PyQt5.QtTest import QTest
    from rea_gui import ReaMainWindow
    QApplication.setAttribute(Qt.AA_DontUseNativeDialogs,True)
    app=QApplication([]);app.setQuitOnLastWindowClosed(False);app.setDesktopFileName('ankare-development-acceptance')
    assert app.platformName().startswith('wayland') and os.environ.get('XDG_CURRENT_DESKTOP')=='KDE'
    proof=dict(status='running',purpose='functional_acceptance_not_benchmark',platform=app.platformName(),desktop=os.environ.get('XDG_CURRENT_DESKTOP'),
        target_sha256=target_sha,source_sha256=hashlib.sha256(SOURCE.encode()).hexdigest(),model='gemma4-12b',cases=[],
        supervisor=dict(pid=os.getpid(),ppid=os.getppid(),pgid=os.getpgid(0),sid=os.getsid(0)),interaction='Actual main window/menu/Wayland widgets with QTest')
    w=d=None;active=None;started=[]
    proof_name=a.proof_name or ('continuation-proof.json' if a.continue_work else 'proof.json')
    def save():(work/proof_name).write_text(json.dumps(proof,ensure_ascii=False,indent=2))
    def event(name,**data):
        with (work/'events.jsonl').open('a') as f:f.write(json.dumps(dict(time=time.time(),event=name,**data),ensure_ascii=False)+'\n')
    def wait(fn,timeout=30):
        until=time.monotonic()+timeout
        while time.monotonic()<until:
            app.processEvents()
            if fn():return
            time.sleep(.03)
        raise TimeoutError('GUI readiness: '+(d.status_label.text() if d else 'main'))
    def click(widget):
        if d and hasattr(d,'form_scroll') and d.form_scroll.isAncestorOf(widget):d.form_scroll.ensureWidgetVisible(widget,6,6)
        app.processEvents();assert widget.isVisible()
        QTest.mouseClick(widget,Qt.LeftButton);app.processEvents()
    def fill(widget,value):
        click(widget);QTest.keyClick(widget,Qt.Key_A,Qt.ControlModifier);QTest.keyClicks(widget,str(value));assert widget.text()==str(value)
    def menu():
        nonlocal d
        bar=w.menuBar();m=next(x for x in bar.actions() if x.text()=='Otonom analiz');popup=m.menu()
        action=next(x for x in popup.actions() if x.objectName()=='goal_analysis')
        if w.goal_dialog is None:
            QTest.mouseClick(bar,Qt.LeftButton,pos=bar.actionGeometry(m).center());app.processEvents()
            if not popup.isVisible():popup.popup(bar.mapToGlobal(bar.actionGeometry(m).bottomLeft()))
            wait(popup.isVisible,3);QTest.mouseClick(popup,Qt.LeftButton,pos=popup.actionGeometry(action).center())
        else:
            # Reopen through the SAME production QAction. Repeated forced popup
            # activation under Wayland is a test automation race, not required
            # for exercising record reload/resume in the real dialog.
            action.trigger();event('reopen_via_production_qaction')
        wait(lambda:w.goal_dialog is not None)
        d=w.goal_dialog;wait(lambda:d.windowHandle() and d.windowHandle().isExposed(),10)
        d.process.started.connect(lambda:started.append(time.monotonic()))
        return d
    def target_picker():
        accepted=[];errors=[]
        def accept():
            dialog=app.activeModalWidget()
            if not isinstance(dialog,QFileDialog) or not dialog.windowHandle() or not dialog.windowHandle().isExposed():
                QTimer.singleShot(50,accept);return
            dialog.setDirectory(str(target.parent));dialog.selectFile(str(target));app.processEvents()
            def finish():
                try:
                    dialog.findChild(QLineEdit,'fileNameEdit').setText(str(target))
                    buttons=dialog.findChild(QDialogButtonBox);button=next(b for b in buttons.buttons() if buttons.buttonRole(b)==QDialogButtonBox.AcceptRole)
                    QTest.mouseClick(button,Qt.LeftButton);accepted.append(True)
                except Exception as exc:errors.append(str(exc));dialog.reject()
            QTimer.singleShot(100,finish)
        def deadline():
            dialog=app.activeModalWidget()
            if isinstance(dialog,QFileDialog):errors.append('File dialog exposure/acceptance deadline');dialog.reject()
        deadline_timer=QTimer();deadline_timer.setSingleShot(True);deadline_timer.timeout.connect(deadline);deadline_timer.start(10000)
        QTimer.singleShot(100,accept);click(d.browse_target);deadline_timer.stop();assert accepted and not errors,errors
    def count(case):return {n:len(lines(case/n)) for n in ('http.jsonl','responses.jsonl','native.jsonl','decoder.jsonl')}
    def quiet_command(case):
        return lambda argv:(sys.executable,['-E','-s','-B',str(Path(__file__).resolve()),'--worker',str(case),*argv,'--functional-only'])
    def configure(case,folder):
        click(d.new_button);d.setWindowTitle('AnkaRe GELİŞTİRME — '+case['id'])
        if case['id']=='multi_ghidra':target_picker()
        else:fill(d.target_edit,target)
        fill(d.engine_edit,a.engine.resolve());fill(d.goal_edit,case['goal']);fill(d.model,'gemma4-12b')
        for i,(procedure,arg) in enumerate(case['pairs']):
            if i:click(d.task_form.add_button)
            fill(d.task_form.fields(i)[0],procedure);fill(d.task_form.fields(i)[1],arg)
        combo=d.task_form.engine;d.form_scroll.ensureWidgetVisible(combo);combo.setFocus();QTest.keyClick(combo,Qt.Key_Home)
        for _ in range(combo.findData(case['engine'])):QTest.keyClick(combo,Qt.Key_Down)
        for alt in case['alternatives']:click(d.task_form.alternatives[alt])
        assert combo.currentData()==case['engine'] and not d.contract_edit.text()
        d._command=quiet_command(folder)
        d.grab().save(str(folder/'fields.png'))
    def resume_checks(folder,repeat=2):
        before=snapshot(d.state_path,d.run_id);counter=count(folder);checks=[]
        for i in range(repeat):
            n=len(started);click(d.resume_button);wait(lambda:len(started)>n,10);wait(lambda:not d.is_running,120)
            d._refresh();assert d.process.exitCode()==0,d.log_text.toPlainText()[-1500:]
            after=snapshot(d.state_path,d.run_id)
            assert count(folder)==counter and not (folder/'resume-rejected-dispatch.jsonl').exists()
            for table in ('evidence','durable_tasks','durable_attempts','durable_imports'):assert after[table]==before[table],table
            checks.append(dict(repeat=i,counts=counter,snapshot=after))
        return checks
    heartbeat=QTimer();heartbeat.setInterval(500)
    def tick():
        if active and d and d.job_dir:
            state=dict(case=active.name,record=str(d.job_dir/'run.json'),run_id=d.run_id,pid=d.process.processId(),counts=count(active),time=time.time())
            (work/'active-case.json').write_text(json.dumps(state))
    heartbeat.timeout.connect(tick)
    try:
        with (patch.object(ReaMainWindow,'_refresh_models'),patch.object(ReaMainWindow,'_refresh_command_catalog'),patch.object(ReaMainWindow,'_poll_model_memory')):
            w=ReaMainWindow();w.setWindowTitle('AnkaRe GELİŞTİRME — Gerçek görev kabulü');w.show()
            wait(lambda:w.windowHandle() and w.windowHandle().isExposed(),10)
            w.grab().save(str(work/'main-window.png'));proof['main_exposed']=True;menu();proof['menu_opened']=True;save();heartbeat.start()
            for case in cases:
                folder=work/case['id'];folder.mkdir(mode=0o700,exist_ok=a.continue_work)
                active=folder;saved_record=None
                if a.continue_work and (folder/'record-path.json').exists():saved_record=Path(json.loads((folder/'record-path.json').read_text())['record'])
                elif a.continue_work and (folder/'result.json').exists():saved_record=Path(json.loads((folder/'result.json').read_text())['record_path'])
                elif a.continue_work and (work/'active-case.json').exists():
                    previous=json.loads((work/'active-case.json').read_text())
                    if previous['case']==case['id']:saved_record=Path(previous['record'])
                if a.continue_work and not saved_record and ((folder/'responses.jsonl').exists() or (folder/'native.jsonl').exists()):
                    raise RuntimeError('Existing case has dispatch logs but no identified record; refusing a fresh analysis')
                if saved_record:
                    from rehkc_goal_state import read_state
                    old_state=read_state(saved_record.with_name('state.sqlite'))
                    assert old_state and old_state['state']=='completed','Do not blindly resume an unfinished native run'
                    click(d.new_button);d.open_record(saved_record);d._command=quiet_command(folder)
                    event('existing_completed_case',case=case['id'],run_id=d.run_id)
                else:
                    (folder/'model-before.json').write_text(json.dumps(pin));configure(case,folder);event('case_start',case=case)
                    start_count=len(started);click(d.start_button);wait(lambda:len(started)>start_count,10)
                    (folder/'record-path.json').write_text(json.dumps(dict(record=str(d.job_dir/'run.json'))))
                    wait(lambda:not d.is_running,1100)
                d._refresh();assert d.process.exitCode()==0,d.log_text.toPlainText()[-2500:]
                wait(lambda:d.snapshot is not None and d.snapshot.get('report') is not None,10)
                report=d.snapshot['report'];record=d.job_dir/'run.json';run=d.run_id
                summary=dict(case=case,run_id=run,record_path=str(record),state_path=str(d.state_path),report=report,
                    counts=count(folder),queue_state=d.snapshot['state'],requirements_met=report.get('task_contract',{}).get('coverage',{}).get('satisfied',False),
                    global_status=report['status'],goal_verified=report['goal_verified'])
                assert all(c['confirmed'] for c in lines(folder/'cleanup.jsonl'))
                assert all(d.task_form.fields(i)[1].isReadOnly() for i in range(len(case['pairs']))) and not d.task_form.engine.isEnabled()
                assert not report['goal_verified']
                d.grab().save(str(folder/'completed.png'))
                summary['resumes']=resume_checks(folder)
                original=report['task_contract'];d.close();menu();d.open_record(record);wait(lambda:d.snapshot is not None)
                assert d.snapshot['report']['task_contract']==original
                for i,(proc,arg) in enumerate(case['pairs']):assert d.task_form.fields(i)[0].text()==proc and d.task_form.fields(i)[1].text()==str(arg)
                before=count(folder);tabs=d.report_text.parentWidget().parentWidget()
                QTest.mouseClick(tabs.tabBar(),Qt.LeftButton,pos=tabs.tabBar().tabRect(1).center());app.processEvents()
                tool=next((e for e in d.snapshot['evidence'] if e['kind']=='tool_result'),None)
                if tool:
                    row=next(i for i in range(d.evidence_table.rowCount()) if d.evidence_table.item(i,1).text()==str(tool['id']))
                    item=d.evidence_table.item(row,1);d.evidence_table.scrollToItem(item);app.processEvents()
                    QTest.mouseClick(d.evidence_table.viewport(),Qt.LeftButton,pos=d.evidence_table.visualItemRect(item).center());app.processEvents()
                    assert 'payload' in d.evidence_text.toPlainText()
                assert count(folder)==before
                d.grab().save(str(folder/'offline.png'))
                (folder/'result.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2));proof['cases'].append(summary);save();event('case_done',case=case['id'],run_id=run,requirements_met=summary['requirements_met'])
            # Old records are copied; originals are never opened for execution.
            original=a.old_record.resolve();original_bytes=original.read_bytes();copy=work/'legacy-copy'
            if not copy.exists():shutil.copytree(original.parent,copy)
            active=work/'legacy';active.mkdir(mode=0o700,exist_ok=a.continue_work);(active/'model-before.json').write_text(json.dumps(pin))
            click(d.new_button);d.open_record(copy/'run.json');wait(lambda:d.snapshot is not None);d._command=quiet_command(active)
            legacy=dict(run_id=d.run_id,record_original=str(original),record_copy=str(copy/'run.json'),original_sha256=hashlib.sha256(original_bytes).hexdigest())
            legacy['resumes']=resume_checks(active);assert not any(count(active).values());assert original.read_bytes()==original_bytes
            d.grab().save(str(active/'legacy-open.png'));proof['legacy']=legacy
            assert loaded()==pin;proof['model_config_unchanged']=True
            proof['status']='completed';proof['finite_passed']=sum(c['requirements_met'] for c in proof['cases']);proof['finite_partial']=sum(not c['requirements_met'] for c in proof['cases']);save()
            print(json.dumps(dict(status='completed',finite_passed=proof['finite_passed'],finite_partial=proof['finite_partial'])),flush=True)
    except BaseException as exc:
        proof.update(status='driver_failed',error_type=type(exc).__name__,error=str(exc));save();raise
    finally:
        heartbeat.stop()
        if d and d.is_running:
            d.process.terminate();d.process.waitForFinished(10000)
            if d.is_running:d.process.kill();d.process.waitForFinished(5000)
        if d:d.close()
        if w:w.close()
        app.quit()


if __name__=='__main__':main()
