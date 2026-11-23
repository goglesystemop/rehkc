"""Offscreen PyQt5 acceptance tests for GoalDialog startup loaded-model default assignment.

All tests mock ``local_catalog`` metadata (zero real LM Studio network calls,
zero model loading/downloading, zero inference).
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

os.environ['QT_QPA_PLATFORM'] = 'offscreen'
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'app'), str(ROOT / 'tests')]

from PyQt5.QtWidgets import QApplication

from rea_model_capabilities import LEGACY, enrich_profile
from rea_operations import fingerprint
from rea_role_policy import ROLES, SCHEMA, validate_policy
from rehkc_goal_state import SCHEMA as UI_SCHEMA
from rehkc_goal_ui import GoalDialog
import rehkc_role_panel


def _lm_entry(model, base='http://127.0.0.1:1234', context=16384):
    profile = enrich_profile(dict(
        provider='lmstudio',
        base=base,
        model=model,
        context=context,
        runtime=dict(id=model, config=dict(context_length=context)),
    ))
    return dict(id=fingerprint(profile), label=f'{model} — yüklü; reasoning yalnız metadata', profile=profile)


def _ollama_entry(model='llama3.2:latest', base='http://127.0.0.1:11434'):
    profile = enrich_profile(dict(
        provider='ollama',
        base=base,
        model=model,
        context=16384,
        digest='sha256:fixture',
    ))
    return dict(id=fingerprint(profile), label=f'{model} — Ollama (bellekte hazır)', profile=profile, running=True)


def _cloud_entry(auth_dir, model='gpt-6-sol'):
    profile = enrich_profile(dict(
        provider='chatgpt',
        base=None,
        model=model,
        context=32768,
        account=dict(account_id='acct-fixture', plan_type='plus', plan_enabled=True),
        auth_directory=str(Path(auth_dir).resolve()),
        proof=None,
    ))
    return dict(id=fingerprint(profile), label=f'{model} — ChatGPT OAuth (hesap doğrulandı)', profile=profile)


def _drain_until(app, predicate, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        app.processEvents()
        if predicate():
            app.processEvents()
            return True
        time.sleep(0.01)
    app.processEvents()
    return bool(predicate())


def _wait_workers(app, timeout=3.0):
    _drain_until(app, lambda: not rehkc_role_panel._workers, timeout=timeout)


class GoalDialogStartupDefaultModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.env = patch.dict(os.environ, REHKC_DATA_DIR=str(self.root / 'data'))
        self.env.start()
        self.addCleanup(self.env.stop)
        self.addCleanup(lambda: _wait_workers(self.app))

    def _make_target_and_engine(self):
        target = self.root / 'fixture.elf'
        engine = self.root / 'engine'
        target.write_bytes(b'\x7fELFfixture-payload')
        engine.write_bytes(b'not-executed-engine')
        return target, engine

    def test_01_new_dialog_async_auto_discovers_single_loaded_model_and_enables_role_policy(self):
        """Blank new GoalDialog auto-discovers loaded LM Studio model asynchronously without clicking Refresh."""
        entry = _lm_entry('qwen3-14b-loaded')
        with patch('rehkc_role_panel.local_catalog', return_value=[entry]) as mock_cat:
            dlg = GoalDialog()
            self.addCleanup(dlg.close)
            # Non-blocking construction: no synchronous local_catalog call inside __init__.
            self.assertEqual(mock_cat.call_count, 0)
            self.assertTrue(_drain_until(self.app, lambda: dlg.role_panel.lmstudio_state() is not None))
            _wait_workers(self.app)

            mock_cat.assert_called_once_with('http://127.0.0.1:1234')
            self.assertEqual(dlg.model.text(), 'qwen3-14b-loaded')
            self.assertTrue(dlg.role_panel.enabled_box.isChecked())
            self.assertFalse(dlg.role_panel.auto_fallback.isChecked())
            for role in ROLES:
                row = dlg.role_panel.rows[role]
                self.assertEqual(row['mode'].currentData(), 'default')
                self.assertEqual(row['provider'].currentData(), 'lmstudio')
                self.assertEqual(row['model'].currentText(), 'qwen3-14b-loaded')
                self.assertEqual(row['model'].currentData(), entry['id'])
                self.assertFalse(row['pin'].isChecked())
                self.assertFalse(row['authority'].isChecked())
                self.assertFalse(row['thinking'].isEnabled())
            self.assertFalse(dlg.role_panel.goal_grant.isChecked())
            self.assertFalse(dlg.role_panel.scope_grant.isChecked())
            self.assertFalse(dlg.role_panel.excerpt_grant.isChecked())

            # Start immediately without ever clicking refresh or checking enabled_box!
            target, engine = self._make_target_and_engine()
            dlg.target_edit.setText(str(target))
            dlg.engine_edit.setText(str(engine))
            dlg.goal_edit.setText('Inspect fixture with auto-discovered default role policy')
            with patch.object(dlg.process, 'start') as proc_start, patch.object(dlg.timer, 'start'):
                dlg.start()
                proc_start.assert_called_once()
                argv = dlg.process.arguments()

            self.assertIsNotNone(dlg.job_dir, dlg.status_label.text())
            self.assertIn('role_policy', dlg.record)
            self.assertIn('role_policy_sha256', dlg.record)
            policy_path = dlg.job_dir / 'role-policy.json'
            self.assertTrue(policy_path.is_file())
            pinned = json.loads(policy_path.read_text(encoding='utf-8'))
            self.assertEqual(pinned, dlg.record['role_policy'])
            self.assertEqual(fingerprint(pinned), dlg.record['role_policy_sha256'])
            self.assertEqual(pinned['schema'], SCHEMA)
            self.assertFalse(pinned['authority']['full_intervention'])
            self.assertNotIn('fallback', pinned)
            for role in ROLES:
                self.assertEqual(pinned['roles'][role]['mode'], 'default')
                self.assertEqual(pinned['roles'][role]['profile'], entry['id'])
                self.assertFalse(pinned['roles'][role]['full_intervention'])
                self.assertEqual(pinned['roles'][role]['reasoning'], LEGACY)
            self.assertIn('--role-policy', argv)
            self.assertEqual(argv[argv.index('--role-policy') + 1], str(policy_path))

    def test_02_multiple_loaded_models_no_gemma_priority_and_manual_cross_provider_overrides_persist(self):
        """Multi-model catalog picks deterministic first loaded (not hardcoded gemma4-12b) and preserves manual/pinned overrides."""
        first = _lm_entry('alpha-first-loaded')
        second = _lm_entry('gemma4-12b')
        third = _lm_entry('zeta-third-loaded')
        with patch('rehkc_role_panel.local_catalog', return_value=[first, second, third]):
            dlg = GoalDialog()
            self.addCleanup(dlg.close)
            self.assertTrue(_drain_until(self.app, lambda: dlg.role_panel.lmstudio_state() is not None))
            _wait_workers(self.app)

            # No Gemma-specific priority: picks exact first entry in local_catalog order.
            self.assertEqual(dlg.model.text(), 'alpha-first-loaded')
            self.assertTrue(dlg.role_panel.enabled_box.isChecked())
            for role in ROLES:
                combo = dlg.role_panel.rows[role]['model']
                self.assertEqual(combo.count(), 3)
                self.assertEqual([combo.itemText(i) for i in range(3)],
                                 ['alpha-first-loaded', 'gemma4-12b', 'zeta-third-loaded'])
                self.assertEqual(combo.currentText(), 'alpha-first-loaded')

            # User manually assigns critic to local third + pin, and analyst-review to Ollama, analyst to ChatGPT.
            ollama = _ollama_entry('deepseek-r1:14b')
            cloud = _cloud_entry(self.root / 'auth', 'gpt-6-sol')
            dlg.role_panel.set_catalog([ollama, cloud])

            critic = dlg.role_panel.rows['critic']
            critic['mode'].setCurrentIndex(critic['mode'].findData('manual'))
            critic['model'].setCurrentIndex(critic['model'].findData(third['id']))
            critic['pin'].setChecked(True)

            review = dlg.role_panel.rows['analyst-review']
            review['mode'].setCurrentIndex(review['mode'].findData('manual'))
            review['provider'].setCurrentIndex(review['provider'].findData('ollama'))
            review['model'].setCurrentIndex(review['model'].findData(ollama['id']))

            analyst = dlg.role_panel.rows['analyst']
            analyst['mode'].setCurrentIndex(analyst['mode'].findData('manual'))
            analyst['provider'].setCurrentIndex(analyst['provider'].findData('chatgpt'))
            analyst['model'].setCurrentIndex(analyst['model'].findData(cloud['id']))
            analyst['pin'].setChecked(True)

        # Refresh LM Studio with reordered + extra model -> manual & pinned rows MUST NEVER be overridden!
        fourth = _lm_entry('omega-new-loaded')
        with patch('rehkc_role_panel.local_catalog', return_value=[second, first, third, fourth]):
            self.assertTrue(dlg.role_panel.refresh())
            self.assertTrue(_drain_until(self.app, lambda: 'omega-new-loaded' in (dlg.role_panel.lmstudio_state() or {}).get('models', ())))
            _wait_workers(self.app)

            # Form primary remains 'alpha-first-loaded' (still loaded); planner stays on default alpha-first-loaded.
            self.assertEqual(dlg.model.text(), 'alpha-first-loaded')
            self.assertEqual(dlg.role_panel.rows['planner']['model'].currentText(), 'alpha-first-loaded')
            # Manual & pinned local/Ollama/Cloud rows are untouched!
            self.assertEqual(critic['mode'].currentData(), 'manual')
            self.assertEqual(critic['model'].currentData(), third['id'])
            self.assertTrue(critic['pin'].isChecked())
            self.assertEqual(review['mode'].currentData(), 'manual')
            self.assertEqual(review['provider'].currentData(), 'ollama')
            self.assertEqual(review['model'].currentData(), ollama['id'])
            self.assertEqual(analyst['mode'].currentData(), 'manual')
            self.assertEqual(analyst['provider'].currentData(), 'chatgpt')
            self.assertEqual(analyst['model'].currentData(), cloud['id'])
            self.assertTrue(analyst['pin'].isChecked())

            # Thinking remains disabled when selectable_reasoning is empty (never invents capability).
            for role in ROLES:
                self.assertFalse(dlg.role_panel.rows[role]['thinking'].isEnabled())

    def test_03_configured_loaded_settings_model_is_preserved_over_first_catalog_entry(self):
        """If settings already specify a currently loaded model, preserve that exact model."""
        first = _lm_entry('model-alpha')
        second = _lm_entry('model-beta')
        settings = dict(provider='lmstudio', server_base='http://127.0.0.1:1234', model='model-beta')
        with patch('rehkc_role_panel.local_catalog', return_value=[first, second]):
            dlg = GoalDialog(settings=settings)
            self.addCleanup(dlg.close)
            self.assertTrue(_drain_until(self.app, lambda: dlg.role_panel.lmstudio_state() is not None))
            _wait_workers(self.app)

            self.assertEqual(dlg.model.text(), 'model-beta')
            self.assertTrue(dlg.role_panel.enabled_box.isChecked())
            for role in ROLES:
                self.assertEqual(dlg.role_panel.rows[role]['model'].currentText(), 'model-beta')

    def test_04_configured_unloaded_model_is_not_silently_replaced_and_blocks_stale_start(self):
        """If configured/saved model is NOT loaded, do not silently replace it; warn clearly and block stale start."""
        loaded = _lm_entry('currently-loaded-model')
        settings = dict(provider='lmstudio', server_base='http://127.0.0.1:1234', model='retired-unloaded-model')
        with patch('rehkc_role_panel.local_catalog', return_value=[loaded]):
            dlg = GoalDialog(settings=settings)
            self.addCleanup(dlg.close)
            self.assertTrue(_drain_until(self.app, lambda: dlg.role_panel.lmstudio_state() is not None))
            _wait_workers(self.app)

            self.assertEqual(dlg.model.text(), 'retired-unloaded-model')
            self.assertIn('retired-unloaded-model', dlg.role_panel.notice.text())
            self.assertIn('otomatik değiştirilmedi', dlg.role_panel.notice.text())
            # Default rows must not silently pick 'currently-loaded-model', yet catalog stays selectable for recovery.
            for role in ROLES:
                row = dlg.role_panel.rows[role]
                self.assertEqual(row['model'].count(), 1)
                self.assertIsNone(row['model'].currentData())

            target, engine = self._make_target_and_engine()
            dlg.target_edit.setText(str(target))
            dlg.engine_edit.setText(str(engine))
            dlg.goal_edit.setText('Attempt start with stale unloaded model')
            with patch.object(dlg, '_launch') as launch:
                dlg.start()
                launch.assert_not_called()
            self.assertIsNone(dlg.job_dir)
            self.assertIn('yüklü katalogda bulunamadı', dlg.status_label.text())

            # Operator explicitly recovers by choosing loaded model and applying default rule -> succeeds cleanly!
            dlg.model.setText('currently-loaded-model')
            dlg.role_panel.apply_default()
            dlg.role_panel.enabled_box.setChecked(True)
            with patch.object(dlg, '_launch') as launch:
                dlg.start()
                launch.assert_called_once()
            self.assertIsNotNone(dlg.job_dir)

    def test_05_user_edits_and_manual_pins_while_async_refresh_pending_are_never_overridden(self):
        """User edits form model or pins a role while async refresh is in flight -> refresh respects them."""
        started = threading.Event()
        release = threading.Event()
        first = _lm_entry('async-first')
        second = _lm_entry('async-second')

        def slow_catalog(base):
            started.set()
            release.wait(timeout=3.0)
            return [first, second]

        with patch('rehkc_role_panel.local_catalog', side_effect=slow_catalog):
            dlg = GoalDialog()
            self.addCleanup(dlg.close)
            # Trigger startup timer so CatalogueWorker starts and blocks on `release`.
            self.assertTrue(_drain_until(self.app, lambda: started.is_set()))
            # While pending: user edits form model to 'async-second' AND sets critic to manual+pinned Ollama.
            ollama = _ollama_entry('user-ollama')
            dlg.role_panel.set_catalog([ollama])
            critic = dlg.role_panel.rows['critic']
            critic['mode'].setCurrentIndex(critic['mode'].findData('manual'))
            critic['provider'].setCurrentIndex(critic['provider'].findData('ollama'))
            critic['model'].setCurrentIndex(critic['model'].findData(ollama['id']))
            critic['pin'].setChecked(True)
            dlg.model.setText('async-second')
            release.set()

            self.assertTrue(_drain_until(self.app, lambda: dlg.role_panel.lmstudio_state() is not None))
            _wait_workers(self.app)

            self.assertEqual(dlg.model.text(), 'async-second')
            self.assertEqual(dlg.role_panel.rows['planner']['model'].currentText(), 'async-second')
            self.assertEqual(critic['mode'].currentData(), 'manual')
            self.assertEqual(critic['provider'].currentData(), 'ollama')
            self.assertEqual(critic['model'].currentData(), ollama['id'])
            self.assertTrue(critic['pin'].isChecked())

    def test_06_explicit_user_disable_of_role_mode_is_honored_and_never_force_reenabled(self):
        """If user unchecks enabled_box, subsequent refreshes or editable new() must NOT force-re-enable it."""
        first = _lm_entry('loaded-one')
        with patch('rehkc_role_panel.local_catalog', return_value=[first]):
            dlg = GoalDialog()
            self.addCleanup(dlg.close)
            self.assertTrue(_drain_until(self.app, lambda: dlg.role_panel.lmstudio_state() is not None))
            _wait_workers(self.app)
            self.assertTrue(dlg.role_panel.enabled_box.isChecked())

            # User explicitly disables per-role mode.
            dlg.role_panel.enabled_box.setChecked(False)
            self.assertFalse(dlg.role_panel.enabled_box.isChecked())

            # Subsequent LM Studio refresh must honor user's explicit disable!
            self.assertIsNotNone(dlg.role_panel.worker)
            self.assertFalse(dlg.role_panel.worker.isRunning())
            self.assertTrue(dlg.role_panel.refresh())
            _wait_workers(self.app)
            self.assertFalse(dlg.role_panel.enabled_box.isChecked())

            # Following startup refresh with Ollama refresh must not hit deleted QThread errors.
            ol = _ollama_entry('post-startup-ollama')
            with patch('rehkc_role_panel.ollama_catalog', return_value=[ol]):
                dlg.role_panel.refresh_ollama()
                self.assertTrue(_drain_until(self.app, lambda: ol['id'] in dlg.role_panel.catalog))
                _wait_workers(self.app)
            self.assertFalse(dlg.role_panel.enabled_box.isChecked())

            # Calling new() while still on an editable form must NOT override user's disable or manual choices!
            dlg.new()
            _drain_until(self.app, lambda: not rehkc_role_panel._workers)
            self.assertFalse(dlg.role_panel.enabled_box.isChecked())

    def test_07_empty_and_offline_lmstudio_states_never_invent_models_and_allow_recovery(self):
        """Zero loaded models and API failures show clear UI notices, invent nothing, and allow manual/Ollama recovery."""
        # Case A: Reachable LM Studio with 0 loaded models
        with patch('rehkc_role_panel.local_catalog', return_value=[]):
            dlg = GoalDialog()
            self.addCleanup(dlg.close)
            self.assertTrue(_drain_until(self.app, lambda: dlg.role_panel.lmstudio_state() is not None))
            _wait_workers(self.app)

            self.assertEqual(dlg.model.text(), '')
            self.assertEqual(dlg.role_panel.lmstudio_state()['status'], 'empty')
            self.assertIn('yüklü model bulunamadı', dlg.role_panel.notice.text())
            self.assertFalse(dlg.role_panel.enabled_box.isChecked())

            target, engine = self._make_target_and_engine()
            dlg.target_edit.setText(str(target))
            dlg.engine_edit.setText(str(engine))
            dlg.goal_edit.setText('Try starting with empty LM Studio')
            with patch.object(dlg, '_launch') as launch:
                dlg.start()
                launch.assert_not_called()
            self.assertIsNone(dlg.job_dir)

            # Even if user types an arbitrary LM Studio model while LM Studio is confirmed empty -> blocked!
            dlg.model.setText('invented-model')
            with patch.object(dlg, '_launch') as launch:
                dlg.start()
                launch.assert_not_called()
            self.assertIsNone(dlg.job_dir)
            self.assertIn('yüklü model bulunamadı', dlg.status_label.text())

        # Case B: LM Studio API offline/error -> clear notice, no crash, Ollama manual recovery works!
        with patch('rehkc_role_panel.local_catalog', side_effect=OSError('Connection refused')):
            dlg2 = GoalDialog()
            self.addCleanup(dlg2.close)
            self.assertTrue(_drain_until(self.app, lambda: dlg2.role_panel.lmstudio_state() is not None))
            _wait_workers(self.app)

            self.assertEqual(dlg2.model.text(), '')
            self.assertEqual(dlg2.role_panel.lmstudio_state()['status'], 'error')
            self.assertIn('erişilemedi', dlg2.role_panel.notice.text())
            self.assertIn('Connection refused', dlg2.role_panel.notice.text())

            # Legitimate Ollama manual role selection works cleanly even when LM Studio is offline!
            ol = _ollama_entry('gemma4:12b')
            dlg2.role_panel.set_catalog([ol])
            for role in ROLES:
                row = dlg2.role_panel.rows[role]
                row['mode'].setCurrentIndex(row['mode'].findData('manual'))
                row['provider'].setCurrentIndex(row['provider'].findData('ollama'))
                row['model'].setCurrentIndex(row['model'].findData(ol['id']))
            dlg2.role_panel.enabled_box.setChecked(True)
            target, engine = self._make_target_and_engine()
            dlg2.target_edit.setText(str(target))
            dlg2.engine_edit.setText(str(engine))
            dlg2.goal_edit.setText('Recover via Ollama role policy while LM Studio is offline')
            with patch.object(dlg2, '_launch') as launch:
                dlg2.start()
                launch.assert_called_once()
            self.assertIsNotNone(dlg2.job_dir)
            self.assertEqual(dlg2.record['role_policy']['profiles'][ol['id']]['provider'], 'ollama')

    def test_08_non_lmstudio_and_invalid_base_never_auto_query_lmstudio(self):
        """Ollama startup and invalid non-loopback LM Studio base never trigger local_catalog."""
        with patch('rehkc_role_panel.local_catalog', side_effect=AssertionError('Must not query LM Studio')):
            dlg_ollama = GoalDialog(settings=dict(provider='ollama', server_base='http://127.0.0.1:11434', model=''))
            self.addCleanup(dlg_ollama.close)
            dlg_bad = GoalDialog(settings=dict(provider='lmstudio', server_base='http://example.invalid:1234', model=''))
            self.addCleanup(dlg_bad.close)
            for _ in range(5):
                self.app.processEvents()
                time.sleep(0.01)
            self.assertIsNone(dlg_ollama.role_panel.lmstudio_state())
            self.assertIsNone(dlg_bad.role_panel.lmstudio_state())

    def test_09_stale_async_response_race_is_discarded_on_base_and_provider_changes(self):
        """Slow response from an earlier base/request is completely ignored after base or provider changes."""
        old_started = threading.Event()
        old_release = threading.Event()
        old_entry = _lm_entry('stale-port-1234-model', base='http://127.0.0.1:1234')
        new_entry = _lm_entry('fresh-port-5678-model', base='http://127.0.0.1:5678')

        def gated_catalog(base):
            if base == 'http://127.0.0.1:1234':
                old_started.set()
                old_release.wait(timeout=3.0)
                return [old_entry]
            return [new_entry]

        with patch('rehkc_role_panel.local_catalog', side_effect=gated_catalog):
            dlg = GoalDialog()
            self.addCleanup(dlg.close)
            self.assertTrue(_drain_until(self.app, lambda: old_started.is_set()))
            # Switch base while 1234 worker is still running, then start fresh refresh on 5678!
            dlg.base.setText('http://127.0.0.1:5678')
            self.assertTrue(dlg.role_panel.refresh())
            self.assertTrue(_drain_until(self.app, lambda: dlg.model.text() == 'fresh-port-5678-model'))
            # Now release the stale 1234 worker -> must NOT overwrite 5678 state!
            old_release.set()
            _wait_workers(self.app)
            self.assertEqual(dlg.model.text(), 'fresh-port-5678-model')
            self.assertEqual(dlg.role_panel.rows['planner']['model'].currentText(), 'fresh-port-5678-model')
            self.assertNotIn(old_entry['id'], dlg.role_panel.catalog)

    def test_10_old_record_reopen_zero_socket_or_subprocess_and_new_after_record_restores_defaults(self):
        """Reopening saved run.json opens zero sockets/subprocesses; clicking new() after record restores startup defaults."""
        saved_entry = _lm_entry('saved-run-model')
        fresh_entry = _lm_entry('new-session-loaded-model')
        target, engine = self._make_target_and_engine()
        sha = hashlib.sha256(target.read_bytes()).hexdigest()

        # Build a valid saved run record cleanly via GoalDialog
        with patch('rehkc_role_panel.local_catalog', return_value=[saved_entry]):
            creator = GoalDialog()
            self.addCleanup(creator.close)
            self.assertTrue(_drain_until(self.app, lambda: creator.model.text() == 'saved-run-model'))
            _wait_workers(self.app)
            creator.target_edit.setText(str(target))
            creator.engine_edit.setText(str(engine))
            creator.goal_edit.setText('Saved pinned run')
            with patch.object(creator, '_launch'):
                creator.start()
            record_path = creator.job_dir / 'run.json'
            expected_record = copy.deepcopy(creator.record)
            expected_policy = validate_policy(expected_record['role_policy'], sha)

        # Reopen in a brand-new GoalDialog under strict socket/subprocess audit hook + forbidden local_catalog!
        blocked = []
        guard = {'on': False}

        def audit_hook(event, args):
            if guard['on'] and event in ('socket.connect', 'subprocess.Popen'):
                blocked.append((event, args))
                raise RuntimeError(f'Forbidden {event} during offline reopen')

        sys.addaudithook(audit_hook)
        with patch('rehkc_role_panel.local_catalog', side_effect=AssertionError('Must not call local_catalog on reopen')):
            viewer = GoalDialog()
            self.addCleanup(viewer.close)
            guard['on'] = True
            try:
                viewer.open_record(record_path)
                for _ in range(5):
                    self.app.processEvents()
                    time.sleep(0.01)
                self.assertEqual(viewer.record, expected_record, viewer.status_label.text())
                self.assertTrue(viewer.role_panel.locked)
                self.assertEqual(viewer.role_panel.document(sha), expected_policy)
            finally:
                guard['on'] = False
        self.assertEqual(blocked, [])

        # Now click new() to leave the saved record -> restores new-task defaults & auto-discovers fresh loaded model!
        with patch('rehkc_role_panel.local_catalog', return_value=[fresh_entry]):
            viewer.new()
            self.assertTrue(_drain_until(self.app, lambda: viewer.model.text() == 'new-session-loaded-model'))
            _wait_workers(self.app)
            self.assertFalse(viewer.role_panel.locked)
            self.assertTrue(viewer.role_panel.enabled_box.isChecked())
            for role in ROLES:
                self.assertEqual(viewer.role_panel.rows[role]['model'].currentText(), 'new-session-loaded-model')
                self.assertFalse(viewer.role_panel.rows[role]['pin'].isChecked())
                self.assertFalse(viewer.role_panel.rows[role]['authority'].isChecked())


if __name__ == '__main__':
    unittest.main()
