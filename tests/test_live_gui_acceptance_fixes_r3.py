"""Role-policy shape validation against complete, otherwise valid documents."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import unittest

from PyQt5.QtCore import QTimer
from PyQt5.QtWidgets import QLabel, QPlainTextEdit, QPushButton

from rea_antigravity_accounts import expected_account_binding
from rea_antigravity_adapter import V5_BRIDGE, bridge_digest
from rea_api_provider_registry import ModelCapabilities
from rea_api_provider_runtime import build_api_provider_profile
from rea_model_capabilities import LEGACY, enrich_profile, local_snapshot
from rea_operations import fingerprint
from rea_role_policy import (
    ACTIVE_STATIC_ROLES, AUTHORITY, LEGACY_SCHEMA, ROLES, SCHEMA,
    evaluate_role_map_diagnostics, validate_policy, validate_role_map_preview,
)
import test_live_gui_acceptance_fixes_r2 as fixture


SHAPES = (['p'], 'p', None, True, 7, {'wrong': 'p'})
TOP_LEVEL = {
    (): (dict,),
    ('schema',): (str,),
    ('target_sha256',): (str,),
    ('roles',): (dict,),
    ('profiles',): (dict,),
    ('authority',): (dict,),
    ('authority', 'mode'): (str,),
    ('authority', 'full_intervention'): (bool,),
    ('transfer',): (dict,),
    **{('transfer', name): (bool,) for name in ('allow_goal', 'allow_task_scope', 'allow_excerpts')},
}
ROLE_ROW = {
    (): (dict,),
    ('profile',): (str,),
    ('mode',): (str,),
    ('locked',): (bool,),
    ('calls',): (int,),
    ('full_intervention',): (bool,),
    ('rule',): (str,),
}
PROFILE_PREFIX = ('profiles', 'p')
SNAPSHOT_PREFIX = PROFILE_PREFIX + ('capability_snapshot',)
PROVIDER_FIELDS = {
    'lmstudio': {
        ('base',): (str,),
        ('runtime',): (dict,),
        ('runtime', 'id'): (str,),
        ('runtime', 'config'): (dict,),
        ('runtime', 'config', 'context_length'): (int,),
    },
    'ollama': {('base',): (str,), ('digest',): (str, type(None))},
    'chatgpt': {
        ('base',): (type(None),),
        ('account',): (dict,),
        ('account', 'account_id'): (str,),
        ('account', 'client_id'): (str,),
        ('auth_directory',): (str,),
        ('proof',): (dict, type(None)),
        ('proof', 'state'): (str,),
        ('proof', 'run_id'): (str,),
        ('proof', 'evidence_id'): (int,),
    },
    'gemini': {('base',): (type(None),), ('api_key_env',): (str,)},
    'antigravity': {
        ('base',): (type(None),),
        ('bridge_path',): (str,),
        ('bridge_sha256',): (str,),
        ('expected_account',): (dict,),
        ('expected_account', 'account_sha256'): (str,),
        ('expected_account', 'label'): (str, type(None)),
        ('expected_account', 'kind'): (str, type(None)),
    },
    'api_provider': {
        ('base',): (str,),
        ('registry_dir',): (str,),
        ('registry_revision',): (int,),
        ('output_tokens',): (int,),
        ('strict_model_id_match',): (bool,),
        ('temperature',): (int, float, type(None)),
        ('temperature_supported',): (bool, type(None)),
        ('reasoning_mode',): (str, type(None)),
        ('reasoning_effort',): (str, type(None)),
        ('reasoning_allowed_efforts',): (list,),
        ('reasoning_allowed_efforts', 0): (str,),
        ('structured_output_mode',): (str,),
        ('pricing',): (dict,),
        ('pricing', 'pricing_provenance'): (str,),
        ('pricing', 'output_per_million_micros'): (int, type(None)),
        ('capability_provenance',): (dict,),
        ('capability_provenance', 'reasoning_provenance'): (str,),
        ('capability_provenance', 'availability_state'): (str,),
        ('display_metadata',): (dict,),
        ('display_metadata', 'model_display_name'): (str,),
        ('approved_binding',): (dict,),
        ('approved_binding', 'canonical_origin'): (str,),
        ('approved_binding', 'endpoint_paths'): (dict,),
        ('approved_binding', 'endpoint_paths', 'chat_completions_path'): (str,),
        ('approved_binding', 'network_policy'): (dict,),
    },
}


def make_policy(schema, roles, profile, *, fallback=None, backup=None):
    profiles = {'p': copy.deepcopy(profile)}
    if backup is not None:
        profiles['backup'] = copy.deepcopy(backup)
    if schema == LEGACY_SCHEMA:
        for entry in profiles.values():
            for key in ('capability_snapshot', 'capability_sha256', 'transport'):
                del entry[key]
    cloud = profile['provider'] not in ('lmstudio', 'ollama')
    doc = dict(
        schema=schema, target_sha256='a' * 64, authority=dict(AUTHORITY),
        transfer=dict(allow_goal=cloud, allow_task_scope=cloud, allow_excerpts=False),
        roles={role: dict(profile='p', mode='manual', locked=False, calls=1, rule='manual-pinned',
                          full_intervention=False, reasoning=copy.deepcopy(LEGACY) if schema == SCHEMA else None)
               for role in roles},
        profiles=profiles,
    )
    if fallback is not None:
        doc['fallback'] = fallback
    return doc


def local_profile():
    runtime = {'id': 'synthetic', 'config': {'context_length': 8192}}
    snapshot = local_snapshot('synthetic-key', runtime, {'name': 'fixture', 'bits_per_weight': 4.5},
                              16384, {'allowed_options': ['low', 'high'], 'default': 'low'})
    return dict(provider='lmstudio', base='http://127.0.0.1:1234', model='synthetic', context=8192,
                runtime=runtime, transport=snapshot['transport'], capability_snapshot=snapshot,
                capability_sha256=fingerprint(snapshot))


def provider_profiles(state):
    reg = state._make_registry()
    instance, _ = reg.create_provider_instance(display_name='Fixture provider', base_url='https://api.example.invalid/v1')
    account, _ = reg.create_account(instance_id=instance.instance_id, display_label='Fixture account',
                                    raw_secret=fixture.SYNTH_R2_KEY)
    entry, snapshot = reg.add_manual_model(
        instance_id=instance.instance_id, account_id=account.account_id,
        raw_model_id='fixture/bounded', enabled_for_roles=True,
        capabilities=ModelCapabilities(
            context_window_tokens=2048, context_window_provenance='user_declared',
            max_output_tokens=256, max_output_provenance='user_declared',
            structured_output_mode='json_schema_strict', structured_output_provenance='user_declared',
            reasoning_mode='openai_reasoning_effort', reasoning_provenance='user_declared',
            reasoning_allowed_efforts=('low', 'high'),
        ),
    )
    return {
        'lmstudio': local_profile(),
        'ollama': enrich_profile(dict(provider='ollama', base='http://127.0.0.1:11434',
                                      model='synthetic', context=8192, digest=None)),
        'chatgpt': enrich_profile(dict(
            provider='chatgpt', base=None, model='synthetic', context=16384,
            account={'account_id': 'synthetic-account', 'client_id': 'synthetic-client'},
            auth_directory='/fixture/auth',
            proof={'state': '/fixture/sqlite', 'run_id': 'synthetic-run', 'evidence_id': 1,
                   'receipt_id': 2, 'response_sha256': 'f' * 64},
        )),
        'gemini': enrich_profile(dict(provider='gemini', base=None, model='synthetic', context=65536,
                                      api_key_env='SYNTHETIC_API_KEY')),
        'antigravity': enrich_profile(dict(
            provider='antigravity', base=None, model='synthetic', context=32768,
            bridge_path=str(V5_BRIDGE.resolve()), bridge_sha256=bridge_digest(V5_BRIDGE),
            expected_account=expected_account_binding('fixture@example.invalid', label='Fixture', kind='normal'),
        )),
        'api_provider': build_api_provider_profile(
            snapshot, registry_dir=state.reg_dir, instance_id=instance.instance_id,
            account_id=account.account_id, raw_model_id=entry.raw_model_id, reasoning_effort='low',
        ),
    }


def mutation_fixtures(profiles):
    for schema in (SCHEMA, LEGACY_SCHEMA):
        version = schema.rsplit('/', 1)[-1]
        for active in (ACTIVE_STATIC_ROLES, ROLES):
            suffix = f'v{version}/{len(active)}'
            fallback = ({'auto_fallback': True, 'profiles': ['backup'], 'per_role': {'planner': ['backup']},
                         'allow_ollama_load': False}
                        if schema == SCHEMA else {'auto_fallback': True, 'profile': 'backup', 'allow_ollama_load': False})
            doc = make_policy(schema, active, profiles['lmstudio'], fallback=fallback, backup=profiles['ollama'])
            paths = dict(TOP_LEVEL)
            paths.update({('roles', active[-1]) + key: allowed for key, allowed in ROLE_ROW.items()})
            pref = ('roles', active[-1], 'reasoning')
            paths[pref] = (dict,) if schema == SCHEMA else (type(None),)
            if schema == SCHEMA:
                paths[pref + ('mode',)] = (str,)
                paths[pref + ('value',)] = (type(None),)
            paths.update({('fallback',): (dict,), ('fallback', 'auto_fallback'): (bool,),
                          ('fallback', 'allow_ollama_load'): (bool,)})
            if schema == SCHEMA:
                paths.update({('fallback', 'profiles'): (list,), ('fallback', 'profiles', 0): (str,),
                              ('fallback', 'per_role'): (dict,), ('fallback', 'per_role', 'planner'): (list,),
                              ('fallback', 'per_role', 'planner', 0): (str,)})
            else:
                # Null remains valid only with auto_fallback=False, tested in the valid fixtures.
                paths[('fallback', 'profile')] = (str,)
            yield suffix, doc, paths
        for provider, profile in profiles.items():
            doc = make_policy(schema, ACTIVE_STATIC_ROLES, profile)
            paths = {PROFILE_PREFIX + key: allowed for key, allowed in (
                {(): (dict,), ('provider',): (str,), ('model',): (str,), ('context',): (int,)}
                | PROVIDER_FIELDS[provider]
            ).items()}
            if schema == SCHEMA:
                paths.update({PROFILE_PREFIX + ('transport',): (str,), PROFILE_PREFIX + ('capability_sha256',): (str,),
                              SNAPSHOT_PREFIX: (dict,), SNAPSHOT_PREFIX + ('adapter',): (dict,),
                              SNAPSHOT_PREFIX + ('adapter', 'selectable_reasoning'): (list,),
                              SNAPSHOT_PREFIX + ('inference',): (dict,), SNAPSHOT_PREFIX + ('inference', 'state'): (str,),
                              SNAPSHOT_PREFIX + ('declared_reasoning',): (dict,),
                              SNAPSHOT_PREFIX + ('declared_reasoning', 'state'): (str,),
                              SNAPSHOT_PREFIX + ('declared_reasoning', 'allowed_options'): (list,)})
                if provider == 'lmstudio':
                    paths.update({SNAPSHOT_PREFIX + key: allowed for key, allowed in {
                        ('loaded_context',): (int,), ('max_context',): (int, type(None)),
                        ('instance_id',): (str,), ('quantization',): (dict, type(None)),
                        ('quantization', 'bits_per_weight'): (int, float),
                        ('declared_reasoning', 'allowed_options', 0): (str,),
                        ('declared_reasoning', 'default'): (str,),
                    }.items()})
            yield f'v{version}/{provider}', doc, paths


def changed(document, path, value):
    if not path:
        return copy.deepcopy(value)
    data = copy.deepcopy(document)
    parent = data
    for key in path[:-1]:
        parent = parent[key]
    parent[path[-1]] = copy.deepcopy(value)
    # Re-hash tampered snapshots to exercise their semantic parser beyond the hash precheck.
    if path[:len(SNAPSHOT_PREFIX)] == SNAPSHOT_PREFIX:
        profile = data['profiles']['p']
        profile['capability_sha256'] = fingerprint(profile['capability_snapshot'])
    return data


def show_path(path):
    return '$' + ''.join(f'[{key}]' if isinstance(key, int) else f'.{key}' for key in path)


def policy_cases(profiles):
    for name, document, paths in mutation_fixtures(profiles):
        yield name, None, None, document
        for path, allowed in paths.items():
            for value in SHAPES:
                if type(value) not in allowed:
                    yield name, path, value, changed(document, path, value)


class LiveGuiAcceptanceFixesR3Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.LiveGuiAcceptanceFixesR2Tests.setUpClass()
        cls.app = fixture.LiveGuiAcceptanceFixesR2Tests.app

    def setUp(self):
        state = fixture.LiveGuiAcceptanceFixesR2Tests()
        state.setUp()
        self.addCleanup(state.tearDown)
        self.state = state

    def test_complete_documents_reject_single_field_json_shape_mutations(self):
        for name, path, value, doc in policy_cases(provider_profiles(self.state)):
            with self.subTest(fixture=name, path=show_path(path or ()), value=value):
                if path is None:
                    self.assertEqual(validate_policy(doc), doc)
                    self.assertTrue(evaluate_role_map_diagnostics(doc)['ok'])
                    self.assertTrue(validate_role_map_preview(doc)[0])
                    continue
                with self.assertRaises(ValueError):
                    validate_policy(doc)
                diag = evaluate_role_map_diagnostics(doc)
                self.assertFalse(diag['ok'])
                self.assertTrue(diag['blocking_issues'])
                self.assertTrue(any(row['severity'] == 'error' for row in diag['findings']))
                self.assertEqual(validate_role_map_preview(doc), (False, diag['blocking_issues'], diag['role_summaries']))

    def test_preview_metadata_and_legacy_optional_bindings_remain_fail_closed(self):
        doc = make_policy(SCHEMA, ACTIVE_STATIC_ROLES, local_profile())
        for args in (
            {'catalog_metadata': []}, {'catalog_metadata': {'p': 'malformed'}},
            {'catalog_metadata': {'p': {'max_context': True}}},
            {'catalog_metadata': {'p': {'quantization': []}}},
            {'catalog_metadata': {'p': {'display_label': {}}}},
            {'catalog_metadata': {'p': {'running': 'yes'}}},
            {'lab_context': []}, {'lab_context': {'guest_os': 'linux'}},
            {'lab_context': {'guest_os': {'family': 7}}},
        ):
            with self.subTest(args=args):
                self.assertFalse(validate_role_map_preview(doc, **args)[0])
        unused = copy.deepcopy(local_profile())
        legacy = make_policy(LEGACY_SCHEMA, ROLES, local_profile(), backup=unused,
                             fallback={'auto_fallback': False, 'profile': None})
        self.assertEqual(validate_policy(legacy), legacy)
        self.assertTrue(validate_role_map_preview(legacy)[0])
        legacy['profiles']['backup'] = []
        self.assertFalse(validate_role_map_preview(legacy)[0])

    def test_qt_role_map_validates_rejects_and_saves_real_editor(self):
        root = self.state._make_dialog()
        panel = root.role_panel
        panel.set_document(make_policy(SCHEMA, ACTIVE_STATIC_ROLES, local_profile()))
        original = panel.document('a' * 64)
        valid = copy.deepcopy(original)
        valid['roles']['planner']['calls'] = 3
        observed = []
        errors = []
        shots = os.environ.get('REHKC_R3_QT_EVIDENCE')

        def exercise():
            modal = self.app.activeModalWidget()
            try:
                editor = modal.findChild(QPlainTextEdit)
                buttons = {button.text(): button for button in modal.findChildren(QPushButton)}
                invalid = dict(original, profiles=['p'])
                editor.setPlainText(json.dumps(invalid, indent=2))
                buttons['Yerel doğrula'].click()
                status = next(label for label in modal.findChildren(QLabel) if label.text().startswith('Doğrulama'))
                observed.append(status.text())
                buttons['Haritayı uygula'].click()
                observed.append(status.text())
                self.assertTrue(modal.isVisible())
                self.assertEqual(panel.document('a' * 64), original)
                if shots:
                    self.assertTrue(modal.grab().save(str(Path(shots) / 'role-map-invalid.png')))
                editor.setPlainText(json.dumps(valid, indent=2))
                buttons['Yerel doğrula'].click()
                observed.append(status.text())
                if shots:
                    self.assertTrue(modal.grab().save(str(Path(shots) / 'role-map-valid.png')))
                buttons['Haritayı uygula'].click()
            except BaseException as exc:
                errors.append(exc)
                if modal is not None:
                    modal.reject()

        QTimer.singleShot(0, exercise)
        panel.edit_role_map()
        if errors:
            raise errors[0]
        self.assertEqual(len(observed), 3)
        for message in observed[:2]:
            self.assertIn('Doğrulama BAŞARISIZ', message)
            self.assertIn('profiles', message)
        self.assertIn('Doğrulama BAŞARILI', observed[2])
        self.assertEqual(panel.document('a' * 64), valid)

        reopened = self.state._make_dialog()
        reopened.role_panel.set_document(panel.document('a' * 64))
        window = reopened.role_assignments_window
        window.show_and_focus(tab_index=0)
        self.app.processEvents()
        self.assertTrue(window.apply_changes())
        if shots:
            self.assertTrue(window.grab().save(str(Path(shots) / 'roles-reopened.png')))
        self.assertEqual(reopened.role_panel.document('a' * 64), valid)
        window.ok_button.click()
        self.assertFalse(window.isVisible())
