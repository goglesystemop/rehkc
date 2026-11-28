"""Goal-oriented static agents in the existing desktop and durable CLI."""
import copy
import json
from pathlib import Path
import re
import sqlite3
import sys
import time
import uuid
from PyQt5.QtWidgets import (
    QApplication, QComboBox, QDialog, QDialogButtonBox, QFormLayout, QFrame, QGridLayout, QLineEdit, QLabel, QFileDialog,
    QMenuBar, QSplitter, QTableWidget, QTableWidgetItem, QPushButton, QPlainTextEdit, QHBoxLayout, QGroupBox,
    QVBoxLayout, QWidget, QScrollArea, QSpinBox, QHeaderView, QCheckBox,
)
from PyQt5.QtCore import Qt, QProcess, QTimer
from rehkc_reference_ui import ReferenceDialog, STATES
from rehkc_workspace_windows import (
    AnalysisSettingsWindow,
    ElidedLabel,
    ProviderAccountsWindow,
    RoleAssignmentsWindow,
    WORKSPACE_QSS,
    WorkspaceGeometryStore,
    WorkspaceWarningsDialog,
)
from rehkc_goal_state import (
    read_state, read_events, summarize_role_monitor, summarize_native_dispatch_budget,
    summarize_evidence_drilldown, format_evidence_drilldown_text, summarize_engineer_activity,
    build_prerun_readiness_summary, build_blocked_guidance, ACTIVE_MONITOR_ROLES, SCHEMA,
)
from rehkc_paths import data_dir
from rea_agent_tools import OPERATIONS as LOCAL_STATIC_OPERATIONS
from rea_codex_intervention import (
    probe_codex_gateway_status,
    default_codex_intervention_policy,
    validate_codex_intervention_policy,
)
from rea_engineer_gateway import (
    ALL_ENGINEER_MODES,
    DEFERRED_FULL_MODE_TICKET,
    ENGINEER_MODES,
    ENGINEER_PRIVILEGED_OPERATIONS,
    LOCAL_SAFE_OPERATIONS as ENGINEER_LOCAL_SAFE_OPS,
    MAX_ACTIONS_DEFAULT as ENGINEER_MAX_ACTIONS_DEFAULT,
    MAX_ACTIONS_MAX as ENGINEER_MAX_ACTIONS_MAX,
    MAX_INVOCATIONS_DEFAULT as ENGINEER_MAX_INVOCATIONS_DEFAULT,
    MAX_INVOCATIONS_MAX as ENGINEER_MAX_INVOCATIONS_MAX,
    MAX_INVOCATIONS_MIN as ENGINEER_MAX_INVOCATIONS_MIN,
    MODE_BOUNDED_ACTION as ENGINEER_MODE_BOUNDED,
    MODE_FULL_AUTHORIZED as ENGINEER_MODE_FULL,
    MODE_OFF as ENGINEER_MODE_OFF,
    MODE_REVIEW_ONLY as ENGINEER_MODE_REVIEW,
    MODE_SCOPED_CODE_EDIT as ENGINEER_MODE_SCOPED_EDIT,
    default_engineer_policy,
    execute_engineer_action,
    invoke_engineer,
    probe_engineer_providers,
    reassign_engineer_model,
    record_engineer_action_decision,
    record_engineer_patch_decision,
    validate_engineer_policy,
)
from rea_engineer_code_edit import (
    ANKARE_DEV_REPO_ROOT,
    PROJECT_KIND_ANKARE_DEV,
    PROJECT_KIND_EXTERNAL,
    build_source_edit_config,
    stage_isolated_scratch,
)
from rea_lab_platform import get_platform
from rea_lab_registry import load_json
from rea_model_adapter import LocalModelAdapter
from rea_decision_routing import decision_policy
from rea_operations import fingerprint
from rea_role_policy import (
    NATIVE_DISPATCH_MIN,
    NATIVE_DISPATCH_MAX,
    NATIVE_DISPATCH_DEFAULT,
    format_antigravity_catalog_counts,
    validate_native_dispatch_limit,
)
from rea_task_contract import ContractViolation
from rea_task_store import cancel_run, request_safe_pause
from rehkc_task_form import TaskRequirementsForm
from rehkc_lab_ui import LabDialog
from rehkc_privilege_panel import PrivilegeGrantsPanel
from rea_privilege_runtime import RunPrivilegeBridge, read_authoritative_run_context

TOOL_PERMISSION_TIPS = {
    'headers': 'Salt-okunur başlık önyüklemesi (PE/ELF · native bütçeden düşmez).',
    'strings': 'Salt-okunur metin önyüklemesi (native bütçeden düşmez).',
    'functions': 'radare2/rabin2 sembol ve fonksiyon listesi (salt-okunur · 1 native bütçe).',
    'radare_disassemble': 'radare2 sınırlı assembly çözümü (salt-okunur · 1 native bütçe).',
    'radare_decompile': 'radare2 yaklaşık pdc çıktısı (salt-okunur · 1 native bütçe).',
    'ghidra_decompile': 'Ghidra statik decompiler (salt-okunur · 1 native bütçe).',
    'retdec_decompile': 'RetDec statik decompiler (salt-okunur · 1 native bütçe).',
}


DEFAULT_LOCAL_PROVIDER_BASES = {
    'lmstudio': 'http://127.0.0.1:1234',
    'ollama': 'http://127.0.0.1:11434',
}


def resolve_autonomous_local_provider_state(settings=None):
    """Safely derive per-provider local autonomous state without polluting it from Electra chat cloud settings.

    DIAG-1D-01 root fix:
    - Separates main-window Electra AI Copilot chat settings (e.g. provider='chatgpt',
      server_base='https://api.openai.com', model='gpt-6.2-sol') from autonomous local provider state.
    - Preserves valid user LM Studio / Ollama custom local loopback origins (e.g. http://127.0.0.1:1235).
    - Sanitizes mixed/invalid cloud-in-local endpoints strictly back to the safe local default origin
      with an empty/unverified model string (never guesses models or weakens LocalModelAdapter validation).
    - Strictly pure: never mutates the caller's `settings` dictionary or disk config.
    """
    raw = settings if isinstance(settings, dict) else {}
    top_provider = str(raw.get('provider') or '').strip().lower()
    explicit_auto = str(raw.get('autonomous_local_provider') or '').strip().lower()
    if explicit_auto in DEFAULT_LOCAL_PROVIDER_BASES:
        active_provider = explicit_auto
    elif top_provider in DEFAULT_LOCAL_PROVIDER_BASES:
        active_provider = top_provider
    else:
        active_provider = 'lmstudio'

    auto_map = raw.get('autonomous_local_providers') if isinstance(raw.get('autonomous_local_providers'), dict) else {}
    prov_map = raw.get('providers') if isinstance(raw.get('providers'), dict) else {}

    per_provider = {}
    migration_notes = []
    sanitized_providers = []
    if top_provider and top_provider not in DEFAULT_LOCAL_PROVIDER_BASES:
        migration_notes.append(
            f"Ana sohbet sağlayıcısı ({top_provider}) otonom analiz yerel sağlayıcısından ayrıştırıldı; "
            f"yerel varsayılan '{active_provider}' seçildi."
        )

    for prov, default_base in DEFAULT_LOCAL_PROVIDER_BASES.items():
        cand_base = None
        cand_model = None

        # Priority 1: explicit autonomous per-provider block
        sub_auto = auto_map.get(prov)
        if isinstance(sub_auto, dict):
            if isinstance(sub_auto.get('server_base'), str) and sub_auto['server_base'].strip():
                cand_base = sub_auto['server_base'].strip()
            if isinstance(sub_auto.get('model'), str):
                cand_model = sub_auto['model'].strip()

        # Priority 2: per-provider block under settings['providers'][prov]
        if cand_base is None:
            sub_prov = prov_map.get(prov)
            if isinstance(sub_prov, dict):
                if isinstance(sub_prov.get('server_base'), str) and sub_prov['server_base'].strip():
                    cand_base = sub_prov['server_base'].strip()
                if cand_model is None and isinstance(sub_prov.get('model'), str):
                    cand_model = sub_prov['model'].strip()

        # Priority 3: top-level settings['server_base'/'model'] ONLY when settings itself is for this local provider
        # (or legacy minimal settings dict without a non-local 'provider' key).
        if cand_base is None and (top_provider == prov or (not top_provider and prov == 'lmstudio')):
            if isinstance(raw.get('server_base'), str) and raw['server_base'].strip():
                cand_base = raw['server_base'].strip()
            if cand_model is None and isinstance(raw.get('model'), str):
                cand_model = raw['model'].strip()

        if cand_base is None:
            per_provider[prov] = {'base': default_base, 'model': cand_model or ''}
            continue

        # Validate strictly with LocalModelAdapter (never weakens loopback HTTP origin validation!)
        try:
            LocalModelAdapter(prov, cand_base, 'validation-check')
            per_provider[prov] = {'base': cand_base, 'model': cand_model or ''}
        except (ValueError, TypeError):
            per_provider[prov] = {'base': default_base, 'model': ''}
            sanitized_providers.append(prov)
            migration_notes.append(
                f"Geçersiz/bulut kökenli yerel adres ({prov}: {cand_base}) güvenli yerel varsayılana "
                f"({default_base}) ve boş model durumuna çekildi."
            )

    return {
        'provider': active_provider,
        'base': per_provider[active_provider]['base'],
        'model': per_provider[active_provider]['model'],
        'providers': per_provider,
        'migration_notes': migration_notes,
        'sanitized_providers': sanitized_providers,
    }


class GoalDialog(ReferenceDialog):
    def __init__(self,parent=None,target='',engine='',settings=None,*,reuse_on_close=False):
        super().__init__(parent,target,engine)
        self._reuse_on_close=reuse_on_close
        self._workspace_suspended=False
        self._disposed=False
        self.setWindowFlags(
            Qt.Window | Qt.WindowMinimizeButtonHint | Qt.WindowMaximizeButtonHint | Qt.WindowCloseButtonHint
        )
        self.setWindowTitle('AnkaRe — Amaç Odaklı Statik Analiz (Otonom Çalışma Alanı)')
        self.setObjectName('goal_workspace')
        self.setAccessibleName('AnkaRe Amaç Odaklı Statik Analiz Çalışma Alanı')
        self.setStyleSheet(WORKSPACE_QSS)
        self.geometry_store=WorkspaceGeometryStore()
        self._workspace_ready=False

        # Extract base ReferenceDialog widgets and clear flat layout without destroying retained widgets.
        root_lay=self.layout()
        old_note=root_lay.itemAt(0).widget()
        old_form=root_lay.itemAt(1).layout()
        old_controls=root_lay.itemAt(2).layout()
        tabs=self.report_text.parentWidget().parentWidget()
        self.workspace_tabs=tabs
        while root_lay.count():
            item=root_lay.takeAt(0)
            w=item.widget()
            if w is old_note:
                w.hide()
                w.setParent(None)
                w.deleteLater()
        # Detach form child widgets from old_form so they can be cleanly hosted in AnalysisSettingsWindow.
        def _detach_layout(lay):
            if lay is None:
                return
            while lay.count():
                it=lay.takeAt(0)
                if it.layout() is not None:
                    _detach_layout(it.layout())
                elif it.widget() is not None:
                    ww=it.widget()
                    if ww not in (self.target_edit,self.browse_target,self.profile_edit,self.browse_profile,self.engine_edit,self.browse_engine):
                        ww.hide()
                        ww.setParent(None)
                        ww.deleteLater()
        _detach_layout(old_form)
        while old_controls.count():
            old_controls.takeAt(0)

        self.browse_target.clicked.disconnect()
        self.browse_target.clicked.connect(lambda:self._choose(self.target_edit,
            'Analiz hedefi (*.exe *.dll *.elf);;Tüm dosyalar (*)'))
        self.goal_edit=self.profile_edit
        self.goal_edit.setMaxLength(1500)
        self.browse_profile.hide()
        self.lab_selection=None
        self.lab_ida_profile=None
        self.lab_hypervisor=None
        self.ida_procedure=QLineEdit()
        self.ida_procedure.setPlaceholderText('Boş: ajan akışı · Dolu: modelsiz IDA pseudocode')
        self.ida_open=QCheckBox('Onaylı izole IDB kopyasını bu görev için aç')
        self.x64dbg_gui_enable=QCheckBox('İnteraktif x64dbg GUI oturumu (Session 1 · yalnızca sahipli zararsız fixture)')
        self.x64dbg_gui_enable.setChecked(False)
        self.x64dbg_gui_enable.setToolTip(
            'Yalnız seçili Windows LAB VM üzerinde Console Session 1 doğrulanmışsa ve ilgili rolde LAB geniş açıksa '
            'çok adımlı interaktif x64dbg GUI hata ayıklama (en fazla 4 tur / 16 araç) açar. '
            'Yalnız sahipli zararsız fixture kullanır; görev bitiminde veya hatada kendi oturumunu temizler.')
        self.lab_choose=QPushButton('LAB seç / yönet…')
        self.lab_clear=QPushButton('Yerel motora dön')
        self.lab_status=QLabel('Yerel motor')
        self.lab_status.setTextFormat(Qt.PlainText)
        self.lab_status.setWordWrap(True)
        self.lab_choose.clicked.connect(self._choose_lab)
        self.lab_clear.clicked.connect(lambda:self._set_lab(None))

        self.task_form=TaskRequirementsForm()
        self.contract_edit=QLineEdit();self.contract_edit.setPlaceholderText('Boş: ek zorunlu fonksiyon/girdi/motor şartı yok')
        self.contract_button=QPushButton('Eski sözleşme seç…')
        contract_row=QHBoxLayout();contract_row.addWidget(self.contract_edit,1);contract_row.addWidget(self.contract_button)
        legacy=QGroupBox('Gelişmiş: eski JSON sözleşmesi içe aktar');legacy.setCheckable(True);legacy.setChecked(False)
        legacy_layout=QVBoxLayout(legacy);legacy_body=QWidget();legacy_body.setLayout(contract_row);legacy_layout.addWidget(legacy_body)
        legacy_body.setVisible(False);legacy.toggled.connect(legacy_body.setVisible)
        self.legacy_contract_group=legacy
        self.contract_button.clicked.connect(lambda:self._choose(self.contract_edit,'Görev şartları (*.json)'))

        resolved_local=resolve_autonomous_local_provider_state(settings)
        self._local_provider_state=copy.deepcopy(resolved_local['providers'])
        self._current_local_provider=resolved_local['provider']
        self._local_migration_notes=list(resolved_local['migration_notes'])
        self._startup_probe_suppressed=(self._current_local_provider in resolved_local['sanitized_providers'])
        self.provider=QComboBox();self.provider.addItems(['lmstudio','ollama'])
        self.provider.setCurrentText(self._current_local_provider)
        self.base=QLineEdit(resolved_local['base'])
        self.model=QLineEdit(resolved_local['model'])
        self.cloud_model=QLineEdit();self.cloud_model.setPlaceholderText('Boş: bulut kapalı. Dolu: yerel hata sonrası amaç + kanıt ID aktarımına izin.')
        self._initial_model=self.model.text().strip()
        self._programmatic_model_update=False
        self._model_user_edited=False
        self._programmatic_role_enable=False
        self._user_role_enabled_override=None
        self._restoring_record=False
        self.provider.currentTextChanged.connect(self._on_provider_changed)
        self.base.textChanged.connect(self._on_base_changed)
        self.model.textChanged.connect(self._on_model_text_changed)

        self.routing_policy=None
        self.policy_button=QPushButton('Geçiş politikası seç…')
        self.policy_clear=QPushButton('Politikayı kaldır')
        self.policy_summary=QLabel('Model geçişi kapalı');self.policy_summary.setWordWrap(True)
        self.policy_summary.setTextFormat(Qt.PlainText)
        self.policy_button.clicked.connect(self._choose_policy)
        self.policy_clear.clicked.connect(lambda:self.set_policy(None))

        # Upgrade evidence tab to a clean vertical splitter for better readability.
        ev_tab_widget=self.evidence_table.parentWidget()
        if ev_tab_widget is not None and ev_tab_widget.layout() is not None:
            ev_lay=ev_tab_widget.layout()
            ev_lay.removeWidget(self.evidence_table)
            ev_lay.removeWidget(self.evidence_text)
            ev_split=QSplitter(Qt.Vertical)
            self.evidence_table.setMinimumHeight(40)
            self.evidence_text.setMinimumHeight(40)
            ev_split.addWidget(self.evidence_table)
            ev_split.addWidget(self.evidence_text)
            ev_split.setSizes([180,260])
            ev_lay.addWidget(ev_split)

        self.report_text.setMinimumHeight(40)
        if hasattr(self,'log_text'):
            self.log_text.setMinimumHeight(40)
        self.routing_text=QPlainTextEdit()
        self.routing_text.setReadOnly(True)
        self.routing_text.setMinimumHeight(40)
        self.drilldown_text=QPlainTextEdit()
        self.drilldown_text.setReadOnly(True)
        self.drilldown_text.setMinimumHeight(40)
        tabs.insertTab(1,self.drilldown_text,'İddia && Kanıt İnceleme')

        # Dedicated Assistant Engineer (Yardımcı Mühendis) interactive tab backed strictly by SQLite + QProcess.
        self._engineer_output=b''
        self._engineer_errors=b''
        self._engineer_op_kind=None
        self._engineer_action_rows=[]
        self.engineer_process=QProcess(self)
        self.engineer_process.readyReadStandardOutput.connect(self._drain_engineer)
        self.engineer_process.readyReadStandardError.connect(self._drain_engineer)
        self.engineer_process.finished.connect(self._engineer_finished)
        self.engineer_process.errorOccurred.connect(self._engineer_process_error)
        eng_tab=QWidget()
        eng_tab_layout=QVBoxLayout(eng_tab)
        eng_tab_layout.setSpacing(8)
        self.engineer_run_header=QLabel('Yardımcı Mühendis: bu görev için yapılandırılmadı (varsayılan KAPALI).')
        self.engineer_run_header.setWordWrap(True)
        self.engineer_run_header.setTextFormat(Qt.PlainText)
        eng_tab_layout.addWidget(self.engineer_run_header)
        eng_input_row=QHBoxLayout()
        eng_input_row.setSpacing(8)
        self.engineer_purpose_edit=QLineEdit()
        self.engineer_purpose_edit.setMaxLength(600)
        self.engineer_purpose_edit.setPlaceholderText('Yardımcı Mühendis amacı (örn: mevcut kanıtları ve eksikleri incele, güvenli statik adım öner)')
        self.engineer_focus_edit=QLineEdit()
        self.engineer_focus_edit.setMaximumWidth(200)
        self.engineer_focus_edit.setPlaceholderText('Odak kanıt ID (örn: 1,2)')
        self.engineer_invoke_button=QPushButton('Yardımcı Mühendisi Çağır')
        self.engineer_invoke_button.setEnabled(False)
        self.engineer_invoke_button.clicked.connect(self.invoke_assistant_engineer)
        self.engineer_reassign_button=QPushButton('Mühendis modelini değiştir…')
        self.engineer_reassign_button.setEnabled(False)
        self.engineer_reassign_button.clicked.connect(self._reassign_engineer_model)
        eng_input_row.addWidget(self.engineer_purpose_edit,1)
        eng_input_row.addWidget(self.engineer_focus_edit)
        eng_input_row.addWidget(self.engineer_invoke_button)
        eng_input_row.addWidget(self.engineer_reassign_button)
        eng_tab_layout.addLayout(eng_input_row)
        self.engineer_proposals_table=QTableWidget(0,6)
        self.engineer_proposals_table.setObjectName('engineer_proposals_table')
        self.engineer_proposals_table.setHorizontalHeaderLabels([
            'Öneri #','Model','İşlem','Amaç','Uygunluk / Engel','Durum / Makbuzlar'])
        self.engineer_proposals_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.engineer_proposals_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.engineer_proposals_table.setSelectionMode(QTableWidget.SingleSelection)
        self.engineer_proposals_table.horizontalHeader().setStretchLastSection(True)
        self.engineer_proposals_table.setMinimumHeight(40)
        self.engineer_proposals_table.setMaximumHeight(175)
        self.engineer_proposals_table.itemSelectionChanged.connect(self._update_engineer_action_buttons)
        eng_tab_layout.addWidget(self.engineer_proposals_table)
        eng_act_row=QHBoxLayout()
        eng_act_row.setSpacing(8)
        self.engineer_approve_button=QPushButton('Seçili öneriyi onayla ve çalıştır')
        self.engineer_approve_button.setEnabled(False)
        self.engineer_approve_button.clicked.connect(self._approve_and_execute_engineer_action)
        self.engineer_reject_button=QPushButton('Seçili öneriyi reddet')
        self.engineer_reject_button.setEnabled(False)
        self.engineer_reject_button.clicked.connect(self._reject_engineer_action)
        self.engineer_action_status=QLabel('')
        self.engineer_action_status.setWordWrap(True)
        self.engineer_action_status.setTextFormat(Qt.PlainText)
        eng_act_row.addWidget(self.engineer_approve_button)
        eng_act_row.addWidget(self.engineer_reject_button)
        eng_act_row.addWidget(self.engineer_action_status,1)
        eng_tab_layout.addLayout(eng_act_row)
        self.engineer_diff_preview=QPlainTextEdit()
        self.engineer_diff_preview.setObjectName('engineer_diff_preview')
        self.engineer_diff_preview.setReadOnly(True)
        self.engineer_diff_preview.setMinimumHeight(40)
        self.engineer_diff_preview.setMaximumHeight(165)
        self.engineer_diff_preview.setPlaceholderText(
            'Kapsamlı kaynak düzenleme (scoped_code_edit) modunda seçili yamanın unified diff önizlemesi, '
            'SHA-256 doğrulaması ve statik AST/JSON sözdizimi sonucu burada gösterilir.'
        )
        self.engineer_diff_preview.setVisible(False)
        eng_tab_layout.addWidget(self.engineer_diff_preview)
        self.engineer_trail_text=QPlainTextEdit()
        self.engineer_trail_text.setReadOnly(True)
        self.engineer_trail_text.setMinimumHeight(40)
        eng_tab_layout.addWidget(self.engineer_trail_text,1)
        eng_scroll=QScrollArea()
        eng_scroll.setWidgetResizable(True)
        eng_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        eng_scroll.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        eng_scroll.setFrameShape(QFrame.NoFrame)
        eng_scroll.setMinimumHeight(48)
        eng_scroll.setWidget(eng_tab)
        tabs.insertTab(2,eng_scroll,'Yardımcı Mühendis')
        tabs.addTab(self.routing_text,'Model geçişleri')
        self.events_text=QPlainTextEdit()
        self.events_text.setReadOnly(True)
        self.events_text.setMinimumHeight(40)
        tabs.addTab(self.events_text,'SQLite olayları')
        self.stages.setMinimumHeight(40)
        self.stages.setMaximumHeight(16777215)
        tabs.addTab(self.stages,'Görev adımları')
        tabs.setMinimumHeight(84)
        self.status_label.setText('Hedef, amaç ve model ayarları için yukarıdaki yönetim pencerelerini kullanın veya Başlat ile devam edin.')

        # Cooperative safe-step pause + durable cancel buttons.
        self._safe_pause_requested=False
        self.safe_pause_button=QPushButton('Adım bitince duraklat')
        self.safe_pause_button.setEnabled(False)
        self.safe_pause_button.setToolTip(
            'Mevcut model çağrısı veya araç adımı normal şekilde tamamlandıktan sonra güvenli sınırda duraklatır; '
            'yarım kalan HTTP/araç adımı kesilmez ve devamda yinelenmez. '
            'Anında kesmek için "Yerel işlemi duraklat" düğmesini kullanın.'
        )
        self.safe_pause_button.clicked.connect(self.request_safe_pause)
        self.cancel_button=QPushButton('Görevi iptal et')
        self.cancel_button.setProperty('variant','danger')
        self.cancel_button.setEnabled(False)
        self.cancel_button.setToolTip('Görevi kalıcı olarak iptal eder; SQLite olay ve kanıt soykütüğünü korur, iptal edilen görev yeniden oynatılamaz.')
        self.cancel_button.clicked.connect(self.cancel)
        self.start_button.setProperty('variant','primary')

        # Operator-configurable read-only local static native dispatch budget (bounded 1..4, default 2).
        self.native_dispatch_spin=QSpinBox()
        self.native_dispatch_spin.setRange(NATIVE_DISPATCH_MIN,NATIVE_DISPATCH_MAX)
        self.native_dispatch_spin.setValue(NATIVE_DISPATCH_DEFAULT)
        self.native_dispatch_spin.setSuffix(' native araç')
        self.native_dispatch_spin.setToolTip(
            f'Salt-okunur yerel statik analiz araçları için görev içi native çağrı üst sınırı '
            f'({NATIVE_DISPATCH_MIN}–{NATIVE_DISPATCH_MAX}, varsayılan: {NATIVE_DISPATCH_DEFAULT}). '
            'headers/strings önyüklemesi sayılmaz; functions, radare_disassemble, radare_decompile, '
            'ghidra_decompile, retdec_decompile sayılır. LAB geniş veya yazma/çalıştırma yetkilerini ASLA genişletmez.'
        )
        self.native_dispatch_spin.valueChanged.connect(lambda _:self._update_readiness_view())
        self._budget_note_label=QLabel(f'Sınır: {NATIVE_DISPATCH_MIN}–{NATIVE_DISPATCH_MAX} (varsayılan: {NATIVE_DISPATCH_DEFAULT}) · salt-okunur statik; LAB geniş sınırını gevşetmez')
        self._budget_note_label.setWordWrap(True);self._budget_note_label.setTextFormat(Qt.PlainText)

        # Operator-visible permitted analysis tools selector & role permission summary (grid layout -> zero horizontal overflow).
        self.tool_allowlist_group=QGroupBox('İzinli analiz araçları ve rol yetki sınırı (kısıtlamak için işaretleyin · kapalıysa ortam varsayılanı)')
        self.tool_allowlist_group.setCheckable(True)
        self.tool_allowlist_group.setChecked(False)
        tool_box_layout=QVBoxLayout(self.tool_allowlist_group)
        tool_box_layout.setSpacing(8)
        self.tool_permissions_summary=QLabel()
        self.tool_permissions_summary.setWordWrap(True)
        self.tool_permissions_summary.setTextFormat(Qt.PlainText)
        tool_box_layout.addWidget(self.tool_permissions_summary)
        tool_body=QWidget()
        tool_body_layout=QVBoxLayout(tool_body)
        tool_body_layout.setContentsMargins(0,0,0,0)
        tool_body_layout.setSpacing(6)
        tool_checks_grid=QGridLayout()
        tool_checks_grid.setHorizontalSpacing(14)
        tool_checks_grid.setVerticalSpacing(6)
        self.tool_allowlist_checks={}
        for idx_op,op_name in enumerate(LOCAL_STATIC_OPERATIONS):
            cb=QCheckBox(op_name)
            cb.setChecked(True)
            cb.setToolTip(TOOL_PERMISSION_TIPS.get(op_name, op_name))
            cb.toggled.connect(lambda _:self._on_tool_permissions_changed())
            self.tool_allowlist_checks[op_name]=cb
            tool_checks_grid.addWidget(cb,idx_op//4,idx_op%4)
        tool_body_layout.addLayout(tool_checks_grid)
        self.tool_allowlist_note=QLabel('Yerel statik araçlar: ' + ', '.join(LOCAL_STATIC_OPERATIONS))
        self.tool_allowlist_note.setWordWrap(True)
        self.tool_allowlist_note.setTextFormat(Qt.PlainText)
        tool_body_layout.addWidget(self.tool_allowlist_note)
        tool_box_layout.addWidget(tool_body)
        tool_body.setVisible(False)
        self.tool_allowlist_group.toggled.connect(tool_body.setVisible)
        self.tool_allowlist_group.toggled.connect(lambda _:self._on_tool_permissions_changed())

        from rehkc_role_panel import RolePanel
        self.role_panel=RolePanel(
            lambda:(self.provider.currentText(),self.base.text().strip(),self.model.text().strip()),
            workspace_mode=True,
            local_bases_provider=self._local_provider_bases,
        )
        self.role_panel.set_lmstudio_hooks(pre_apply=self._on_lmstudio_pre_apply,post_apply=self._on_lmstudio_post_apply)
        self.role_panel.readinessChanged.connect(self._on_role_panel_readiness_changed)
        self.role_panel.enabled_box.toggled.connect(self._on_role_enabled_toggled)

        # Generalized model-agnostic "Yardımcı Mühendis" (Assistant Engineer) setup group (default OFF).
        self.engineer_group=QGroupBox('Yardımcı Mühendis (İsteğe Bağlı · Model Bağımsız · 4 Rolden Bağımsız · Varsayılan KAPALI)')
        eng_setup_layout=QVBoxLayout(self.engineer_group)
        eng_setup_layout.setSpacing(10)
        eng_row1=QHBoxLayout()
        eng_row1.setSpacing(8)
        eng_row1.addWidget(QLabel('Mod:'))
        self.engineer_mode_combo=QComboBox()
        self.engineer_mode_combo.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
        self.engineer_mode_combo.setMinimumContentsLength(22)
        for m_id in ALL_ENGINEER_MODES:
            meta=ENGINEER_MODES[m_id]
            self.engineer_mode_combo.addItem(meta['label'],m_id)
            idx_m=self.engineer_mode_combo.count()-1
            self.engineer_mode_combo.setItemData(idx_m,meta['scope_disclosure'],Qt.ToolTipRole)
            if not meta['enabled']:
                item_m=self.engineer_mode_combo.model().item(idx_m)
                if item_m is not None:
                    item_m.setEnabled(False)
        self.engineer_mode_combo.setCurrentIndex(0)
        self.engineer_mode_combo.currentIndexChanged.connect(self._on_engineer_setup_changed)
        eng_row1.addWidget(self.engineer_mode_combo,1)
        self.engineer_providers_button=QPushButton('Mühendis sağlayıcı durumu…')
        self.engineer_providers_button.setToolTip(
            'Yerel LM Studio ve bulut sağlayıcıların Yardımcı Mühendis uygunluğunu salt-okunur gösterir '
            '(sıfır faturalandırılabilir çağrı, sıfır sır sızıntısı; Codex/Bican ayrı ve kapalıdır).'
        )
        self.engineer_providers_button.clicked.connect(self._inspect_engineer_providers_dialog)
        eng_row1.addWidget(self.engineer_providers_button)
        eng_setup_layout.addLayout(eng_row1)
        eng_row2=QHBoxLayout()
        eng_row2.setSpacing(8)
        eng_row2.addWidget(QLabel('Sağlayıcı:'))
        self.engineer_provider_combo=QComboBox()
        self.engineer_provider_combo.addItem('LM Studio','lmstudio')
        self.engineer_provider_combo.currentIndexChanged.connect(self._on_engineer_provider_changed)
        eng_row2.addWidget(self.engineer_provider_combo)
        eng_row2.addWidget(QLabel('Model:'))
        self.engineer_model_combo=QComboBox()
        self.engineer_model_combo.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
        self.engineer_model_combo.setMinimumContentsLength(18)
        self.engineer_model_combo.currentIndexChanged.connect(self._on_engineer_setup_changed)
        eng_row2.addWidget(self.engineer_model_combo,1)
        self.engineer_thinking_label=QLabel('Thinking: Kapalı')
        self.engineer_thinking_label.setTextFormat(Qt.PlainText)
        eng_row2.addWidget(self.engineer_thinking_label)
        eng_setup_layout.addLayout(eng_row2)
        eng_row3=QHBoxLayout()
        eng_row3.setSpacing(10)
        eng_row3.addWidget(QLabel('Maks çağrı:'))
        self.engineer_max_invocations_spin=QSpinBox()
        self.engineer_max_invocations_spin.setRange(ENGINEER_MAX_INVOCATIONS_MIN,ENGINEER_MAX_INVOCATIONS_MAX)
        self.engineer_max_invocations_spin.setValue(ENGINEER_MAX_INVOCATIONS_DEFAULT)
        self.engineer_max_invocations_spin.valueChanged.connect(self._on_engineer_setup_changed)
        eng_row3.addWidget(self.engineer_max_invocations_spin)
        eng_row3.addWidget(QLabel('Maks onaylı işlem:'))
        self.engineer_max_actions_spin=QSpinBox()
        self.engineer_max_actions_spin.setRange(1,ENGINEER_MAX_ACTIONS_MAX)
        self.engineer_max_actions_spin.setValue(ENGINEER_MAX_ACTIONS_DEFAULT)
        self.engineer_max_actions_spin.valueChanged.connect(self._on_engineer_setup_changed)
        eng_row3.addWidget(self.engineer_max_actions_spin)
        eng_row3.addStretch(1)
        eng_setup_layout.addLayout(eng_row3)
        self.engineer_ops_container=QWidget()
        eng_ops_lay=QVBoxLayout(self.engineer_ops_container)
        eng_ops_lay.setContentsMargins(0,0,0,0)
        eng_ops_lay.setSpacing(4)
        eng_ops_lay.addWidget(QLabel('İzinli sınırlı işlemler:'))
        eng_ops_grid=QGridLayout()
        eng_ops_grid.setHorizontalSpacing(14)
        eng_ops_grid.setVerticalSpacing(4)
        self.engineer_ops_checks={}
        for idx_eo,op_name in enumerate(ENGINEER_LOCAL_SAFE_OPS):
            cb=QCheckBox(op_name)
            cb.setChecked(op_name in ('functions','radare_disassemble'))
            cb.setToolTip(TOOL_PERMISSION_TIPS.get(op_name,op_name))
            cb.toggled.connect(lambda _:self._on_engineer_setup_changed())
            self.engineer_ops_checks[op_name]=cb
            eng_ops_grid.addWidget(cb,idx_eo//4,idx_eo%4)
        eng_ops_lay.addLayout(eng_ops_grid)
        self.engineer_ops_container.setVisible(False)
        eng_setup_layout.addWidget(self.engineer_ops_container)
        # Scoped source-code editing target controls (strictly isolated scratch; visible ONLY in scoped_code_edit).
        self.engineer_source_container=QWidget()
        eng_src_lay=QVBoxLayout(self.engineer_source_container)
        eng_src_lay.setContentsMargins(0,0,0,0)
        eng_src_lay.setSpacing(6)
        src_row1=QHBoxLayout()
        src_row1.setSpacing(8)
        src_row1.addWidget(QLabel('Kaynak hedef türü:'))
        self.engineer_project_kind_combo=QComboBox()
        self.engineer_project_kind_combo.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
        self.engineer_project_kind_combo.setMinimumContentsLength(22)
        self.engineer_project_kind_combo.addItem(
            'Başka bir kaynak proje (kullanıcı seçimi · izole scratch)', PROJECT_KIND_EXTERNAL,
        )
        self.engineer_project_kind_combo.addItem(
            'AnkaRe DEV kaynağı (yalnız açık manuel seçim · izole scratch)', PROJECT_KIND_ANKARE_DEV,
        )
        self.engineer_project_kind_combo.currentIndexChanged.connect(self._on_engineer_project_kind_changed)
        src_row1.addWidget(self.engineer_project_kind_combo,1)
        eng_src_lay.addLayout(src_row1)
        self.engineer_confirm_dev_box=QCheckBox('AnkaRe DEV kaynağını salt-scratch hedef olarak açıkça onaylıyorum')
        self.engineer_confirm_dev_box.setChecked(False)
        self.engineer_confirm_dev_box.setVisible(False)
        self.engineer_confirm_dev_box.toggled.connect(lambda _:self._on_engineer_setup_changed())
        eng_src_lay.addWidget(self.engineer_confirm_dev_box)
        src_row2=QHBoxLayout()
        src_row2.setSpacing(8)
        src_row2.addWidget(QLabel('Kaynak proje dizini:'))
        self.engineer_source_root_edit=QLineEdit()
        self.engineer_source_root_edit.setPlaceholderText('Operatörün açıkça seçtiği kaynak proje kök dizini')
        self.engineer_source_root_edit.textChanged.connect(lambda _:self._on_engineer_setup_changed())
        self.engineer_source_browse_btn=QPushButton('Dizin seç…')
        self.engineer_source_browse_btn.clicked.connect(self._browse_engineer_source_root)
        src_row2.addWidget(self.engineer_source_root_edit,1)
        src_row2.addWidget(self.engineer_source_browse_btn)
        eng_src_lay.addLayout(src_row2)
        src_row3=QHBoxLayout()
        src_row3.setSpacing(8)
        src_row3.addWidget(QLabel('İzinli göreli dosyalar:'))
        self.engineer_allowed_files_edit=QLineEdit()
        self.engineer_allowed_files_edit.setPlaceholderText('Virgülle ayrılmış göreli yollar (örn: calc.py, utils.py · gizli/ikili yasak)')
        self.engineer_allowed_files_edit.textChanged.connect(lambda _:self._on_engineer_setup_changed())
        self.engineer_files_browse_btn=QPushButton('Dosya ekle…')
        self.engineer_files_browse_btn.clicked.connect(self._browse_engineer_source_files)
        src_row3.addWidget(self.engineer_allowed_files_edit,1)
        src_row3.addWidget(self.engineer_files_browse_btn)
        eng_src_lay.addLayout(src_row3)
        self.engineer_source_container.setVisible(False)
        eng_setup_layout.addWidget(self.engineer_source_container)
        self.engineer_scope_label=QLabel('')
        self.engineer_scope_label.setWordWrap(True)
        self.engineer_scope_label.setTextFormat(Qt.PlainText)
        eng_setup_layout.addWidget(self.engineer_scope_label)

        # Operator-visible opt-in Codex / Bican intervention control (default OFF, fail-closed when gateway unavailable).
        self.codex_gateway_status=probe_codex_gateway_status()
        self.codex_intervention_group=QGroupBox('Codex / Bican Müdahale Sınırı (Görev İçi Opt-In)')
        codex_layout=QVBoxLayout(self.codex_intervention_group)
        codex_layout.setSpacing(6)
        self.codex_intervention_box=QCheckBox('Bu görev içinde Codex / Bican müdahalesine izin ver (varsayılan: KAPALI)')
        self.codex_intervention_box.setChecked(False)
        self.codex_intervention_box.setEnabled(bool(self.codex_gateway_status.get('gateway_available')))
        self.codex_intervention_box.setToolTip(
            'Yalnız doğrulanmış bir AnkaRe Codex/Bican ağ geçidi bağlıyken ve yalnız mevcut görev kapsamında etkinleştirilebilir. '
            'Kararlı REHKC 0.4.0, Kubuntu host, Proxmox/VM yapılandırması, arşivler ve sırlar korunur; '
            'operatör onayı, Önce OS veya bulut izni asla atlanamaz.')
        codex_layout.addWidget(self.codex_intervention_box)
        self.codex_intervention_status=QLabel()
        self.codex_intervention_status.setWordWrap(True)
        self.codex_intervention_status.setTextFormat(Qt.PlainText)
        codex_layout.addWidget(self.codex_intervention_status)
        self._update_codex_intervention_notice()

        # Stage 6C / 6C-R1: Two independent default-OFF run-bound privilege grants wired to real runtime bridge.
        self.privilege_panel=PrivilegeGrantsPanel(self)
        self.privilege_bridge=RunPrivilegeBridge(self.privilege_panel)
        self.privilege_panel.grantsChanged.connect(self._update_readiness_view)
        self.target_edit.textChanged.connect(self._sync_privilege_target_context)
        self.target_edit.textChanged.connect(self._sync_workspace_views)
        self.goal_edit.textChanged.connect(self._sync_workspace_views)
        self.engine_edit.textChanged.connect(self._sync_workspace_views)
        self._sync_privilege_target_context()

        # Pre-run connection / capability / permission readiness summary view (strictly local state, zero extra probes).
        self.readiness_group=QGroupBox('Ön Hazırlık ve Yetki Özeti (Sunucu · Model · Araçlar · Worker · İzinler)')
        readiness_layout=QVBoxLayout(self.readiness_group)
        self.readiness_label=QLabel('')
        self.readiness_label.setWordWrap(True)
        self.readiness_label.setTextFormat(Qt.PlainText)
        readiness_layout.addWidget(self.readiness_label)

        self.reassign_role_button=QPushButton('Rol modelini değiştir…')
        self.reassign_role_button.setEnabled(False)
        self.reassign_role_button.clicked.connect(self._reassign_role_model)
        self._deferred_reassignments={}

        # Actionable blocked reason & retry guidance banner.
        self.action_guidance_label=QLabel('')
        self.action_guidance_label.setWordWrap(True)
        self.action_guidance_label.setTextFormat(Qt.PlainText)
        self.action_guidance_label.setVisible(False)
        self.action_guidance_label.setStyleSheet(
            'background-color: #FEF2F2; color: #991B1B; border: 1px solid #FCA5A5; '
            'border-radius: 6px; padding: 8px 10px; font-weight: 500;'
        )

        # Native dispatch budget & run telemetry bar directly above 4-role monitor table.
        self.monitor_budget_label=QLabel('Native statik araç bütçesi: görev başlatılmadı (yapılandırılan sınır: 2/4)')
        self.monitor_budget_label.setWordWrap(True)
        self.monitor_budget_label.setTextFormat(Qt.PlainText)
        # Live four-role monitoring table.
        self.role_monitor_table=QTableWidget(len(ACTIVE_MONITOR_ROLES),6)
        self.role_monitor_table.setObjectName('role_monitor_table')
        self.role_monitor_table.setHorizontalHeaderLabels([
            'Rol','Durum','Sağlayıcı / Model','Araçlar (çalışan / öneri)','Girdi / Token / Süre','Kanıt & Doğrulama'])
        self.role_monitor_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.role_monitor_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.role_monitor_table.setSelectionMode(QTableWidget.SingleSelection)
        self.role_monitor_table.setAlternatingRowColors(True)
        self.role_monitor_table.verticalHeader().setVisible(False)
        self.role_monitor_table.verticalHeader().setDefaultSectionSize(26)
        self.role_monitor_table.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        self.role_monitor_table.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        hdr=self.role_monitor_table.horizontalHeader()
        hdr.setSectionResizeMode(QHeaderView.Interactive)
        hdr.setStretchLastSection(True)
        self.role_monitor_table.setMinimumHeight(56)
        self._monitor_user_resized_cols=False
        self._syncing_monitor_cols=False
        hdr.sectionResized.connect(self._on_monitor_column_resized)
        for col_i,w_px in enumerate((96,96,200,185,185,320)):
            self.role_monitor_table.setColumnWidth(col_i,w_px)
        self.role_monitor_table.itemSelectionChanged.connect(self._on_role_monitor_selected)
        self._role_monitor_rows={}
        self.role_detail_label=QLabel('İpucu: Bir rol satırına tıklayarak makbuz, araç ve eksiklik ayrıntısını inceleyin; tam iddia/kanıt kırılımı için "İddia & Kanıt İnceleme" sekmesine bakın.')
        self.role_detail_label.setWordWrap(True)
        self.role_detail_label.setTextFormat(Qt.PlainText)

        # === Assemble spacious Main Autonomous Analysis Workspace ===
        root_lay.setContentsMargins(10,0,10,8)
        root_lay.setSpacing(5)

        # 1. Workspace Menu Bar
        self.workspace_menu_bar=QMenuBar(self)
        win_menu=self.workspace_menu_bar.addMenu('Pencereler')
        self.action_open_analysis_settings=win_menu.addAction('Analiz Ayarları…')
        self.action_open_analysis_settings.setShortcut('Ctrl+1')
        self.action_open_analysis_settings.triggered.connect(lambda:self.show_analysis_settings())
        self.action_open_role_assignments=win_menu.addAction('Rol ve Model Atamaları…')
        self.action_open_role_assignments.setShortcut('Ctrl+2')
        self.action_open_role_assignments.triggered.connect(lambda:self.show_role_assignments())
        self.action_open_provider_accounts=win_menu.addAction('Sağlayıcı ve Hesap Yönetimi (Antigravity / OAuth / Yerel)…')
        self.action_open_provider_accounts.setShortcut('Ctrl+3')
        self.action_open_provider_accounts.triggered.connect(lambda:self.show_provider_accounts())
        view_menu=self.workspace_menu_bar.addMenu('Görünüm')
        self.action_reset_layout=view_menu.addAction('Varsayılan pencere düzenine dön')
        self.action_reset_layout.triggered.connect(self.reset_workspace_layout)
        root_lay.setMenuBar(self.workspace_menu_bar)

        # 2. Top Navigation Header (always-visible access to the 3 dedicated settings windows)
        nav_frame=QFrame()
        nav_frame.setProperty('card','true')
        nav_outer=QVBoxLayout(nav_frame)
        nav_outer.setContentsMargins(10,6,10,6)
        nav_outer.setSpacing(5)
        nav_top=QHBoxLayout()
        nav_top.setSpacing(10)
        ws_title=QLabel('Otonom Amaç Odaklı Statik Analiz')
        ws_title.setProperty('role','title')
        ws_desc=QLabel('Planning → Analysis → Analyst-Review → Critic · Statik araçlar (hedef çalıştırılmaz)')
        ws_desc.setProperty('role','subtitle')
        nav_top.addWidget(ws_title)
        nav_top.addWidget(ws_desc,1)
        self.summary_readiness_pill=QPushButton('HAZIRLANIYOR')
        self.summary_readiness_pill.setObjectName('summary_readiness_pill')
        self.summary_readiness_pill.setProperty('pill','neutral')
        self.summary_readiness_pill.setFocusPolicy(Qt.StrongFocus)
        self.summary_readiness_pill.setCursor(Qt.PointingHandCursor)
        self.summary_readiness_pill.setAccessibleName('Çalışma alanı durum ve uyarı özeti')
        self.summary_readiness_pill.setToolTip('Aktif uyarı ve başlatma engellerini görüntülemek için tıklayın veya Enter tuşuna basın.')
        self.summary_readiness_pill.clicked.connect(self.show_workspace_warnings)
        nav_top.addWidget(self.summary_readiness_pill)
        nav_outer.addLayout(nav_top)

        nav_btns=QHBoxLayout()
        nav_btns.setSpacing(8)
        self.btn_open_analysis_settings=QPushButton('Analiz Ayarları…')
        self.btn_open_analysis_settings.setObjectName('btn_open_analysis_settings')
        self.btn_open_analysis_settings.setProperty('variant','nav')
        self.btn_open_analysis_settings.setToolTip('Hedef PE/ELF, analiz amacı, motor, LAB/IDA/x64dbg, görev şartları, araç bütçesi ve yetki sınırları (Ctrl+1)')
        self.btn_open_analysis_settings.clicked.connect(lambda:self.show_analysis_settings())

        self.btn_open_role_assignments=QPushButton('Rol ve Model Atamaları…')
        self.btn_open_role_assignments.setObjectName('btn_open_role_assignments')
        self.btn_open_role_assignments.setProperty('variant','nav')
        self.btn_open_role_assignments.setToolTip('Planner, Analyst, Analyst-Review, Critic atamaları, yedek sırası ve Yardımcı Mühendis (Ctrl+2)')
        self.btn_open_role_assignments.clicked.connect(lambda:self.show_role_assignments())

        self.btn_open_provider_accounts=QPushButton('Sağlayıcı ve Hesap Yönetimi (Antigravity)…')
        self.btn_open_provider_accounts.setObjectName('btn_open_provider_accounts')
        self.btn_open_provider_accounts.setProperty('variant','nav')
        self.btn_open_provider_accounts.setToolTip('Antigravity hesap seçimi/oturum doğrulama/resmi agy terminali, LM Studio, Ollama, ChatGPT OAuth ve Gemini API (Ctrl+3)')
        self.btn_open_provider_accounts.clicked.connect(lambda:self.show_provider_accounts())

        for nb in (self.btn_open_analysis_settings,self.btn_open_role_assignments,self.btn_open_provider_accounts):
            nav_btns.addWidget(nb)
        nav_btns.addStretch(1)
        nav_outer.addLayout(nav_btns)
        root_lay.addWidget(nav_frame)

        # 3. Compact Live Context Summary Card (SSOT reflection — elided + full tooltips)
        self.workspace_summary_card=QFrame()
        self.workspace_summary_card.setProperty('card','true')
        sum_grid=QGridLayout(self.workspace_summary_card)
        sum_grid.setContentsMargins(10,5,10,5)
        sum_grid.setHorizontalSpacing(8)
        sum_grid.setVerticalSpacing(2)
        self.summary_target_label=ElidedLabel('Seçilmedi',mode=Qt.ElideMiddle)
        self.summary_target_label.setProperty('role','value')
        self.summary_env_label=ElidedLabel('Yerel motor',mode=Qt.ElideRight)
        self.summary_env_label.setProperty('role','value')
        self.summary_goal_label=ElidedLabel('Girilmedi',mode=Qt.ElideRight)
        self.summary_goal_label.setProperty('role','value')
        self.summary_roles_label=ElidedLabel('Varsayılan yerel model',mode=Qt.ElideRight)
        self.summary_roles_label.setProperty('role','value')
        self.summary_antigravity_label=ElidedLabel('Beklenen: SEÇİLMEDİ · Fiili CLI: doğrulanmadı',mode=Qt.ElideRight)
        self.summary_antigravity_label.setProperty('role','value')
        for r_i,(k1,v1,k2,v2) in enumerate((
            ('Hedef:',self.summary_target_label,'Ortam:',self.summary_env_label),
            ('Amaç:',self.summary_goal_label,'Roller / Sağlayıcı:',self.summary_roles_label),
        )):
            lk1=QLabel(k1);lk1.setProperty('role','key')
            lk2=QLabel(k2);lk2.setProperty('role','key')
            sum_grid.addWidget(lk1,r_i,0);sum_grid.addWidget(v1,r_i,1)
            sum_grid.addWidget(lk2,r_i,2);sum_grid.addWidget(v2,r_i,3)
        lk_ag=QLabel('Antigravity:');lk_ag.setProperty('role','key')
        sum_grid.addWidget(lk_ag,2,0)
        sum_grid.addWidget(self.summary_antigravity_label,2,1,1,3)
        sum_grid.setColumnStretch(1,1)
        sum_grid.setColumnStretch(3,1)
        root_lay.addWidget(self.workspace_summary_card)

        # 4. Prominent Task Control Bar (2 compact rows -> zero clipping at 1024x768)
        ctrl_frame=QFrame()
        ctrl_frame.setProperty('card','true')
        ctrl_outer=QVBoxLayout(ctrl_frame)
        ctrl_outer.setContentsMargins(10,5,10,5)
        ctrl_outer.setSpacing(4)
        ctrl_row1=QHBoxLayout()
        ctrl_row1.setSpacing(6)
        for btn in (self.start_button,self.resume_button,self.safe_pause_button,self.stop_button,self.cancel_button):
            ctrl_row1.addWidget(btn)
        ctrl_row1.addStretch(1)
        ctrl_outer.addLayout(ctrl_row1)

        ctrl_row2=QHBoxLayout()
        ctrl_row2.setSpacing(6)
        for btn in (self.open_button,self.new_button,self.reassign_role_button):
            ctrl_row2.addWidget(btn)
        ctrl_row2.addWidget(self.run_label,1)
        ctrl_outer.addLayout(ctrl_row2)
        root_lay.addWidget(ctrl_frame)

        # 5. Status, Blocked Guidance & Progress
        status_row=QHBoxLayout()
        status_row.setSpacing(10)
        status_row.addWidget(self.status_label,2)
        self.progress.setMinimumWidth(180)
        self.progress.setMaximumWidth(280)
        status_row.addWidget(self.progress)
        root_lay.addLayout(status_row)
        root_lay.addWidget(self.action_guidance_label)

        # 6. Spacious Vertical Splitter: Role Monitor Table (top) + Evidence/Report Tabs (bottom)
        self.workspace_splitter=QSplitter(Qt.Vertical)
        self.workspace_splitter.setChildrenCollapsible(False)
        monitor_pane=QWidget()
        monitor_pane.setObjectName('role_monitor_pane')
        mon_lay=QVBoxLayout(monitor_pane)
        mon_lay.setContentsMargins(0,0,0,2)
        mon_lay.setSpacing(3)
        mon_lay.addWidget(self.monitor_budget_label)
        mon_lay.addWidget(self.role_monitor_table,1)
        mon_lay.addWidget(self.role_detail_label)
        self.workspace_splitter.addWidget(monitor_pane)
        self.workspace_splitter.addWidget(tabs)
        self.workspace_splitter.setStretchFactor(0,0)
        self.workspace_splitter.setStretchFactor(1,1)
        self._user_dragged_splitter=False
        self.workspace_splitter.splitterMoved.connect(self._on_workspace_splitter_moved)
        self.workspace_splitter.setSizes([192,316])
        root_lay.addWidget(self.workspace_splitter,1)

        # 7. Compact Footer
        footer_row=QHBoxLayout()
        footer_row.setSpacing(8)
        ctx_note=QLabel('Not: Ana penceredeki Electra AI Copilot sohbet sağlayıcısı ayrıdır; Antigravity ve çoklu rol yönetimi bu çalışma alanındadır.')
        ctx_note.setProperty('role','subtitle')
        ctx_note.setWordWrap(True)
        footer_row.addWidget(ctx_note,1)
        footer_row.addWidget(self.close_button)
        root_lay.addLayout(footer_row)

        # Instantiate the 3 independent top-level settings windows sharing SSOT widgets!
        self.analysis_settings_window=AnalysisSettingsWindow(self,geometry_store=self.geometry_store)
        self.role_assignments_window=RoleAssignmentsWindow(self,geometry_store=self.geometry_store)
        self.provider_accounts_window=ProviderAccountsWindow(self,geometry_store=self.geometry_store)
        self.warnings_dialog=WorkspaceWarningsDialog(self,geometry_store=self.geometry_store)
        self._workspace_warnings=[]
        self._workspace_ready=True

        # Read-only sync of any previously registered dynamic API providers (0 network, 0 keyring)
        self.role_panel.sync_api_provider_catalog()
        self._render_role_monitor(None)
        self._sync_engineer_catalog()
        self._on_engineer_setup_changed()
        self._update_tool_allowlist_note()
        self._update_readiness_view()

        # Apply screen-clamped saved or default geometry for the main workspace.
        self.geometry_store.apply_to_widget('goal_workspace',self)

        self._startup_refresh_timer=QTimer(self)
        self._startup_refresh_timer.setSingleShot(True)
        self._startup_refresh_timer.setInterval(0)
        self._startup_refresh_timer.timeout.connect(self._auto_refresh_loaded_catalog)
        self._controls()
        self._sync_workspace_views()
        if not self._startup_probe_suppressed:
            self._schedule_startup_catalog_refresh()

    def _on_workspace_splitter_moved(self,_pos,_index):
        self._user_dragged_splitter=True

    def _sync_workspace_splitter_sizes(self):
        if not hasattr(self,'workspace_splitter') or getattr(self,'_user_dragged_splitter',False):
            return
        total=self.workspace_splitter.height()
        if total<140:
            return
        # Ideal 4-row monitor height: budget label + header + 4*26px rows + detail label (1-2 lines on narrow screens)
        detail_lines=2 if self.width()<1060 else 1
        ideal_top=192 if detail_lines==1 else 208
        if total>=ideal_top+110:
            top=ideal_top
        else:
            top=max(106,min(ideal_top,total-92))
        bot=max(84,total-top-self.workspace_splitter.handleWidth())
        self.workspace_splitter.setSizes([top,bot])

    def _on_monitor_column_resized(self,index,_old,_new):
        if not getattr(self,'_syncing_monitor_cols',False) and index!=5 and QApplication.mouseButtons()!=Qt.NoButton:
            self._monitor_user_resized_cols=True

    def _sync_monitor_table_columns(self):
        if not hasattr(self,'role_monitor_table') or getattr(self,'_monitor_user_resized_cols',False):
            return
        vp_w=self.role_monitor_table.viewport().width()
        if vp_w<300:
            return
        weights=(0.09,0.09,0.18,0.17,0.17,0.30)
        mins=(82,76,130,125,125,160)
        self._syncing_monitor_cols=True
        try:
            used=0
            for idx in range(5):
                w=max(mins[idx],int(vp_w*weights[idx]))
                self.role_monitor_table.setColumnWidth(idx,w)
                used+=w
            self.role_monitor_table.setColumnWidth(5,max(mins[5],vp_w-used))
        finally:
            self._syncing_monitor_cols=False

    def showEvent(self,event):  # noqa: N802
        super().showEvent(event)
        if self._disposed:
            self.hide()
            return
        self._workspace_suspended=False
        self._sync_workspace_splitter_sizes()
        self._sync_monitor_table_columns()

    def resizeEvent(self,event):  # noqa: N802
        super().resizeEvent(event)
        self._sync_workspace_splitter_sizes()
        self._sync_monitor_table_columns()

    def _active_dialog_parent(self,anchor=None):
        if anchor is not None:
            try:
                win=anchor.window()
                if win is not None and win.isVisible():
                    return win
            except RuntimeError:
                pass
        return self

    def _choose(self,edit,pattern):
        path,_=QFileDialog.getOpenFileName(self._active_dialog_parent(edit),'Dosya seç',edit.text(),pattern)
        if path:
            edit.setText(path)

    def show_analysis_settings(self,*,tab_index=None):
        if not self._disposed:self.analysis_settings_window.show_and_focus(tab_index=tab_index)

    def show_role_assignments(self,*,tab_index=None):
        if not self._disposed:self.role_assignments_window.show_and_focus(tab_index=tab_index)

    def show_provider_accounts(self,*,tab_index=None):
        if not self._disposed:self.provider_accounts_window.show_and_focus(tab_index=tab_index)

    def navigate_to_settings(self,target_window,*,tab_index=None):
        if target_window=='analysis_settings':
            self.show_analysis_settings(tab_index=tab_index)
        elif target_window=='role_assignments':
            self.show_role_assignments(tab_index=tab_index)
        elif target_window=='provider_accounts':
            self.show_provider_accounts(tab_index=tab_index)

    def show_workspace_warnings(self):
        if self._disposed:return
        warnings=self.collect_workspace_warnings()
        self._workspace_warnings=warnings
        self.warnings_dialog.set_warnings(warnings)
        self.warnings_dialog.show_and_focus()

    def _on_api_provider_registry_changed(self):
        if hasattr(self,'role_panel') and not self.role_panel.locked:
            self.role_panel.sync_api_provider_catalog()
        self._sync_engineer_catalog()
        self._update_readiness_view()
        self._sync_workspace_views()

    def _local_provider_bases(self):
        cur_p=self.provider.currentText()
        cur_b=self.base.text().strip()
        lm_b=cur_b if cur_p=='lmstudio' else self._local_provider_state.get('lmstudio',{}).get('base',DEFAULT_LOCAL_PROVIDER_BASES['lmstudio'])
        ol_b=cur_b if cur_p=='ollama' else self._local_provider_state.get('ollama',{}).get('base',DEFAULT_LOCAL_PROVIDER_BASES['ollama'])
        return (lm_b or DEFAULT_LOCAL_PROVIDER_BASES['lmstudio']), (ol_b or DEFAULT_LOCAL_PROVIDER_BASES['ollama'])

    def collect_workspace_warnings(self):
        """Collect real, sanitized workspace warnings & start blockers strictly from live validation/health state.

        Never fabricates warnings, never leaks secrets, and never silences real blockers.
        """
        items=[]
        seen_keys=set()

        def _add(wid,*,severity,category,title,reason,target_window,target_tab,action_label):
            key=(wid,reason)
            if key in seen_keys:
                return
            seen_keys.add(key)
            items.append(dict(
                id=wid,
                severity=severity,
                category=category,
                title=title,
                reason=reason,
                target_window=target_window,
                target_tab=target_tab,
                action_label=action_label,
            ))

        # 1. Local provider endpoint validation (strict LocalModelAdapter check)
        prov=self.provider.currentText()
        base=self.base.text().strip()
        try:
            LocalModelAdapter(prov,base,self.model.text().strip() or 'validation-check')
        except (ValueError,TypeError) as exc:
            _add(
                'invalid_local_origin',
                severity='error',
                category='Yerel Sağlayıcı',
                title=f'Geçersiz yerel sunucu adresi ({prov})',
                reason=str(exc),
                target_window='provider_accounts',
                target_tab=1,
                action_label='Sağlayıcı ve Hesap Yönetimi → Yerel ve Bulut…',
            )

        # 2. Target / analysis settings validation
        t_raw=self.target_edit.text().strip()
        if t_raw and not Path(t_raw).is_file():
            _add(
                'target_missing',
                severity='error',
                category='Analiz Ayarları',
                title='Hedef dosya bulunamadı',
                reason=f'Seçili hedef ikili diskte bulunamadı: {t_raw}',
                target_window='analysis_settings',
                target_tab=0,
                action_label='Analiz Ayarları → Hedef, Amaç ve Ortam…',
            )
        if hasattr(self,'tool_allowlist_group') and self.tool_allowlist_group.isChecked():
            checked_ops=[op for op,cb in self.tool_allowlist_checks.items() if cb.isChecked()]
            if not checked_ops:
                _add(
                    'empty_tool_allowlist',
                    severity='error',
                    category='Analiz Ayarları',
                    title='İzinli araç listesi boş',
                    reason='İzinli analiz araçları kısıtlaması açıkken en az 1 statik araç seçilmelidir.',
                    target_window='analysis_settings',
                    target_tab=1,
                    action_label='Analiz Ayarları → Görev Şartları ve Araçlar…',
                )
        if hasattr(self,'x64dbg_gui_enable') and self.x64dbg_gui_enable.isChecked() and self.lab_selection is None:
            _add(
                'x64dbg_without_lab',
                severity='error',
                category='Analiz Ayarları',
                title='x64dbg GUI için uzak Windows LAB gerekli',
                reason='İnteraktif x64dbg GUI yalnızca seçilmiş Windows LAB üzerinde kullanılabilir.',
                target_window='analysis_settings',
                target_tab=0,
                action_label='Analiz Ayarları → Hedef, Amaç ve Ortam…',
            )

        # 3. Role panel validation & provider/account mismatches (shared typed severity contract)
        if hasattr(self,'role_panel'):
            rp=self.role_panel
            det=rp.validate_local_setup_detailed()
            for idx_i,finding in enumerate(det['findings']):
                iss=finding['message']
                code=finding.get('code') or ''
                sev='warn' if finding.get('severity')=='warn' else 'error'
                if code=='cloud_transfer_consent_denied':
                    tw,tt,al='provider_accounts',1,'Sağlayıcı ve Hesap Yönetimi → Yerel ve Bulut…'
                    cat,ttl='Bulut Veri İzni','Bulut veri aktarım izni kapalı'
                elif code in ('antigravity_expected_account_missing','antigravity_account_blocked'):
                    tw,tt,al='provider_accounts',0,'Sağlayıcı ve Hesap Yönetimi → Antigravity…'
                    cat,ttl='Antigravity Hesabı','Antigravity hesap/oturum engeli'
                elif code=='api_provider_role_blocked':
                    api_tab=getattr(self.provider_accounts_window,'api_provider_tab_index',3)
                    tw,tt,al='provider_accounts',api_tab,'Sağlayıcı ve Hesap Yönetimi → API Sağlayıcıları…'
                    cat,ttl='Dinamik API Sağlayıcı','API sağlayıcı / model engeli'
                elif code in ('api_provider_weights_unverified','api_provider_pricing_unknown','antigravity_model_identity_unverified'):
                    tw,tt,al='role_assignments',0,'Rol ve Model Atamaları → Karar Rolleri…'
                    cat,ttl='Rol Atamaları','Rol / model bilgilendirme uyarısı'
                else:
                    tw,tt,al='role_assignments',0,'Rol ve Model Atamaları → Karar Rolleri…'
                    cat,ttl='Rol Atamaları','Rol / model doğrulama engeli' if sev=='error' else 'Rol / model doğrulama uyarısı'
                _add(
                    f'role_issue_{idx_i}',
                    severity=sev,
                    category=cat,
                    title=ttl,
                    reason=iss,
                    target_window=tw,
                    target_tab=tt,
                    action_label=al,
                )

            # Antigravity explicit session mismatch / reprobe / auth blockers
            exp=rp.selected_antigravity_account()
            ag_st=rp.antigravity_state()
            uses_ag=any(
                row['provider'].currentData()=='antigravity'
                for row in rp.rows.values()
            ) if rp.enabled_box.isChecked() else False
            if isinstance(ag_st,dict):
                st_code=ag_st.get('status')
                if exp is not None and ag_st.get('account_match') is False:
                    _add(
                        'ag_account_mismatch',
                        severity='error',
                        category='Antigravity',
                        title='Antigravity aktif CLI hesabı uyuşmuyor',
                        reason='Seçili beklenen Antigravity hesabı ile aktif agy CLI oturumu farklı; canlı sevk engelli.',
                        target_window='provider_accounts',
                        target_tab=0,
                        action_label='Sağlayıcı ve Hesap Yönetimi → Antigravity…',
                    )
                elif st_code=='reprobe_required':
                    _add(
                        'ag_reprobe_required',
                        severity='error' if uses_ag else 'warn',
                        category='Antigravity',
                        title='Antigravity oturumu yeniden doğrulama bekliyor',
                        reason='Resmi agy oturum terminali açıldıktan sonra "Aktif CLI oturumunu doğrula (0 çağrı)" çalıştırılmalıdır.',
                        target_window='provider_accounts',
                        target_tab=0,
                        action_label='Sağlayıcı ve Hesap Yönetimi → Antigravity…',
                    )
                elif st_code in ('auth_required','quota_exhausted'):
                    _add(
                        f'ag_{st_code}',
                        severity='error' if uses_ag else 'warn',
                        category='Antigravity',
                        title='Antigravity CLI oturumu/kotası hazır değil',
                        reason=ag_st.get('error') or f'Antigravity durumu: {st_code}',
                        target_window='provider_accounts',
                        target_tab=0,
                        action_label='Sağlayıcı ve Hesap Yönetimi → Antigravity…',
                    )

            # LM Studio unreachable/empty notice when single-model local mode is active
            lm_st=rp.lmstudio_state()
            if isinstance(lm_st,dict) and prov=='lmstudio' and not rp.enabled_box.isChecked():
                if lm_st.get('status')=='empty':
                    _add(
                        'lmstudio_empty',
                        severity='warn',
                        category='Yerel Sağlayıcı',
                        title='LM Studio üzerinde yüklü model yok',
                        reason='LM Studio sunucusunda yüklü model bulunamadı (otomatik model yükleme kapalı).',
                        target_window='provider_accounts',
                        target_tab=1,
                        action_label='Sağlayıcı ve Hesap Yönetimi → Yerel ve Bulut…',
                    )
                elif lm_st.get('status')=='error':
                    _add(
                        'lmstudio_error',
                        severity='warn',
                        category='Yerel Sağlayıcı',
                        title='LM Studio sunucusuna erişilemiyor',
                        reason=str(lm_st.get('error') or 'Bağlantı hatası'),
                        target_window='provider_accounts',
                        target_tab=1,
                        action_label='Sağlayıcı ve Hesap Yönetimi → Yerel ve Bulut…',
                    )

            # Dynamic API provider registry diagnostics (read-only, 0 keyring, 0 network)
            try:
                from rea_api_provider_runtime import inspect_api_provider_diagnostics
                api_reg=rp._resolve_api_provider_registry()
                diag=inspect_api_provider_diagnostics(api_reg)
                api_tab=getattr(self.provider_accounts_window,'api_provider_tab_index',3)
                if diag['rebind_required_accounts']:
                    names=', '.join(a['display_label'] for a in diag['rebind_required_accounts'][:3])
                    _add(
                        'api_rebind_required',
                        severity='warn',
                        category='API Sağlayıcıları',
                        title='API hesabı yeniden bağlama (rebind) bekliyor',
                        reason=f'Uç nokta değişikliği sonrası yeniden bağlama gereken hesaplar: {names}.',
                        target_window='provider_accounts',
                        target_tab=api_tab,
                        action_label='Sağlayıcı ve Hesap Yönetimi → API Sağlayıcıları…',
                    )
                if diag['policy_exceeds_remote_capacity_models']:
                    mnames=', '.join(m['raw_model_id'] for m in diag['policy_exceeds_remote_capacity_models'][:3])
                    _add(
                        'api_capacity_conflict',
                        severity='warn',
                        category='API Sağlayıcıları',
                        title='API model politikası uzak kapasiteyi aşıyor',
                        reason=f'Uzak katalog kapasitesi operatör politika sınırının altına düştü: {mnames}.',
                        target_window='provider_accounts',
                        target_tab=api_tab,
                        action_label='Sağlayıcı ve Hesap Yönetimi → API Sağlayıcıları…',
                    )
                if not diag['reconciliation']['all_clean']:
                    _add(
                        'api_reconciliation_pending',
                        severity='warn',
                        category='API Sağlayıcıları',
                        title='Bekleyen API sır uzlaştırma günlüğü',
                        reason=str(diag['reconciliation']['operator_summary']),
                        target_window='provider_accounts',
                        target_tab=api_tab,
                        action_label='Sağlayıcı ve Hesap Yönetimi → API Sağlayıcıları…',
                    )
            except Exception as exc:
                api_tab=getattr(self.provider_accounts_window,'api_provider_tab_index',3)
                _add(
                    'api_registry_error',
                    severity='error',
                    category='API Sağlayıcıları',
                    title='Dinamik API sağlayıcı kaydı okunamadı',
                    reason=f'Kayıt dosyası okunamadı ({type(exc).__name__}); fail-closed koruma etkin.',
                    target_window='provider_accounts',
                    target_tab=api_tab,
                    action_label='Sağlayıcı ve Hesap Yönetimi → API Sağlayıcıları…',
                )

        # 4. Assistant Engineer setup validation when active
        if hasattr(self,'engineer_mode_combo'):
            eng_mode=self.engineer_mode_combo.currentData() or ENGINEER_MODE_OFF
            if eng_mode!=ENGINEER_MODE_OFF:
                if self._selected_engineer_profile() is None:
                    _add(
                        'engineer_no_model',
                        severity='error',
                        category='Yardımcı Mühendis',
                        title='Yardımcı Mühendis için model seçilmedi',
                        reason='Yardımcı Mühendis etkin ancak seçili sağlayıcıda kullanılabilir model yok.',
                        target_window='role_assignments',
                        target_tab=2,
                        action_label='Rol ve Model Atamaları → Yardımcı Mühendis…',
                    )
                elif eng_mode==ENGINEER_MODE_BOUNDED and not self._selected_engineer_operations():
                    _add(
                        'engineer_no_ops',
                        severity='error',
                        category='Yardımcı Mühendis',
                        title='Yardımcı Mühendis izinli işlem seçilmedi',
                        reason='Sınırlı işlem modunda en az bir güvenli statik işlem işaretlenmelidir.',
                        target_window='role_assignments',
                        target_tab=2,
                        action_label='Rol ve Model Atamaları → Yardımcı Mühendis…',
                    )

        return items

    def reset_workspace_layout(self):
        self.geometry_store.reset_all()
        self.geometry_store.apply_to_widget('goal_workspace',self,force_default=True)
        for win in (self.analysis_settings_window,self.role_assignments_window,self.provider_accounts_window):
            win.reset_geometry()

    def _sync_workspace_views(self):
        if not getattr(self,'_workspace_ready',False):
            return
        # Update compact main-workspace summary labels (elided + full tooltips).
        t_raw=self.target_edit.text().strip()
        if t_raw:
            t_path=Path(t_raw)
            self.summary_target_label.setText(f"{t_path.name} ({t_raw})" if t_path.name else t_raw)
            self.summary_target_label.setToolTip(t_raw)
        else:
            self.summary_target_label.setText('Seçilmedi — "Analiz Ayarları…" üzerinden seçin')
        g_raw=self.goal_edit.text().strip()
        self.summary_goal_label.setText(g_raw if g_raw else 'Girilmedi — "Analiz Ayarları…" üzerinden girin')

        ndl=self.native_dispatch_spin.value() if hasattr(self,'native_dispatch_spin') else NATIVE_DISPATCH_DEFAULT
        env_txt=self.lab_status.text().strip() or 'Yerel motor'
        self.summary_env_label.setText(f"{env_txt} · Bütçe {ndl}/{NATIVE_DISPATCH_MAX}")

        if hasattr(self,'role_panel'):
            rp=self.role_panel
            if rp.enabled_box.isChecked():
                role_bits=[]
                for r in ('planner','analyst','analyst-review','critic'):
                    row=rp.rows[r]
                    m_txt=row['model'].currentText() or '—'
                    role_bits.append(f"{r}:{row['provider'].currentData() or '?'}/{m_txt}")
                self.summary_roles_label.setText('Rol Atamaları AÇIK · ' + ' | '.join(role_bits))
            else:
                self.summary_roles_label.setText(
                    f"Tek Model · {self.provider.currentText()}/{self.model.text().strip() or '—'}"
                )
            from rea_antigravity_accounts import format_account_display
            exp=rp.selected_antigravity_account()
            ag_st=rp.antigravity_state()
            exp_s=format_account_display(exp) if exp is not None else 'SEÇİLMEDİ'
            if ag_st is None:
                obs_s='doğrulanmadı (0 çağrı)'
            elif ag_st.get('status')=='reprobe_required':
                obs_s='yeniden doğrulama gerekli'
            elif ag_st.get('status')=='auth_required':
                obs_s='oturum kapalı'
            elif ag_st.get('status')=='quota_exhausted':
                obs_s='kota sınırı (429)'
            elif ag_st.get('account_verified') and ag_st.get('account_masked'):
                obs_sha=ag_st.get('account_sha256')
                if exp is None:
                    match_s='BEKLENEN YOK'
                elif obs_sha and obs_sha==exp['account_sha256']:
                    match_s='EŞLEŞTİ'
                else:
                    match_s='UYUŞMAZLIK'
                obs_s=f"{ag_st.get('account_masked')} [{match_s}]"
            else:
                obs_s=str(ag_st.get('status','doğrulanmadı'))
            self.summary_antigravity_label.setText(f"Beklenen: {exp_s}  |  Fiili agy CLI: {obs_s}")

            busy=self.is_running or self.engineer_running
            locked=busy or self.job_dir is not None
            lock_reason=(
                'Aktif görev çalışıyor: ayarlar ve hesap seçimi kilitli.'
                if busy else
                'Açılmış/başlatılmış kayıt kilitli: ayarlar salt-okunur görüntüleniyor; yeni ayar için "Yeni analiz" başlatın.'
            )
            for win in (self.analysis_settings_window,self.role_assignments_window,self.provider_accounts_window):
                win.set_locked_state(locked,lock_reason if locked else '')
            self.role_assignments_window.refresh_view()
            self.provider_accounts_window.refresh_view()

            # Update interactive readiness / warning badge (UYARI(n) · red blocker vs amber warning vs normal)
            warnings=self.collect_workspace_warnings()
            self._workspace_warnings=warnings
            err_n=sum(1 for w in warnings if w.get('severity')=='error')
            warn_n=len(warnings)-err_n
            if locked:
                pill_txt,pill_style=('ÇALIŞIYOR' if busy else 'KİLİTLİ KAYIT'),'warn'
                pill_tip='Aktif görev veya açılmış kayıt kilitli. Ayrıntılar için tıklayın.'
                pill_acc=f'Çalışma alanı durumu: {pill_txt}'
            elif warnings:
                pill_txt=f'UYARI ({len(warnings)})'
                pill_style='error' if err_n>0 else 'warn'
                preview_lines=[
                    f"Toplam {len(warnings)} kayıt ({err_n} engel, {warn_n} uyarı) — ayrıntılar ve ilgili ayarlara gitmek için tıklayın:"
                ]
                for w_item in warnings[:4]:
                    tag='ENGEL' if w_item.get('severity')=='error' else 'UYARI'
                    preview_lines.append(f"• [{tag}] {w_item.get('title','')}: {str(w_item.get('reason',''))[:120]}")
                if len(warnings)>4:
                    preview_lines.append(f"… ve {len(warnings)-4} kayıt daha.")
                pill_tip='\n'.join(preview_lines)
                pill_acc=f'{pill_txt}: {err_n} kırmızı engel, {warn_n} sarı uyarı. Ayrıntı listesini açmak için tıklayın veya Enter tuşuna basın.'
            elif self.target_edit.text().strip() and self.goal_edit.text().strip():
                pill_txt,pill_style='HAZIR','ok'
                pill_tip='Aktif engel veya uyarı yok (0). Başlatmaya hazır; özet için tıklayabilirsiniz.'
                pill_acc='Çalışma alanı hazır: 0 uyarı'
            else:
                pill_txt,pill_style='HEDEF / AMAÇ BEKLİYOR','neutral'
                pill_tip='Aktif doğrulama engeli yok (0); başlatmak için Analiz Ayarları üzerinden hedef ve amaç girin.'
                pill_acc='Hedef veya analiz amacı bekleniyor: 0 uyarı'
            self.summary_readiness_pill.setText(pill_txt)
            self.summary_readiness_pill.setToolTip(pill_tip)
            self.summary_readiness_pill.setAccessibleName(pill_acc)
            self.summary_readiness_pill.setProperty('pill',pill_style)
            self.summary_readiness_pill.style().unpolish(self.summary_readiness_pill)
            self.summary_readiness_pill.style().polish(self.summary_readiness_pill)
            if hasattr(self,'warnings_dialog') and self.warnings_dialog.isVisible():
                self.warnings_dialog.set_warnings(warnings)

    @staticmethod
    def _valid_lmstudio_base(base):
        if not isinstance(base,str) or not base.strip():return False
        try:
            LocalModelAdapter('lmstudio',base.strip(),'catalog-only')
            return True
        except (ValueError,TypeError):
            return False

    def _set_model_text_programmatic(self,value):
        self._programmatic_model_update=True
        try:self.model.setText(value)
        finally:self._programmatic_model_update=False

    def _set_role_enabled_programmatic(self,checked):
        self._programmatic_role_enable=True
        try:self.role_panel.enabled_box.setChecked(checked)
        finally:self._programmatic_role_enable=False

    def _on_model_text_changed(self,_text):
        cur_p=self.provider.currentText()
        if cur_p in getattr(self,'_local_provider_state',{}):
            self._local_provider_state[cur_p]['model']=self.model.text().strip()
        if not self._programmatic_model_update and not self._restoring_record and self.job_dir is None and not self.is_running:
            self._model_user_edited=True
        self._update_readiness_view()

    def _on_role_enabled_toggled(self,checked):
        if not self._programmatic_role_enable and not self._restoring_record and self.job_dir is None and not self.is_running:
            self._user_role_enabled_override=checked
        self._controls()
        self._update_readiness_view()

    def _on_provider_changed(self,provider):
        prev=getattr(self,'_current_local_provider',None)
        if prev in getattr(self,'_local_provider_state',{}) and prev!=provider:
            cur_b=self.base.text().strip()
            try:
                LocalModelAdapter(prev,cur_b,'validation-check')
                self._local_provider_state[prev]['base']=cur_b
            except (ValueError,TypeError):
                pass
            self._local_provider_state[prev]['model']=self.model.text().strip()
        self._current_local_provider=provider
        target_state=getattr(self,'_local_provider_state',{}).get(
            provider,
            {'base':DEFAULT_LOCAL_PROVIDER_BASES.get(provider,'http://127.0.0.1:1234'),'model':''},
        )
        self.base.blockSignals(True)
        self.base.setText(target_state['base'])
        self.base.blockSignals(False)
        self._set_model_text_programmatic(target_state.get('model',''))
        if self._restoring_record:return
        self._cancel_startup_catalog_refresh()
        if self.job_dir is None and not self.is_running and provider=='lmstudio':
            self._schedule_startup_catalog_refresh()
        self._update_readiness_view()

    def _on_base_changed(self,_text):
        cur_p=self.provider.currentText()
        cur_b=self.base.text().strip()
        if cur_p in getattr(self,'_local_provider_state',{}):
            try:
                LocalModelAdapter(cur_p,cur_b,'validation-check')
                self._local_provider_state[cur_p]['base']=cur_b
            except (ValueError,TypeError):
                pass
        if self._restoring_record:return
        self._cancel_startup_catalog_refresh()
        self._update_readiness_view()

    def _cancel_startup_catalog_refresh(self):
        if hasattr(self,'_startup_refresh_timer'):
            self._startup_refresh_timer.stop()
        if hasattr(self,'role_panel'):
            self.role_panel.invalidate_lmstudio_refresh()

    def _schedule_startup_catalog_refresh(self):
        if not hasattr(self,'_startup_refresh_timer'):return
        self._startup_refresh_timer.stop()
        if self._workspace_suspended:return
        if self._restoring_record or self.is_running or self.job_dir is not None:return
        if hasattr(self,'role_panel') and self.role_panel.locked:return
        if self.provider.currentText()!='lmstudio':return
        if not self._valid_lmstudio_base(self.base.text().strip()):return
        self._startup_refresh_timer.start(0)

    def _auto_refresh_loaded_catalog(self):
        if self._workspace_suspended:return
        if self._restoring_record or self.is_running or self.job_dir is not None:return
        if hasattr(self,'role_panel') and self.role_panel.locked:return
        if self.provider.currentText()!='lmstudio':return
        if not self._valid_lmstudio_base(self.base.text().strip()):return
        self.role_panel.refresh(auto=True)

    def _on_lmstudio_pre_apply(self,loaded_entries,base,auto):
        if self._restoring_record or self.is_running or self.job_dir is not None or self.role_panel.locked:return
        if self.provider.currentText()!='lmstudio' or self.base.text().strip()!=base:return
        if not loaded_entries:return
        if not self.model.text().strip() and not self._model_user_edited:
            # First already-loaded instance in local_catalog(base) order; no hardcoded model priority.
            self._set_model_text_programmatic(loaded_entries[0]['profile']['model'])

    def _on_lmstudio_post_apply(self,outcome):
        if self._restoring_record or self.is_running or self.job_dir is not None or self.role_panel.locked:return
        if outcome.get('status')=='loaded' and outcome.get('matched'):
            if (self._user_role_enabled_override is None
                    and self.routing_policy is None
                    and not self.cloud_model.text().strip()
                    and not self.ida_procedure.text().strip()):
                self._set_role_enabled_programmatic(True)
                self._controls()

    @property
    def engineer_running(self):
        return hasattr(self,'engineer_process') and self.engineer_process.state()!=QProcess.NotRunning

    def _managed_workspace_windows(self):
        return (self.analysis_settings_window,self.role_assignments_window,
                self.provider_accounts_window,self.warnings_dialog)

    def _suspend_workspace(self):
        self._workspace_suspended=True
        self.geometry_store.save_window('goal_workspace',self)
        self._startup_refresh_timer.stop()
        self.role_panel.cancel_pending_actions()
        self.provider_accounts_window.api_provider_panel.cancel_pending_requests()
        for dialog in self.findChildren(QDialog):
            if dialog.isVisible() and dialog.isModal():
                dialog.reject()
        for window in self._managed_workspace_windows():
            if window.isVisible():
                window.close()

    def _stop_engineer_on_close(self,wait_ms):
        if self.engineer_running:
            self.engineer_process.terminate()
            return self.engineer_process.waitForFinished(wait_ms)
        return True

    def shutdown(self,wait_ms=2000):
        """Permanently retire this workspace after its owned operations have settled."""
        if self._disposed:return True
        if self.is_running:
            self.pause()
            return False
        if not self._stop_engineer_on_close(wait_ms):return False
        self._suspend_workspace()
        api_panel=self.provider_accounts_window.api_provider_panel
        workers=(*self.role_panel.pending_workers(),*api_panel.pending_workers())
        deadline=time.monotonic()+wait_ms/1000
        for worker in workers:
            remaining=-1 if wait_ms<0 else max(0,int((deadline-time.monotonic())*1000))
            if not worker.wait(remaining):
                self._workspace_suspended=not self.isVisible()
                self.status_label.setText('Çalışma alanı işlemleri kapanıyor. Tamamlanınca yeniden kapatın.')
                return False
        self._disposed=True
        self.role_panel.shutdown()
        api_panel.shutdown()
        self.privilege_panel.close_resources()
        for window in self._managed_workspace_windows():
            window.force_close_for_shutdown()
        self.hide()
        return True

    def _on_application_quit(self):
        if self.is_running:
            self.pause()
            self.process.waitForFinished(-1)
        self.shutdown(wait_ms=-1)

    def reject(self):
        self.close()

    def closeEvent(self,event):
        if self.is_running:
            super().closeEvent(event)
            return
        if self._reuse_on_close and not self._disposed:
            if not self._stop_engineer_on_close(2000):
                event.ignore()
                return
            try:
                self.privilege_panel.revoke_workspace_grants()
            except (OSError,sqlite3.Error):
                self.status_label.setText('Çalışma alanı yetki denetimi tamamlanamadı. Kapatmayı yeniden deneyin.')
                event.ignore()
                return
            self._suspend_workspace()
        elif not self.shutdown():
            event.ignore()
            return
        super().closeEvent(event)

    def attach_lab_client(self, lab_client):
        """Attach an authenticated LAB Worker client to the active GUI privilege runtime bridge."""
        return self.privilege_bridge.attach_lab_client(lab_client)

    def detach_lab_client(self):
        """Detach the LAB Worker client and clear its live capability trust pins from the GUI panel."""
        return self.privilege_bridge.detach_lab_client()

    def load_lab_network_isolation_artifacts(
        self,
        *,
        public_key_path,
        receipt_path,
        expected_pubkey_sha256=None,
        expected_network_perimeter_id=None,
        expected_proxmox_mgmt_cidr=None,
        expected_measurer_pubkey_sha256=None,
        require_live_probe=None,
        now=None,
    ):
        """Read-only opt-in loading of operator-chosen verifier PEM + signed receipt into PrivilegeGrantsPanel.

        NEVER automatically enables `Seçili LAB'da Tam Yetki`; operator confirmation stays strictly separate.
        """
        res = self.privilege_panel.load_network_isolation_trust_artifacts(
            public_key_path=public_key_path,
            receipt_path=receipt_path,
            expected_pubkey_sha256=expected_pubkey_sha256,
            expected_network_perimeter_id=expected_network_perimeter_id,
            expected_proxmox_mgmt_cidr=expected_proxmox_mgmt_cidr,
            expected_measurer_pubkey_sha256=expected_measurer_pubkey_sha256,
            require_live_probe=require_live_probe,
            now=now,
        )
        self._update_readiness_view()
        self._controls()
        return res

    def clear_lab_network_isolation_artifacts(self):
        """Clear loaded verifier PEM & signed receipt from PrivilegeGrantsPanel without enabling any grant."""
        self.privilege_panel.clear_network_isolation_trust_artifacts()
        self._update_readiness_view()
        self._controls()

    def execute_authorized_lab_guest_action(self, operation, parameters, *, task_id=None, lab_client=None, coordinator=None):
        """Execute a real Worker-enforced `lab.guest.*` operation gated by the GUI panel's active LAB grant."""
        return self.privilege_bridge.execute_lab_guest_action(
            operation, parameters, lab_client=lab_client, task_id=task_id, coordinator=coordinator,
        )

    def build_authorized_lab_intervention_tools(self, enrollment_path, binding, base_tools=None, **kwargs):
        """Construct `LabInterventionTools` bound to the GUI panel's active `lab_full_authority` grant."""
        return self.privilege_bridge.build_lab_intervention_tools(
            enrollment_path, binding, base_tools=base_tools, **kwargs,
        )

    def submit_engineer_dev_request(self, *, proposed_feature_or_fix, reason, intended_workspace,
                                    proposed_files, scope_summary, requested_by='assistant-engineer'):
        """Record a Yardımcı Mühendis development need in durable audit & show GUI banner (never self-approves)."""
        return self.privilege_bridge.submit_engineer_dev_request(
            proposed_feature_or_fix=proposed_feature_or_fix,
            reason=reason,
            intended_workspace=intended_workspace,
            proposed_files=proposed_files,
            scope_summary=scope_summary,
            requested_by=requested_by,
        )

    def execute_authorized_self_dev_edit(self, rel_path, content=None, *, op='write'):
        """Execute a real isolated self-dev source edit gated by the GUI panel's active Self-Dev grant."""
        return self.privilege_bridge.execute_self_dev_edit(rel_path, content, op=op)

    def execute_authorized_self_dev_command(self, argv, *, cwd_rel='', timeout_seconds=30):
        """Execute a real bubblewrap-sandboxed build/test command gated by the GUI panel's active Self-Dev grant."""
        return self.privilege_bridge.execute_self_dev_command(
            argv, cwd_rel=cwd_rel, timeout_seconds=timeout_seconds,
        )

    def request_authorized_self_dev_promotion(self, destination_root, *, promotion_action='merge_to_main',
                                              separate_promotion_approval=None):
        """Gate self-dev promotion separately from the GUI Self-Dev checkbox."""
        return self.privilege_bridge.request_self_dev_promotion(
            destination_root,
            promotion_action=promotion_action,
            separate_promotion_approval=separate_promotion_approval,
        )

    def _sync_privilege_target_context(self):
        if not hasattr(self,'privilege_panel'):
            return
        raw=self.target_edit.text().strip()
        digest=None
        if raw:
            try:
                p=Path(raw)
                if p.is_file() and not p.is_symlink() and p.stat().st_size<=128*1024*1024:
                    from rea_analysis import digest_file
                    digest=digest_file(p)
            except OSError:
                digest=None
        if self.job_dir is not None and self.state_path is not None and self.run_id:
            run_state=self.snapshot.get('state') if isinstance(self.snapshot,dict) else 'waiting'
            self.privilege_panel.bind_durable_run(
                job_dir=self.job_dir,
                state_path=self.state_path,
                run_id=self.run_id,
                target_sha256=digest,
                run_state=run_state,
            )
        else:
            self.privilege_panel.set_task_context(
                run_id=self.run_id,
                target_sha256=digest,
                run_state='unstarted',
            )

    def _controls(self):
        super()._controls()
        if hasattr(self,'provider'):
            busy=self.is_running or self.engineer_running
            if busy:
                self.start_button.setEnabled(False)
                self.resume_button.setEnabled(False)
                self.open_button.setEnabled(False)
                self.new_button.setEnabled(False)
            assigned=hasattr(self,'role_panel') and self.role_panel.enabled_box.isChecked()
            if hasattr(self,'role_panel'):self.role_panel.set_locked(busy or self.job_dir is not None)
            self.task_form.set_locked(busy or self.job_dir is not None)
            self.cloud_model.setEnabled(not busy and self.job_dir is None and self.routing_policy is None)
            for widget in (self.provider,self.base,self.model,self.policy_button,self.policy_clear,self.contract_edit,self.contract_button):widget.setEnabled(not busy and self.job_dir is None)
            if assigned:
                for widget in (self.cloud_model,self.policy_button,self.policy_clear):widget.setEnabled(False)
            editable=not busy and self.job_dir is None
            self.lab_choose.setEnabled(editable)
            self.lab_clear.setEnabled(editable and self.lab_selection is not None)
            gos = getattr(self, 'lab_guest_os', None)
            is_linux_lab = isinstance(gos, dict) and gos.get('family') == 'linux'
            self.ida_procedure.setEnabled(editable and self.lab_ida_profile is not None and not is_linux_lab)
            self.ida_open.setEnabled(editable and self.lab_ida_profile is not None and not is_linux_lab)
            gui_supported=isinstance(getattr(self,'lab_x64dbg_gui',None),dict) and bool(self.lab_x64dbg_gui.get('supported'))
            self.x64dbg_gui_enable.setEnabled(editable and self.lab_selection is not None and not is_linux_lab and (gui_supported or self.x64dbg_gui_enable.isChecked()))
            if self.lab_selection is not None:
                self.engine_edit.setReadOnly(True)
                self.browse_engine.setEnabled(False)
                for widget in (self.cloud_model,self.policy_button,self.policy_clear):widget.setEnabled(False)
            if hasattr(self,'native_dispatch_spin'):
                self.native_dispatch_spin.setEnabled(editable)
            if hasattr(self,'tool_allowlist_group'):
                self.tool_allowlist_group.setEnabled(editable)
            if hasattr(self,'codex_intervention_box'):
                gw_avail=bool(getattr(self,'codex_gateway_status',{}).get('gateway_available'))
                self.codex_intervention_box.setEnabled(editable and gw_avail)
            if hasattr(self,'engineer_mode_combo'):
                eng_mode=self.engineer_mode_combo.currentData()
                eng_active=eng_mode in (ENGINEER_MODE_REVIEW,ENGINEER_MODE_BOUNDED,ENGINEER_MODE_SCOPED_EDIT)
                is_scoped_edit=(eng_mode==ENGINEER_MODE_SCOPED_EDIT)
                self.engineer_mode_combo.setEnabled(editable)
                self.engineer_provider_combo.setEnabled(editable and eng_active)
                self.engineer_model_combo.setEnabled(editable and eng_active)
                self.engineer_max_invocations_spin.setEnabled(editable and eng_active)
                self.engineer_max_actions_spin.setEnabled(editable and eng_mode in (ENGINEER_MODE_BOUNDED,ENGINEER_MODE_SCOPED_EDIT))
                for cb in getattr(self,'engineer_ops_checks',{}).values():
                    cb.setEnabled(editable and eng_mode==ENGINEER_MODE_BOUNDED)
                if hasattr(self,'engineer_source_container'):
                    self.engineer_project_kind_combo.setEnabled(editable and is_scoped_edit)
                    self.engineer_confirm_dev_box.setEnabled(editable and is_scoped_edit)
                    self.engineer_source_root_edit.setEnabled(editable and is_scoped_edit)
                    self.engineer_source_browse_btn.setEnabled(editable and is_scoped_edit)
                    self.engineer_allowed_files_edit.setEnabled(editable and is_scoped_edit)
                    self.engineer_files_browse_btn.setEnabled(editable and is_scoped_edit)
            if hasattr(self,'engineer_invoke_button'):
                run_state=self.snapshot.get('state') if isinstance(self.snapshot,dict) else None
                has_eng_pol=bool(
                    self.record and isinstance(self.record.get('engineer_policy'),dict)
                    and self.record['engineer_policy'].get('mode') in (ENGINEER_MODE_REVIEW,ENGINEER_MODE_BOUNDED,ENGINEER_MODE_SCOPED_EDIT)
                )
                can_eng_step=(
                    not busy and self.job_dir is not None and bool(self.run_id)
                    and has_eng_pol
                    and not getattr(self,'_state_corrupted',False)
                    and run_state in ('waiting','paused','approval_required','failed')
                )
                self.engineer_invoke_button.setEnabled(can_eng_step)
                self.engineer_reassign_button.setEnabled(can_eng_step)
                self._update_engineer_action_buttons()
            if hasattr(self,'safe_pause_button'):
                can_safe_pause=(
                    self.is_running and bool(self.run_id)
                    and not self._stopping
                    and not getattr(self,'_safe_pause_requested',False)
                )
                self.safe_pause_button.setEnabled(can_safe_pause)
            if hasattr(self,'cancel_button'):
                can_cancel=(self.job_dir is not None and bool(self.run_id)
                            and not getattr(self,'_state_corrupted',False)
                            and (self.snapshot is None or self.snapshot.get('state') not in ('completed','cancelled')))
                self.cancel_button.setEnabled(can_cancel)
            if getattr(self,'_state_corrupted',False) or (self.snapshot and self.snapshot.get('state')=='cancelled'):
                self.resume_button.setEnabled(False)
            if hasattr(self,'reassign_role_button'):
                can_reassign=(self.job_dir is not None and bool(self.run_id)
                              and bool(self.record and 'role_policy' in self.record)
                              and bool(self.snapshot and self.snapshot.get('state') not in ('completed','cancelled')))
                self.reassign_role_button.setEnabled(can_reassign)
            self._sync_workspace_views()

    def _choose_lab(self):
        tstore=getattr(self.privilege_panel,'trust_store',None) if hasattr(self,'privilege_panel') else None
        dialog=LabDialog(self._active_dialog_parent(self.lab_choose),choose=True,trust_store=tstore)
        if dialog.exec_():
            self._set_lab(dict(profile=dialog.checked['profile'],binding=dialog.binding),
                          dialog.ida,dialog.lab_tools,dialog.x64dbg_gui,
                          hypervisor=dialog.hypervisor_context,guest_os=dialog.guest_os_context)

    def _set_lab(self, selection, ida=None, lab_tools=None, x64dbg_gui=None, hypervisor=None, guest_os=None, lab_authority_mode=None):
        self.lab_selection=selection
        self.lab_ida_profile=ida
        self.lab_discovered_tools=lab_tools
        self.lab_x64dbg_gui=x64dbg_gui
        self.lab_hypervisor=hypervisor if selection is not None else None
        self.lab_guest_os=guest_os if selection is not None else None
        if self.job_dir is None:
            self.ida_procedure.clear()
            self.ida_open.setChecked(False)
            self.x64dbg_gui_enable.setChecked(False)
        label='Yerel motor'
        if selection is not None:
            binding=selection.get('binding') if isinstance(selection,dict) else {}
            if not isinstance(binding,dict):
                binding={}
            worker=binding.get('worker') if isinstance(binding.get('worker'),dict) else {}
            os_disp = worker.get('os','?')
            if isinstance(guest_os, dict) and guest_os.get('trusted'):
                from rea_lab_os_context import format_guest_os_summary
                os_disp = format_guest_os_summary(guest_os)
            lab_id_disp=binding.get('lab_id') or binding.get('id') or '?'
            label='LAB '+str(lab_id_disp)+' · '+str(os_disp)
            if isinstance(hypervisor,dict) and hypervisor.get('provider')=='proxmox':
                label+=f" · Proxmox {hypervisor.get('node','?')}/{hypervisor.get('vmid','?')}"
            if ida:label+=' · IDA MCP'
            if isinstance(lab_tools,dict) and lab_tools.get('supported'):
                label+=f" · {len(lab_tools.get('available') or ())} araç"
            if isinstance(x64dbg_gui,dict) and x64dbg_gui.get('supported'):
                label+=' · x64dbg GUI hazır' if x64dbg_gui.get('gui_ready') else ' · x64dbg GUI kilitli/engelli'
        self.lab_status.setText(label)
        if hasattr(self,'role_panel'):
            self.role_panel.set_lab_context(selection,ida=ida,lab_tools=lab_tools,x64dbg_gui=x64dbg_gui,
                                            hypervisor=self.lab_hypervisor,guest_os=self.lab_guest_os)
        if hasattr(self,'privilege_panel'):
            self.privilege_panel.set_lab_context(
                selection,guest_os=self.lab_guest_os,hypervisor=self.lab_hypervisor,
                lab_authority_mode=lab_authority_mode,
            )
        self._update_tool_allowlist_note()
        self._controls()

    def _on_role_panel_readiness_changed(self):
        if getattr(self,'_syncing_engineer',False):
            return
        self._sync_engineer_catalog()
        self._update_readiness_view()

    def _sync_engineer_catalog(self):
        if not hasattr(self,'engineer_provider_combo') or not hasattr(self,'role_panel'):
            return
        if self.job_dir is not None or self.is_running or self.engineer_running or getattr(self,'_syncing_engineer',False):
            return
        self._syncing_engineer=True
        try:
            prev_prov=self.engineer_provider_combo.currentData()
            prev_key=self.engineer_model_combo.currentData()
            cat=self.role_panel.catalog
            self.engineer_provider_combo.blockSignals(True)
            self.engineer_provider_combo.clear()
            for key,label in (
                ('lmstudio','LM Studio (yerel)'),
                ('chatgpt','ChatGPT OAuth (bulut)'),
                ('gemini','Gemini REST API (bulut)'),
                ('antigravity','Antigravity MCP (bulut)'),
                ('api_provider','API Sağlayıcı (OpenAI-Uyumlu)'),
                ('ollama','Ollama (yerel)'),
            ):
                if key=='lmstudio' or any(e['profile']['provider']==key for e in cat.values()):
                    self.engineer_provider_combo.addItem(label,key)
            idx_p=self.engineer_provider_combo.findData(prev_prov)
            self.engineer_provider_combo.setCurrentIndex(max(0,idx_p))
            self.engineer_provider_combo.blockSignals(False)
            self._populate_engineer_models(selected_key=prev_key)
        finally:
            self._syncing_engineer=False

    def _populate_engineer_models(self,*,selected_key=None):
        if not hasattr(self,'engineer_model_combo') or not hasattr(self,'role_panel'):
            return
        prov=self.engineer_provider_combo.currentData()
        prev=selected_key if selected_key is not None else self.engineer_model_combo.currentData()
        self.engineer_model_combo.blockSignals(True)
        self.engineer_model_combo.clear()
        for key,entry in self.role_panel.catalog.items():
            if entry['profile']['provider']==prov:
                self.engineer_model_combo.addItem(self.role_panel._entry_model_combo_label(entry),key)
                self.engineer_model_combo.setItemData(self.engineer_model_combo.count()-1,entry['label'],Qt.ToolTipRole)
        if self.engineer_model_combo.count()==0:
            self.engineer_model_combo.addItem('— Kullanılabilir yüklü/doğrulanmış model yok —',None)
            self.engineer_model_combo.setCurrentIndex(0)
        else:
            idx=self.engineer_model_combo.findData(prev)
            self.engineer_model_combo.setCurrentIndex(idx if idx>=0 else 0)
        self.engineer_model_combo.blockSignals(False)
        self._on_engineer_setup_changed()

    def _on_engineer_provider_changed(self):
        self._populate_engineer_models()

    def _selected_engineer_profile(self):
        if not hasattr(self,'engineer_model_combo') or not hasattr(self,'role_panel'):
            return None
        key=self.engineer_model_combo.currentData()
        entry=self.role_panel.catalog.get(key) if key is not None else None
        prof=copy.deepcopy(entry['profile']) if isinstance(entry,dict) and isinstance(entry.get('profile'),dict) else None
        if isinstance(prof,dict) and prof.get('provider')=='antigravity':
            exp=self.role_panel.selected_antigravity_account()
            if exp is not None:
                try:
                    prof=self.role_panel.bind_antigravity_profile(prof)
                except ValueError:
                    pass
            elif 'expected_account' in prof:
                prof.pop('expected_account',None)
        return prof

    def _selected_engineer_operations(self):
        return sorted(op for op,cb in getattr(self,'engineer_ops_checks',{}).items() if cb.isChecked())

    def _selected_engineer_allowed_files(self):
        if not hasattr(self,'engineer_allowed_files_edit'):
            return []
        raw=self.engineer_allowed_files_edit.text().strip()
        if not raw:
            return []
        return [part.strip() for part in raw.split(',') if part.strip()]

    def _on_engineer_project_kind_changed(self):
        if not hasattr(self,'engineer_project_kind_combo'):
            return
        kind=self.engineer_project_kind_combo.currentData()
        is_dev=(kind==PROJECT_KIND_ANKARE_DEV)
        self.engineer_confirm_dev_box.setVisible(is_dev)
        if not is_dev:
            self.engineer_confirm_dev_box.setChecked(False)
            if self.engineer_source_root_edit.text().strip()==str(ANKARE_DEV_REPO_ROOT):
                self.engineer_source_root_edit.clear()
        else:
            if not self.engineer_source_root_edit.text().strip():
                self.engineer_source_root_edit.setText(str(ANKARE_DEV_REPO_ROOT))
        self._on_engineer_setup_changed()

    def _browse_engineer_source_root(self):
        path=QFileDialog.getExistingDirectory(self._active_dialog_parent(self.engineer_source_browse_btn),'Kaynak proje kök dizinini seçin (yalnız izole scratch)')
        if path:
            self.engineer_source_root_edit.setText(path)

    def _browse_engineer_source_files(self):
        base_str=self.engineer_source_root_edit.text().strip()
        if not base_str or not Path(base_str).is_dir():
            self.status_label.setText('Önce geçerli bir kaynak proje dizini seçin.')
            return
        files,_=QFileDialog.getOpenFileNames(self._active_dialog_parent(self.engineer_files_browse_btn),'İzinli kaynak dosyalarını seçin',base_str)
        if not files:
            return
        base_p=Path(base_str).resolve()
        cur=list(self._selected_engineer_allowed_files())
        for f in files:
            try:
                rel=Path(f).resolve().relative_to(base_p).as_posix()
                if rel not in cur:
                    cur.append(rel)
            except ValueError:
                self.status_label.setText('Seçilen dosya kaynak proje kök dizini dışında; atlandı.')
        self.engineer_allowed_files_edit.setText(', '.join(cur))

    def _engineer_status_summary(self):
        if not hasattr(self,'engineer_mode_combo'):
            return {'mode':ENGINEER_MODE_OFF}
        mode=self.engineer_mode_combo.currentData() or ENGINEER_MODE_OFF
        prof=self._selected_engineer_profile()
        model_label=(f"{prof['provider']}/{prof['model']}" if prof else 'model seçilmedi')
        ops=self._selected_engineer_operations() if mode==ENGINEER_MODE_BOUNDED else []
        out={'mode':mode,'model_label':model_label,'allowed_operations':ops}
        if mode==ENGINEER_MODE_SCOPED_EDIT and hasattr(self,'engineer_project_kind_combo'):
            out['project_kind']=self.engineer_project_kind_combo.currentData()
            out['allowed_files']=self._selected_engineer_allowed_files()
        return out

    def _on_engineer_setup_changed(self):
        if not hasattr(self,'engineer_mode_combo'):
            return
        mode=self.engineer_mode_combo.currentData() or ENGINEER_MODE_OFF
        meta=ENGINEER_MODES.get(mode,ENGINEER_MODES[ENGINEER_MODE_OFF])
        is_scoped=(mode==ENGINEER_MODE_SCOPED_EDIT)
        if hasattr(self,'engineer_ops_container'):
            self.engineer_ops_container.setVisible(mode==ENGINEER_MODE_BOUNDED)
        if hasattr(self,'engineer_source_container'):
            self.engineer_source_container.setVisible(is_scoped)
            if is_scoped:
                is_dev=(self.engineer_project_kind_combo.currentData()==PROJECT_KIND_ANKARE_DEV)
                self.engineer_confirm_dev_box.setVisible(is_dev)
        prof=self._selected_engineer_profile()
        eng_key=self.engineer_model_combo.currentData() if hasattr(self,'engineer_model_combo') else None
        eng_entry=self.role_panel.catalog.get(eng_key) if (eng_key is not None and hasattr(self,'role_panel')) else None
        eng_meta=eng_entry.get('metadata') if isinstance(eng_entry,dict) else None
        transfer=self.role_panel._transfer_grants() if hasattr(self,'role_panel') else {}
        from rea_role_policy import profile_capability_summary
        cap=profile_capability_summary(prof,entry_metadata=eng_meta,transfer=transfer)
        if hasattr(self,'engineer_thinking_label'):
            self.engineer_thinking_label.setText(f"Thinking: {cap.get('thinking_label','Kapalı')}")
            self.engineer_thinking_label.setToolTip(cap.get('thinking_reason',''))
        notes=[meta['scope_disclosure']]
        if mode in (ENGINEER_MODE_REVIEW,ENGINEER_MODE_BOUNDED,ENGINEER_MODE_SCOPED_EDIT):
            if prof is None:
                notes.append('UYARI: Seçili sağlayıcıda yüklü/doğrulanmış model yok (otomatik model yüklenmez).')
            else:
                notes.append(
                    f"Seçili model: {prof['provider']}/{prof['model']} · Bağlam={cap.get('context')} · "
                    f"Kuant.={cap.get('quantization')} · Sözleşme={cap.get('wire_contract')} · "
                    'Otomatik geçiş=KAPALI (429/401/403/zaman aşımında durur).'
                )
                if cap.get('warnings'):
                    notes.append('Uyarılar: ' + ' | '.join(cap['warnings']))
            if mode==ENGINEER_MODE_BOUNDED:
                ops=self._selected_engineer_operations()
                notes.append('İzinli sınırlı işlemler: ' + (', '.join(ops) if ops else 'SEÇİLMEDİ (en az 1 gerekli)'))
            elif is_scoped:
                pk=self.engineer_project_kind_combo.currentData()
                src_txt=self.engineer_source_root_edit.text().strip() or '(seçilmedi)'
                fls=self._selected_engineer_allowed_files()
                notes.append(
                    f"Kaynak hedef: {pk} · Dizin={src_txt} · İzinli dosyalar={', '.join(fls) if fls else '(en az 1 gerekli)'} "
                    '· Yazmalar YALNIZ izole scratch kopyasına yapılır (canlıya aktarma KAPALI).'
                )
        if hasattr(self,'engineer_scope_label'):
            self.engineer_scope_label.setText('\n'.join(notes))
        busy=self.is_running or self.engineer_running
        editable=not busy and self.job_dir is None
        eng_active=mode in (ENGINEER_MODE_REVIEW,ENGINEER_MODE_BOUNDED,ENGINEER_MODE_SCOPED_EDIT)
        self.engineer_mode_combo.setEnabled(editable)
        self.engineer_provider_combo.setEnabled(editable and eng_active)
        self.engineer_model_combo.setEnabled(editable and eng_active)
        self.engineer_max_invocations_spin.setEnabled(editable and eng_active)
        self.engineer_max_actions_spin.setEnabled(editable and mode in (ENGINEER_MODE_BOUNDED,ENGINEER_MODE_SCOPED_EDIT))
        for cb in getattr(self,'engineer_ops_checks',{}).values():
            cb.setEnabled(editable and mode==ENGINEER_MODE_BOUNDED)
        if hasattr(self,'engineer_source_container'):
            self.engineer_project_kind_combo.setEnabled(editable and is_scoped)
            self.engineer_confirm_dev_box.setEnabled(editable and is_scoped)
            self.engineer_source_root_edit.setEnabled(editable and is_scoped)
            self.engineer_source_browse_btn.setEnabled(editable and is_scoped)
            self.engineer_allowed_files_edit.setEnabled(editable and is_scoped)
            self.engineer_files_browse_btn.setEnabled(editable and is_scoped)
        self._update_readiness_view()

    def _inspect_engineer_providers_dialog(self):
        lm_base,ol_base=self._local_provider_bases()
        matrix=probe_engineer_providers(
            lmstudio_base=lm_base,
            lmstudio_state=self.role_panel.lmstudio_state(),
            ollama_base=ol_base,
            auth_directory=self.role_panel.auth_directory,
            transfer=self.role_panel._transfer_grants(),
            antigravity_state=self.role_panel.antigravity_state(),
            antigravity_expected_account=self.role_panel.selected_antigravity_account(),
            api_provider_registry=self.role_panel._resolve_api_provider_registry(),
        )
        dlg=QDialog(self._active_dialog_parent(self.engineer_providers_button))
        dlg.setWindowTitle('Yardımcı Mühendis Sağlayıcı ve Mod Durumu (Salt-Okunur · Sır Gösterilmez)')
        dlg.resize(780,520)
        lay=QVBoxLayout(dlg)
        info=QLabel(
            'Yardımcı Mühendis, 4 analiz rolünden (planner, analyst, analyst-review, critic) bağımsızdır ve '
            'model çalışma zamanına SIFIR araç verir. Otomatik model geçişi kapalıdır; Codex/Bican ayrı ve kapalıdır.'
        )
        info.setWordWrap(True);info.setTextFormat(Qt.PlainText);lay.addWidget(info)
        view=QPlainTextEdit();view.setReadOnly(True)
        lines=['=== MODLAR ===']
        for m_id in ALL_ENGINEER_MODES:
            m=matrix['modes'][m_id]
            en='ETKİN' if m['enabled'] else f"DEVRE DIŞI (bilet: {m['deferred_ticket']})"
            lines.append(f"  • {m['label']} [{en}]: {m['scope_disclosure']}")
        lines.append('')
        lines.append('=== SAĞLAYICI UYGUNLUK MATRİSİ (0 faturalandırılabilir çağrı, 0 sır okuması) ===')
        for p_key in ('lmstudio','chatgpt','gemini','antigravity','api_provider','ollama','codex_bican'):
            p=matrix['providers'].get(p_key) or {}
            lines.append(
                f"  • {p_key.upper()} ({p.get('kind','?')}): durum={p.get('state','?')} · "
                f"uygun={p.get('eligible_for_engineer')} · sıfır_doğal_araç={p.get('zero_ambient_tools')} · "
                f"bulut_izni_gerekli={p.get('requires_cloud_consent')}"
            )
            if p_key=='antigravity':
                cnt_s=(f" · katalog={format_antigravity_catalog_counts(p)}"
                       if isinstance(p.get('models_count'),int) else '')
                ver_s=f" v{p['cli_version']}" if p.get('cli_version') else ''
                lines.append(
                    f"      CLI: agy{ver_s} · köprü={p.get('bridge_version','?')}#{p.get('bridge_sha256') or '—'} "
                    f"· ortam={p.get('env_isolation','—')}{cnt_s} · actual_model_verified=False"
                )
            lines.append(f"      Sözleşme: {p.get('wire_contract','—')} · Thinking: {p.get('thinking_note','—')}")
            lines.append(f"      Not: {p.get('onboarding','')}")
        view.setPlainText('\n'.join(lines))
        lay.addWidget(view,1)
        btns=QDialogButtonBox(QDialogButtonBox.Close)
        btns.rejected.connect(dlg.reject)
        lay.addWidget(btns)
        dlg.exec_()

    def _build_engineer_policy_for_start(self,target_digest,allowed_tools,*,scratch_root=None):
        if not hasattr(self,'engineer_mode_combo'):
            return None
        mode=self.engineer_mode_combo.currentData() or ENGINEER_MODE_OFF
        if mode==ENGINEER_MODE_OFF:
            return None
        prof=self._selected_engineer_profile()
        if isinstance(prof,dict) and prof.get('provider')=='antigravity':
            prof=self.role_panel.bind_antigravity_profile(prof)
        transfer=self.role_panel._transfer_grants() if hasattr(self,'role_panel') else {}
        ops=self._selected_engineer_operations() if mode==ENGINEER_MODE_BOUNDED else []
        source_edit_cfg=None
        if mode==ENGINEER_MODE_SCOPED_EDIT:
            pk=self.engineer_project_kind_combo.currentData()
            allow_dev=(pk==PROJECT_KIND_ANKARE_DEV and self.engineer_confirm_dev_box.isChecked())
            source_edit_cfg=build_source_edit_config(
                self.engineer_source_root_edit.text().strip(),
                self._selected_engineer_allowed_files(),
                scratch_root,
                project_kind=pk,
                allow_ankare_dev=allow_dev,
                allow_promotion=False,
            )
        pol=default_engineer_policy(
            target_digest,
            mode=mode,
            profile=prof,
            transfer=transfer,
            allowed_operations=ops,
            max_invocations=self.engineer_max_invocations_spin.value(),
            max_executed_actions=(
                self.engineer_max_actions_spin.value()
                if mode in (ENGINEER_MODE_BOUNDED,ENGINEER_MODE_SCOPED_EDIT) else 0
            ),
            source_edit=source_edit_cfg,
        )
        return validate_engineer_policy(
            pol,
            target_sha256=target_digest,
            allowed_tools=allowed_tools,
            lab_guest_os=getattr(self,'lab_guest_os',None),
            lab_selected=self.lab_selection is not None,
        )

    def _engineer_command(self,argv):
        return sys.executable,['-E','-s','-B',str(Path(__file__).with_name('rea_engineer_cli.py')),*argv]

    def _drain_engineer(self):
        self._engineer_output+=bytes(self.engineer_process.readAllStandardOutput())
        self._engineer_errors+=bytes(self.engineer_process.readAllStandardError())

    def _engineer_process_error(self,error):
        self._drain_engineer()
        self.engineer_action_status.setText(f'Yardımcı Mühendis işlem hatası: {error}')
        self._controls()

    def _engineer_finished(self,code,status):
        self._drain_engineer()
        op_kind=self._engineer_op_kind
        self._engineer_op_kind=None
        self._refresh()
        if status==QProcess.CrashExit:
            self.engineer_action_status.setText('Yardımcı Mühendis işlemi kesildi; kalıcı kayıt korundu.')
        elif code!=0:
            err_txt=self._engineer_errors.decode(errors='replace').strip()
            msg=err_txt
            try:
                parsed=json.loads(err_txt)
                if isinstance(parsed,dict) and parsed.get('error'):
                    msg=f"{parsed.get('error_type','Hata')}: {parsed['error']}"
            except (ValueError,TypeError):
                pass
            self.engineer_action_status.setText(('Yardımcı Mühendis başarısız: '+msg)[:320])
            self.status_label.setText(('Yardımcı Mühendis başarısız: '+msg)[:300])
        else:
            try:
                res=json.loads(self._engineer_output.decode(errors='replace'))
                if op_kind=='invoke':
                    self.engineer_action_status.setText(
                        f"Yardımcı Mühendis önerisi kaydedildi: #{res.get('proposal_ref')} "
                        f"({res.get('provider')}/{res.get('model')}; sıfır araç çalıştırıldı)."
                    )
                elif op_kind=='execute':
                    self.engineer_action_status.setText(
                        f"Onaylı sınırlı işlem tamamlandı: {res.get('action',{}).get('operation')} "
                        f"(araç kanıtı #{res.get('tool_result_ref')} · mühendis sonuç #{res.get('engineer_result_ref')})."
                    )
                elif op_kind=='apply-patch':
                    self.engineer_action_status.setText(
                        f"Onaylı yama İZOLE SCRATCH kopyasına uygulandı: {res.get('rel_path')} "
                        f"(kanıt #{res.get('patch_result_ref')} · canlı kaynak değişmedi)."
                    )
                elif op_kind=='promote-patch':
                    self.engineer_action_status.setText(
                        f"Onaylı kaynak aktarımı tamamlandı: {res.get('rel_path')} "
                        f"(kanıt #{res.get('promotion_result_ref')})."
                    )
            except (ValueError,TypeError):
                self.engineer_action_status.setText('Yardımcı Mühendis yanıtı alındı; SQLite günlüğünü inceleyin.')
        self._controls()

    def _has_active_live_privilege_grant(self):
        if not hasattr(self,'privilege_panel') or not self.run_id:
            return False
        mgr=getattr(self.privilege_panel,'manager',None)
        if mgr is None:
            return False
        from rea_privilege_grants import GRANT_TYPE_LAB_FULL, GRANT_TYPE_SELF_DEV
        return bool(
            mgr.active_grant(GRANT_TYPE_LAB_FULL,self.run_id) is not None
            or mgr.active_grant(GRANT_TYPE_SELF_DEV,self.run_id) is not None
        )

    def invoke_assistant_engineer_in_session(self,coordinator,purpose,*,focus_refs=(),request_nonce=None,tools=None,lab_client=None):
        """Invoke Yardımcı Mühendis in-session bound to THIS GoalDialog's live RunPrivilegeBridge.

        When the run's pinned LAB is verified in the operator's persistent per-LAB trust store,
        admissible `lab.guest.*` proposals execute automatically without per-action clicks.
        `self_dev.*`, `scoped_code_edit`, host/static ops, and untrusted LABs stay explicitly gated.
        """
        from rea_lab_guest_privilege import GUEST_OPERATIONS
        res=invoke_engineer(
            coordinator,
            purpose,
            focus_refs=focus_refs,
            request_nonce=request_nonce,
            privilege_bridge=self.privilege_bridge,
        )
        auto_executed=[]
        pstate=self.privilege_bridge.inspect_active_grants_for_coordinator(coordinator)
        if (pstate.get('lab_grant_active')
                and pstate.get('lab_trusted_policy_active')
                and pstate.get('lab_require_per_action_confirmation') is False):
            prop_ref=res.get('proposal_ref')
            prop_doc=res.get('proposal') if isinstance(res.get('proposal'),dict) else {}
            proposed=prop_doc.get('proposed_actions')
            if proposed is None:
                proposed=res.get('proposed_actions')
            eff_client=lab_client if lab_client is not None else (tools if hasattr(tools,'execute_guest_privileged') else None)
            for idx, item in enumerate(proposed or ()):
                act=item.get('action') if isinstance(item,dict) else None
                if (isinstance(act,dict) and item.get('admissible') is True
                        and act.get('operation') in GUEST_OPERATIONS):
                    exec_res=execute_engineer_action(
                        coordinator,
                        tools,
                        prop_ref,
                        idx,
                        privilege_bridge=self.privilege_bridge,
                        lab_client=eff_client,
                    )
                    auto_executed.append(exec_res)
        if auto_executed:
            res['auto_executed_guest_actions']=auto_executed
        self._refresh()
        if auto_executed:
            ops=', '.join(str((r.get('action') or {}).get('operation','?')) for r in auto_executed)
            self.engineer_action_status.setText(
                f"Güvenilen LAB aktif: Yardımcı Mühendis önerisi #{res.get('proposal_ref')} "
                f"için {len(auto_executed)} konuk işlemi otomatik yürütüldü ({ops})."
            )
        else:
            self.engineer_action_status.setText(
                f"Yardımcı Mühendis önerisi kaydedildi: #{res.get('proposal_ref')} "
                f"({res.get('provider')}/{res.get('model')}; sıfır araç çalıştırıldı)."
            )
        return res

    def execute_privileged_engineer_action_in_session(self,proposal_ref,action_index,*,reason='operator_gui_approved',
                                                      coordinator=None,tools=None,lab_client=None):
        """Record distinct operator approval and execute an approved privileged Yardımcı Mühendis action via RunPrivilegeBridge."""
        from rea_engineer_cli import _reconstruct_coordinator
        owned_store=owned_coord=owned_tools=None
        try:
            if coordinator is None:
                if not self.job_dir or not self.state_path or not self.run_id:
                    raise ValueError('Kalıcı görev bağlı değil')
                owned_store,owned_coord,owned_tools,_prior= _reconstruct_coordinator(
                    self.job_dir,
                    trust_store=getattr(self.privilege_panel,'trust_store',None),
                )
                coord=owned_coord
                eff_tools=owned_tools if tools is None else tools
                # Keep privilege panel synced with reconstructed fence if needed only when unchanged.
            else:
                coord=coordinator
                eff_tools=tools
            dec=record_engineer_action_decision(
                self.state_path,self.run_id,proposal_ref,action_index,'approved',
                reason=reason,coordinator=coord,
            )
            eff_client=lab_client if lab_client is not None else (eff_tools if hasattr(eff_tools,'execute_guest_privileged') else None)
            res=execute_engineer_action(
                coord,eff_tools,proposal_ref,action_index,
                approval_ref=dec['decision_ref'],
                privilege_bridge=self.privilege_bridge,
                lab_client=eff_client,
            )
        finally:
            if owned_coord is not None:
                try:owned_coord.close(completed=False,reason='in_session_privileged_engineer_step_done')
                except Exception:pass
            if owned_tools is not None and hasattr(owned_tools,'close'):
                try:owned_tools.close()
                except Exception:pass
            if owned_store is not None:
                try:owned_store.close()
                except Exception:pass
        self._refresh()
        self.engineer_action_status.setText(
            f"Onaylı yetkili işlem tamamlandı: {res.get('action',{}).get('operation')} "
            f"(onay #{dec['decision_ref']} · araç kanıtı #{res.get('tool_result_ref')} · mühendis sonuç #{res.get('engineer_result_ref')})."
        )
        return res

    def invoke_assistant_engineer(self,*,purpose=None,focus_refs=None,nonce=None):
        if self.is_running or self.engineer_running or not self.job_dir or not self.run_id:
            return False
        if not self.record or 'engineer_policy' not in self.record:
            self.engineer_action_status.setText('Bu görevde Yardımcı Mühendis etkinleştirilmemiş (varsayılan KAPALI).')
            return False
        if not self.snapshot or self.snapshot.get('state') in ('completed','cancelled'):
            self.engineer_action_status.setText('Tamamlanmış veya iptal edilmiş RUN üzerinde Yardımcı Mühendis çağrılamaz.')
            return False
        text=(purpose if purpose is not None else self.engineer_purpose_edit.text()).strip()
        if not text:
            text='Mevcut kanıtları, eksikleri ve varsa çelişkileri incele; sonraki güvenli adımı öner.'
            self.engineer_purpose_edit.setText(text)
        focus_list=[]
        focus_str=''
        if focus_refs is not None:
            focus_list=[int(x) for x in focus_refs]
            focus_str=','.join(str(x) for x in focus_list)
        elif self.engineer_focus_edit.text().strip():
            focus_str=self.engineer_focus_edit.text().strip()
            for part in focus_str.split(','):
                if part.strip():
                    focus_list.append(int(part.strip()))
        # When an operator-confirmed live GUI privilege grant is active in this process — OR the selected
        # LAB is verified in the operator's persistent per-LAB trust store — invoke in-session so the
        # in-memory RunPrivilegeBridge grant (bound to PROCESS_BOOT_NONCE) is visible without persisting live grants!
        panel_trust_st=self.privilege_panel._trusted_lab_status() if hasattr(self,'privilege_panel') else {}
        trusted_lab_ready=bool(panel_trust_st.get('trusted') and panel_trust_st.get('reason')=='verified_live')
        if self._has_active_live_privilege_grant() or trusted_lab_ready:
            from rea_engineer_cli import _reconstruct_coordinator
            from rea_privilege_grants import GRANT_TYPE_LAB_FULL, TRUSTED_LAB_POLICY_MODE
            store=coord=tools=None
            reattached_temp=False
            prior_run_state=None
            try:
                store,coord,tools,prior_run_state=_reconstruct_coordinator(
                    self.job_dir,
                    trust_store=getattr(self.privilege_panel,'trust_store',None),
                )
                eff_client=tools if hasattr(tools,'execute_guest_privileged') else None
                mgr=getattr(self.privilege_panel,'manager',None)
                cur_lab_g=mgr.active_grant(GRANT_TYPE_LAB_FULL,self.run_id) if (mgr is not None and self.run_id) else None
                is_trusted_policy_flow=bool(
                    trusted_lab_ready
                    or (isinstance(cur_lab_g,dict) and cur_lab_g.get('authorization_source')==TRUSTED_LAB_POLICY_MODE)
                )
                if eff_client is not None and is_trusted_policy_flow:
                    if coord.journal.run(coord.run_id).get('state')=='resuming':
                        coord.journal.set_state(
                            coord.run_id,'running','Trusted LAB Yardımcı Mühendis oturumu başladı',
                            coord.owner,coord.fence,
                        )
                    if getattr(self.privilege_bridge,'_attached_lab_client',None) is None:
                        self.privilege_bridge.attach_lab_client(eff_client)
                        reattached_temp=True
                    if (getattr(self.privilege_panel,'_run_fence',None)!=coord.fence
                            or getattr(self.privilege_panel,'_run_state',None) not in ('running','active','waiting')):
                        self.privilege_panel.bind_durable_run(
                            job_dir=self.job_dir,
                            state_path=self.state_path,
                            run_id=coord.run_id,
                            target_sha256=coord.master.digest,
                            run_state='running',
                            run_fence=coord.fence,
                        )
                self.invoke_assistant_engineer_in_session(
                    coord,text,focus_refs=focus_list,request_nonce=nonce,
                    tools=tools,lab_client=eff_client,
                )
                return True
            except Exception as exc:
                self.engineer_action_status.setText(('Yardımcı Mühendis başarısız: '+str(exc))[:320])
                return False
            finally:
                if coord is not None:
                    try:coord.close(completed=False,reason='in_session_engineer_invoke_done')
                    except Exception:pass
                if prior_run_state=='paused' and hasattr(self,'privilege_panel') and self.privilege_panel.manager is not None and self.run_id:
                    try:self.privilege_panel.manager.invalidate_on_run_lifecycle_change(self.run_id,'paused')
                    except Exception:pass
                if reattached_temp:
                    try:self.privilege_bridge.detach_lab_client()
                    except Exception:pass
                if tools is not None and hasattr(tools,'close'):
                    try:tools.close()
                    except Exception:pass
                if store is not None:
                    try:store.close()
                    except Exception:pass
        self._engineer_output=b'';self._engineer_errors=b'';self._engineer_op_kind='invoke'
        argv=['invoke','--job-dir',str(self.job_dir),'--purpose',text]
        if focus_str:
            argv+=['--focus-refs',focus_str]
        if nonce is not None:
            argv+=['--nonce',str(nonce)]
        prog,args=self._engineer_command(argv)
        self.engineer_process.setProgram(prog)
        self.engineer_process.setArguments(args)
        self.engineer_action_status.setText('Yardımcı Mühendis çağrılıyor (sıfır doğal araç · RunCoordinator)…')
        self.engineer_process.start()
        self._controls()
        return True

    def _selected_engineer_action_row(self):
        if not hasattr(self,'engineer_proposals_table'):
            return None
        row_idx=self.engineer_proposals_table.currentRow()
        if 0<=row_idx<len(self._engineer_action_rows):
            return self._engineer_action_rows[row_idx]
        return None

    def _update_engineer_action_buttons(self):
        if not hasattr(self,'engineer_approve_button'):
            return
        busy=self.is_running or self.engineer_running
        run_state=self.snapshot.get('state') if isinstance(self.snapshot,dict) else None
        eng_pol=self.record.get('engineer_policy') if isinstance(self.record,dict) else None
        eng_mode=eng_pol.get('mode') if isinstance(eng_pol,dict) else None
        is_bounded=(eng_mode==ENGINEER_MODE_BOUNDED)
        is_scoped_edit=(eng_mode==ENGINEER_MODE_SCOPED_EDIT)
        row=self._selected_engineer_action_row()
        is_patch_row=isinstance(row,dict) and row.get('row_kind')=='patch'
        if hasattr(self,'engineer_diff_preview'):
            if is_patch_row:
                syn=row.get('syntax_check') or {}
                syn_s=f"{syn.get('engine','?')}: {'OK' if syn.get('ok') else 'HATA ('+str(syn.get('error') or '')+')'}"
                h_cnt=len(row.get('hunks') or ())
                hdr=(
                    f"Dosya: {row.get('rel_path')} (YALNIZ izole scratch) · Parça: {h_cnt} · Sözdizimi: {syn_s}\n"
                    f"Temel SHA-256: {row.get('expected_base_sha256')}\n"
                    f"Önerilen SHA-256: {row.get('proposed_sha256')}\n"
                    f"{'-'*60}\n"
                    f"{row.get('unified_diff') or '(diff üretilemedi: '+str(row.get('rejection_reason') or '')+')'}"
                )
                self.engineer_diff_preview.setPlainText(hdr)
                self.engineer_diff_preview.setVisible(True)
            else:
                self.engineer_diff_preview.setVisible(is_scoped_edit)
                if not is_scoped_edit:
                    self.engineer_diff_preview.clear()
        can_base=(
            not busy and self.job_dir is not None and bool(self.run_id)
            and run_state in ('waiting','paused','approval_required','failed')
            and row is not None
        )
        if is_patch_row:
            self.engineer_approve_button.setText('Seçili yamayı onayla ve scratch’e uygula')
            can_approve=bool(
                can_base and is_scoped_edit and row.get('admissible') is True
                and row.get('status') in ('pending_operator','approved_pending_apply')
            )
            can_reject=bool(
                can_base and row.get('status') in ('pending_operator','approved_pending_apply','inadmissible')
            )
        else:
            op_name=(row.get('action') or {}).get('operation') if isinstance(row,dict) else None
            is_priv_row=bool(op_name in ENGINEER_PRIVILEGED_OPERATIONS)
            self.engineer_approve_button.setText(
                'Seçili yetkili öneriyi onayla ve çalıştır' if is_priv_row else 'Seçili öneriyi onayla ve çalıştır'
            )
            can_approve=bool(
                can_base and is_bounded and row.get('admissible') is True
                and row.get('status') in ('pending_operator','approved_pending_exec')
            )
            can_reject=bool(
                can_base and row.get('status') in ('pending_operator','approved_pending_exec','inadmissible')
            )
        self.engineer_approve_button.setEnabled(can_approve)
        self.engineer_reject_button.setEnabled(can_reject)

    def _reject_engineer_action(self,*,reason='operator_gui_rejected'):
        row=self._selected_engineer_action_row()
        if not row or not self.state_path or not self.run_id:
            return False
        try:
            if row.get('row_kind')=='patch':
                res=record_engineer_patch_decision(
                    self.state_path,self.run_id,row['proposal_ref'],row['patch_index'],'denied',reason=reason,
                )
                self._refresh()
                self.engineer_action_status.setText(
                    f"Yama #{row['proposal_ref']}[{row['patch_index']}] ({row.get('rel_path')}) "
                    f"operatör tarafından REDDEDİLDİ (kanıt #{res['decision_ref']})."
                )
                return True
            res=record_engineer_action_decision(
                self.state_path,self.run_id,row['proposal_ref'],row['action_index'],'denied',reason=reason,
            )
            self._refresh()
            self.engineer_action_status.setText(
                f"Öneri #{row['proposal_ref']}[{row['action_index']}] operatör tarafından REDDEDİLDİ (kanıt #{res['decision_ref']})."
            )
            return True
        except Exception as exc:
            self.engineer_action_status.setText('Reddedilemedi: '+str(exc))
            return False

    def _approve_and_execute_engineer_action(self,*,reason='operator_gui_approved',approved_hunk_indices=None):
        if self.is_running or self.engineer_running:
            return False
        row=self._selected_engineer_action_row()
        if not row or not self.state_path or not self.run_id or not self.job_dir:
            return False
        if row.get('row_kind')=='patch':
            try:
                dec=record_engineer_patch_decision(
                    self.state_path,self.run_id,row['proposal_ref'],row['patch_index'],'approved',
                    approved_hunk_indices=approved_hunk_indices,reason=reason,
                )
            except Exception as exc:
                self.engineer_action_status.setText('Yama onayı reddedildi: '+str(exc))
                return False
            self._engineer_output=b'';self._engineer_errors=b'';self._engineer_op_kind='apply-patch'
            argv=[
                'apply-patch','--job-dir',str(self.job_dir),
                '--proposal-ref',str(row['proposal_ref']),
                '--patch-index',str(row['patch_index']),
                '--approval-ref',str(dec['decision_ref']),
            ]
            prog,args=self._engineer_command(argv)
            self.engineer_process.setProgram(prog)
            self.engineer_process.setArguments(args)
            self.engineer_action_status.setText(
                f"Yama onayı kaydedildi (#{dec['decision_ref']}); izole scratch kopyasına atomik olarak uygulanıyor…"
            )
            self.engineer_process.start()
            self._controls()
            return True
        row_op=(row.get('action') or {}).get('operation')
        if row_op in ENGINEER_PRIVILEGED_OPERATIONS:
            try:
                self.execute_privileged_engineer_action_in_session(
                    row['proposal_ref'],row['action_index'],reason=reason,
                )
                return True
            except Exception as exc:
                self.engineer_action_status.setText('Yetkili işlem reddedildi: '+str(exc))
                self._refresh()
                return False
        try:
            dec=record_engineer_action_decision(
                self.state_path,self.run_id,row['proposal_ref'],row['action_index'],'approved',reason=reason,
            )
        except Exception as exc:
            self.engineer_action_status.setText('Onay reddedildi: '+str(exc))
            return False
        self._engineer_output=b'';self._engineer_errors=b'';self._engineer_op_kind='execute'
        argv=[
            'execute','--job-dir',str(self.job_dir),
            '--proposal-ref',str(row['proposal_ref']),
            '--action-index',str(row['action_index']),
            '--approval-ref',str(dec['decision_ref']),
        ]
        prog,args=self._engineer_command(argv)
        self.engineer_process.setProgram(prog)
        self.engineer_process.setArguments(args)
        self.engineer_action_status.setText(
            f"Onay kaydedildi (#{dec['decision_ref']}); sınırlı işlem RunCoordinator üzerinden çalıştırılıyor…"
        )
        self.engineer_process.start()
        self._controls()
        return True

    def _reassign_engineer_model(self):
        if self.is_running or self.engineer_running or not self.job_dir or not self.run_id or not self.record:
            return
        eng_pol=self.record.get('engineer_policy')
        if not isinstance(eng_pol,dict) or eng_pol.get('mode')==ENGINEER_MODE_OFF:
            self.engineer_action_status.setText('Bu görevde Yardımcı Mühendis etkin değil.')
            return
        if not self.snapshot or self.snapshot.get('state') in ('completed','cancelled'):
            self.engineer_action_status.setText('Tamamlanmış veya iptal edilmiş RUN içinde mühendis modeli değiştirilemez.')
            return
        candidates=list(self.role_panel.catalog.values())
        seen={c['id'] for c in candidates}
        cur_prof=eng_pol.get('profile')
        if isinstance(cur_prof,dict):
            cid=fingerprint(cur_prof)
            if cid not in seen:
                candidates.append(dict(id=cid,label=f"{cur_prof['provider']} · {cur_prof['model']}",profile=cur_prof))
                seen.add(cid)
        if isinstance(self.record.get('role_policy'),dict):
            for pid,prof in (self.record['role_policy'].get('profiles') or {}).items():
                if pid not in seen:
                    candidates.append(dict(id=pid,label=f"{prof['provider']} · {prof['model']}",profile=prof))
                    seen.add(pid)
        ea=summarize_engineer_activity(self.snapshot)
        cur_am=ea.get('active_model') or {}
        transfer=eng_pol.get('transfer') or {}
        cloud_allowed=bool(transfer.get('allow_goal') and transfer.get('allow_task_scope'))
        dlg=QDialog(self)
        dlg.setWindowTitle('Yardımcı Mühendis modelini değiştir (güvenli sınır · denetimli)')
        form=QFormLayout(dlg)
        model_combo=QComboBox()
        for entry in candidates:
            prof=entry['profile']
            is_cloud=prof.get('provider') in ('chatgpt','gemini','antigravity','api_provider')
            ag_missing_acct=False
            if prof.get('provider')=='antigravity':
                try:
                    prof=self.role_panel.bind_antigravity_profile(prof)
                except ValueError:
                    ag_missing_acct=True
            suffix=' [Bulut izni KAPALI — engelli]' if (is_cloud and not cloud_allowed) else ''
            if ag_missing_acct:
                suffix+=' [Beklenen hesap seçilmedi — engelli]'
            model_combo.addItem(f"{self.role_panel._entry_short_label(entry)}{suffix}",prof)
        comp_lbl=QLabel('');comp_lbl.setWordWrap(True);comp_lbl.setTextFormat(Qt.PlainText)
        def _upd():
            prop=model_combo.currentData()
            if isinstance(prop,dict):
                from rea_role_policy import profile_capability_summary
                from rea_role_models import transfer_direction
                ps=profile_capability_summary(prop,transfer=transfer)
                direction=transfer_direction(cur_am.get('provider') or 'lmstudio',prop.get('provider'))
                consent_bit='İZİNLİ' if (not ps['is_cloud'] or cloud_allowed) else 'ENGELLİ (bulut izni KAPALI)'
                comp_lbl.setText(
                    f"Mevcut: {cur_am.get('provider','?')}/{cur_am.get('model','—')} (bağlam={cur_am.get('context')})\n"
                    f"Önerilen: {ps['provider']}/{ps['model']} (bağlam={ps['context']} · {ps['thinking_label']})\n"
                    f"Geçiş yönü: {direction} · İzin: {consent_bit} · Önceki mühendis önerilerinin provenance kaydı değişmez."
                )
        model_combo.currentIndexChanged.connect(lambda _:_upd())
        _upd()
        reason_edit=QLineEdit('operator_gui_engineer_reassignment')
        form.addRow('Yeni mühendis modeli',model_combo)
        form.addRow('Mevcut vs Önerilen',comp_lbl)
        form.addRow('Gerekçe',reason_edit)
        btns=QDialogButtonBox(QDialogButtonBox.Ok|QDialogButtonBox.Cancel)
        btns.accepted.connect(dlg.accept);btns.rejected.connect(dlg.reject)
        form.addRow(btns)
        if not dlg.exec_():return
        chosen=model_combo.currentData()
        if not isinstance(chosen,dict):return
        try:
            from rea_antigravity_accounts import require_production_antigravity_account_binding
            require_production_antigravity_account_binding(chosen, context='rehkc_goal_ui.reassign_engineer')
            res=reassign_engineer_model(
                self.state_path,self.run_id,chosen,reason=reason_edit.text().strip() or 'operator_gui_engineer_reassignment',
            )
            self._refresh()
            self.engineer_action_status.setText(
                f"Yardımcı Mühendis modeli {chosen['provider']}/{chosen['model']} olarak güncellendi "
                f"(kanıt #{res['evidence_ref']}; önceki öneri provenance kaydı korundu)."
            )
        except Exception as exc:
            self.engineer_action_status.setText('Mühendis modeli değiştirilemedi: '+str(exc))

    def _render_engineer_panel(self,state):
        if not hasattr(self,'engineer_proposals_table'):
            return
        ea=summarize_engineer_activity(state) if state else summarize_engineer_activity(None)
        if not ea['configured']:
            self.engineer_run_header.setText('Yardımcı Mühendis: bu görevde KAPALI (varsayılan).')
            self.engineer_proposals_table.setRowCount(0)
            self._engineer_action_rows=[]
            self.engineer_trail_text.clear()
            self._update_engineer_action_buttons()
            return
        am=ea.get('active_model') or {}
        mode_meta=ENGINEER_MODES.get(ea['mode'],{})
        re_tag=' [yeniden atandı]' if am.get('reassigned') else ''
        se_cfg=ea.get('source_edit')
        if ea['mode']==ENGINEER_MODE_SCOPED_EDIT and isinstance(se_cfg,dict):
            ops_txt=(
                f"izole scratch ({se_cfg.get('project_kind')}: {', '.join(se_cfg.get('allowed_files') or ())}) "
                f"· canlıya aktarma={'AÇIK (ayrı onay)' if se_cfg.get('allow_promotion') else 'KAPALI'}"
            )
        else:
            ops_txt=', '.join(ea.get('allowed_operations') or ()) or 'yok (salt-okunur)'
        state_note=''
        if isinstance(state,dict) and state.get('state')=='completed':
            state_note=' · MÜHÜRLÜ (completed): yeni çağrı/işlem kapalı'
        elif isinstance(state,dict) and state.get('state')=='cancelled':
            state_note=' · İPTAL EDİLDİ (cancelled)'
        self.engineer_run_header.setText(
            f"Mod: {mode_meta.get('label',ea['mode'])} · Model: {am.get('provider','?')}/{am.get('model','?')}{re_tag} "
            f"(bağlam={am.get('context')} · kuant.={am.get('quantization')})\n"
            f"Politika SHA-256: {(ea.get('policy_sha256') or '')[:16]}… · Kapsam: {ops_txt} · "
            f"Çağrı: {ea['invocations_used']}/{ea['max_invocations']} · Onaylı işlem/yama: {ea['actions_executed']}/{ea['max_executed_actions']}"
            f"{state_note}"
        )
        rows=[]
        for prop in ea['proposals']:
            for act in prop['proposed_actions']:
                row_item=dict(act)
                row_item['row_kind']='action'
                row_item['proposal_ref']=prop['proposal_ref']
                row_item['provider']=prop.get('provider')
                row_item['model']=prop.get('model')
                rows.append(row_item)
            for pt in prop.get('proposed_patches') or ():
                row_item=dict(pt)
                row_item['row_kind']='patch'
                row_item['proposal_ref']=prop['proposal_ref']
                row_item['provider']=prop.get('provider')
                row_item['model']=prop.get('model')
                rows.append(row_item)
        self._engineer_action_rows=rows
        self.engineer_proposals_table.setRowCount(len(rows))
        status_labels={
            'pending_operator':'Operatör onayı bekleniyor',
            'approved_pending_exec':'Onaylandı (çalıştırma bekliyor)',
            'approved_pending_apply':'Onaylandı (scratch uygulama bekliyor)',
            'executed':'Çalıştırıldı',
            'applied_to_scratch':'Scratch kopyasına uygulandı',
            'promoted_to_source':'Kaynağa aktarıldı',
            'denied':'Operatör reddetti',
            'inadmissible':'Kabul edilmedi (engelli)',
        }
        for idx,r in enumerate(rows):
            if r.get('row_kind')=='patch':
                syn=r.get('syntax_check') or {}
                op_s=f"PATCH {r.get('rel_path','?')} ({len(r.get('hunks') or ())} parça · {r.get('diff_line_count',0)} satır)"
                elig_s=(
                    f"UYGUN ({syn.get('engine','static')}: OK)"
                    if r.get('admissible') else
                    f"ENGELLİ: {r.get('rejection_reason') or 'inadmissible'}"
                )
                refs_b=[]
                if r.get('decision_refs'):
                    refs_b.append('karar #' + ',#'.join(str(x) for x in r['decision_refs']))
                if r.get('result_ref'):
                    refs_b.append(f"scratch #{r['result_ref']}")
                if r.get('promotion_ref'):
                    refs_b.append(f"aktarım #{r['promotion_ref']}")
                st_s=status_labels.get(r['status'],r['status']) + (f" ({' · '.join(refs_b)})" if refs_b else '')
                vals=(f"#{r['proposal_ref']}[P{r['patch_index']}]",f"{r.get('provider')}/{r.get('model')}",op_s,r.get('purpose',''),elig_s,st_s)
            else:
                act_obj=r.get('action') or {}
                req_g=r.get('required_grant_type')
                badge=('[LAB Tam Yetki] ' if req_g=='lab_full_authority' else ('[Self-Dev] ' if req_g=='ankare_self_development' else ''))
                op_s=badge + act_obj.get('operation','?') + (f"({act_obj.get('procedure')})" if act_obj.get('procedure') else '')
                elig_s='UYGUN' if r.get('admissible') else f"ENGELLİ: {r.get('rejection_reason') or 'inadmissible'}"
                refs_b=[]
                if r.get('decision_refs'):
                    refs_b.append('karar #' + ',#'.join(str(x) for x in r['decision_refs']))
                if r.get('result_ref'):
                    refs_b.append(f"sonuç #{r['result_ref']} / tool #{r.get('tool_result_ref')}")
                st_s=status_labels.get(r['status'],r['status']) + (f" ({' · '.join(refs_b)})" if refs_b else '')
                vals=(f"#{r['proposal_ref']}[{r['action_index']}]",f"{r.get('provider')}/{r.get('model')}",op_s,r.get('purpose',''),elig_s,st_s)
            for col,v in enumerate(vals):
                item=QTableWidgetItem(str(v))
                item.setToolTip(str(v))
                self.engineer_proposals_table.setItem(idx,col,item)
        if rows and self.engineer_proposals_table.currentRow()<0:
            self.engineer_proposals_table.selectRow(len(rows)-1)
        lines=[]
        for prop in ea['proposals']:
            lines.append(
                f"=== ÖNERİ #{prop['proposal_ref']} [{prop.get('provider')}/{prop.get('model')} · mod={prop.get('mode')} · "
                f"süre={prop.get('elapsed')}s · kullanım={prop.get('usage')}] ==="
            )
            lines.append(f"Amaç: {prop.get('purpose','')}")
            lines.append(f"Teşhis: {prop.get('diagnosis','')}")
            lines.append(f"Eleştiri: {prop.get('critique','')}")
            lines.append(f"Atıf yapılan kanıtlar: {prop.get('evidence_refs')}")
            if prop.get('recommended_next_steps'):
                lines.append('Önerilen adımlar: ' + ' | '.join(prop['recommended_next_steps']))
            if prop.get('limitations'):
                lines.append('Sınırlılıklar: ' + ' | '.join(prop['limitations']))
            lines.append('')
        if ea['decisions']:
            lines.append('=== OPERATÖR ONAY / RED KAYITLARI ===')
            for d in ea['decisions']:
                lines.append(
                    f"  • #{d['evidence_ref']} öneri #{d['proposal_ref']}[{d['action_index']}] "
                    f"({d.get('operation')}): {d.get('decision','').upper()} — {d.get('reason','')}"
                )
            lines.append('')
        if ea['results']:
            lines.append('=== YÜRÜTÜLEN SINIRLI İŞLEM SONUÇLARI ===')
            for r in ea['results']:
                proc_b=f"({r['procedure']})" if r.get('procedure') else ''
                lines.append(
                    f"  • #{r['evidence_ref']} {r.get('operation')}{proc_b} [öneri #{r['proposal_ref']} · "
                    f"onay #{r['approval_ref']} · tool_result #{r['tool_result_ref']}]"
                )
            lines.append('')
        if ea.get('patch_decisions'):
            lines.append('=== OPERATÖR YAMA ONAY / RED KAYITLARI ===')
            for d in ea['patch_decisions']:
                lines.append(
                    f"  • #{d['evidence_ref']} yama #{d['proposal_ref']}[P{d['patch_index']}] ({d.get('rel_path')}): "
                    f"{d.get('decision','').upper()} · parçalar={d.get('approved_hunk_indices')} — {d.get('reason','')}"
                )
            lines.append('')
        if ea.get('patch_results'):
            lines.append('=== İZOLE SCRATCH YAMA SONUÇLARI (CANLI KAYNAK DEĞİŞMEDİ) ===')
            for pr in ea['patch_results']:
                lines.append(
                    f"  • #{pr['evidence_ref']} {pr.get('rel_path')} [{pr.get('applied_to')} · canlı_değişti={pr.get('live_source_modified')}] "
                    f"önce={str(pr.get('before_sha256') or '')[:12]}… → sonra={str(pr.get('after_sha256') or '')[:12]}… "
                    f"· yedek={pr.get('backup_path')}"
                )
            lines.append('')
        if ea.get('promotion_results'):
            lines.append('=== ONAYLI KAYNAK AKTARIM SONUÇLARI ===')
            for pm in ea['promotion_results']:
                lines.append(
                    f"  • #{pm['evidence_ref']} {pm.get('rel_path')} → {pm.get('promoted_to')} "
                    f"(önce={str(pm.get('before_source_sha256') or '')[:12]}… → sonra={str(pm.get('after_source_sha256') or '')[:12]}…)"
                )
            lines.append('')
        if ea['reassignments']:
            lines.append('=== MÜHENDİS MODEL DEĞİŞİMLERİ (GÜVENLİ SINIR) ===')
            for rm in ea['reassignments']:
                pm=rm.get('previous_model') or {};nm=rm.get('new_model') or {}
                lines.append(
                    f"  • #{rm['evidence_ref']} ({rm.get('transfer_direction')}): "
                    f"{pm.get('provider')}/{pm.get('model')} → {nm.get('provider')}/{nm.get('model')} ({rm.get('reason','')})"
                )
            lines.append('')
        if ea['failures']:
            lines.append('=== BAŞARISIZ MÜHENDİS ÇAĞRILARI (OTOMATİK GEÇİŞ YOK) ===')
            for fl in ea['failures']:
                lines.append(
                    f"  • #{fl['evidence_ref']} [{fl.get('provider')}/{fl.get('model')} · {fl.get('category')}]: "
                    f"{fl.get('reason','')}"
                )
        self.engineer_trail_text.setPlainText('\n'.join(lines) if lines else 'Henüz Yardımcı Mühendis çağrısı yapılmadı.')
        self._update_engineer_action_buttons()

    def _update_codex_intervention_notice(self):
        if not hasattr(self,'codex_intervention_status'):return
        st=getattr(self,'codex_gateway_status',None) or probe_codex_gateway_status()
        avail=bool(st.get('gateway_available'))
        state_txt='BAĞLI VE DOĞRULANDI' if avail else 'BAĞLI DEĞİL / KULLANILAMIYOR (denetim kapısı kapalı)'
        cli_txt=' (Codex CLI ikilisi algılandı; ancak ağ geçidi bağlı değil ve kimlik bilgileri okunmaz)' if st.get('cli_detected') and not avail else ''
        self.codex_intervention_status.setText(
            f"Durum: {state_txt}{cli_txt}\n"
            f"Gerekçe: {st.get('reason','')}\n"
            'Kapsam: Yalnız mevcut AnkaRe görevi · Korunan sınırlar: Kararlı REHKC 0.4.0, Kubuntu host, Proxmox/VM yapılandırması, arşivler, sırlar.\n'
            'Atlanamaz kapılar: Operatör onayı, Önce OS doğrulaması, Bulut veri izni, Rol provenance ve SQLite denetim kaydı.'
        )

    def _on_tool_permissions_changed(self):
        self._update_tool_allowlist_note()
        self._update_readiness_view()

    def _update_tool_allowlist_note(self):
        if not hasattr(self,'tool_allowlist_note'):return
        restricted=bool(getattr(self,'tool_allowlist_group',None) and self.tool_allowlist_group.isChecked())
        checked_ops=[op for op,cb in getattr(self,'tool_allowlist_checks',{}).items() if cb.isChecked()]
        if hasattr(self,'tool_permissions_summary'):
            scope_txt=(
                f"Kısıtlı izin listesi ({len(checked_ops)}/{len(LOCAL_STATIC_OPERATIONS)}): {', '.join(checked_ops) or 'YOK (en az 1 gerekli)'}"
                if restricted else
                f"Ortam varsayılanı ({len(LOCAL_STATIC_OPERATIONS)}/{len(LOCAL_STATIC_OPERATIONS)} salt-okunur statik araç)"
            )
            self.tool_permissions_summary.setText(
                f"{scope_txt}\n"
                'Rol yetkisi: planner=planlar (araç çalıştırmaz) · analyst=izinli statik araçları çalıştırır · '
                'analyst-review/critic=kanıt inceler ve öneri sunar (araç çalıştırmaz). Hedef ikili çalıştırılmaz.'
            )
        if self.lab_selection is None:
            self.tool_allowlist_note.setText(
                'Keşif (bütçe dışı): headers, strings | Native statik (bütçeye tabi): functions, radare_disassemble, '
                'radare_decompile, ghidra_decompile, retdec_decompile.'
            )
            return
        gos=getattr(self,'lab_guest_os',None) or {}
        fam=gos.get('family') if isinstance(gos,dict) else None
        lt=getattr(self,'lab_discovered_tools',None) or {}
        if fam=='linux':
            self.tool_allowlist_note.setText(
                'Seçili Linux LAB araç sınırı: sınırlı POSIX statik adaptörler (linux_static_file/readelf/objdump/strings/r2_info/yara). '
                'Canlı gdb/strace/ltrace ve Windows araçları kapalıdır.')
        else:
            avail=', '.join(lt.get('available') or ()) if isinstance(lt,dict) and lt.get('supported') else 'Worker statik RPC'
            unavail=', '.join(lt.get('unavailable') or ()) if isinstance(lt,dict) and lt.get('supported') else '—'
            self.tool_allowlist_note.setText(
                f"Seçili Windows LAB araçları — Kullanılabilir: {avail} | Eksik: {unavail}. "
                'Kısıtlama kutusu işaretlenirse yalnız seçili yerel/statik işlemler izinli olur.')

    def _update_readiness_view(self):
        if not hasattr(self,'readiness_label') or not hasattr(self,'role_panel'):return
        role_models={}
        for role in ACTIVE_MONITOR_ROLES:
            row=self.role_panel.rows[role]
            role_models[role]=f"{row['provider'].currentData() or '?'}/{row['model'].currentText() or '—'}"
        val_ok,val_issues=self.role_panel.validate_local_setup()
        allowed=None
        if hasattr(self,'tool_allowlist_group') and self.tool_allowlist_group.isChecked():
            allowed=sorted(op for op,cb in self.tool_allowlist_checks.items() if cb.isChecked())
            if not allowed:
                val_ok=False
                val_issues=[*val_issues,'İzinli analiz araçları kısıtlaması açıkken en az 1 araç seçilmelidir']
        ndl=self.native_dispatch_spin.value() if hasattr(self,'native_dispatch_spin') else NATIVE_DISPATCH_DEFAULT
        summary=build_prerun_readiness_summary(
            provider=self.provider.currentText(),
            base=self.base.text().strip(),
            model=self.model.text().strip(),
            lmstudio_state=self.role_panel.lmstudio_state(),
            role_policy_enabled=self.role_panel.enabled_box.isChecked(),
            role_models=role_models,
            validation_ok=val_ok,
            validation_issues=val_issues,
            connection_tests=getattr(self.role_panel,'last_connection_tests',()),
            allowed_tools=allowed,
            all_local_tools=LOCAL_STATIC_OPERATIONS,
            native_dispatch_limit=ndl,
            lab_context=getattr(self.role_panel,'_lab_context',None),
            codex_status=getattr(self,'codex_gateway_status',None),
            auto_fallback=self.role_panel.auto_fallback.isChecked(),
            cloud_transfer=self.role_panel._transfer_grants(),
            per_role_fallbacks=getattr(self.role_panel,'role_fallback_preferences',None),
            provider_health=self.role_panel.provider_health_snapshot(),
            engineer_status=self._engineer_status_summary(),
            privilege_grants_status=self.privilege_panel.status_summary() if hasattr(self,'privilege_panel') else None,
        )
        self.readiness_label.setText(summary['text'])
        if self.snapshot is None and hasattr(self,'monitor_budget_label'):
            self.monitor_budget_label.setText(
                f'Native statik araç bütçesi: görev başlatılmadı (yapılandırılan sınır: {ndl}/{NATIVE_DISPATCH_MAX})'
            )
        self._sync_workspace_views()

    def selected_allowed_tools(self):
        if not hasattr(self,'tool_allowlist_group') or not self.tool_allowlist_group.isChecked():
            return None
        chosen=sorted(op for op,cb in self.tool_allowlist_checks.items() if cb.isChecked())
        if not chosen:
            raise ValueError('İzinli analiz araçları kısıtlaması açıkken en az bir araç seçilmelidir.')
        return chosen

    def _on_role_monitor_selected(self):
        if not hasattr(self,'role_detail_label') or not hasattr(self,'role_monitor_table'):return
        row_idx=self.role_monitor_table.currentRow()
        if row_idx<0 or row_idx>=len(ACTIVE_MONITOR_ROLES):return
        role=ACTIVE_MONITOR_ROLES[row_idx]
        info=self._role_monitor_rows.get(role)
        if not info:
            self.role_detail_label.setText(f'[{role}] Henüz kayıtlı SQLite verisi yok.')
            return
        bits=[
            f"[{role}] Durum={info['state_label']}",
            f"Model={info['provider']}/{info['model']}",
            f"Ölçüm={info.get('compact_metrics') or '—'}",
            f"Araçlar={', '.join(info['tools']) if info['tools'] else '—'}",
        ]
        if info.get('decision_refs'):
            bits.append('Kararlar=#' + ',#'.join(str(x) for x in info['decision_refs']))
        if info.get('tool_receipt_refs'):
            bits.append('Araç makbuzları=#' + ',#'.join(str(x) for x in info['tool_receipt_refs']))
        if info.get('missing_requirements'):
            bits.append('Eksik gereksinimler=' + '; '.join(info['missing_requirements'][:3]))
        if info.get('blocked_reason'):
            bits.append('ENGEL=' + info['blocked_reason'])
        self.role_detail_label.setText(' · '.join(bits))

    def _render_role_monitor(self,state):
        if not hasattr(self,'role_monitor_table'):return
        rows=summarize_role_monitor(state) if state else []
        by_role={r['role']:r for r in rows}
        self._role_monitor_rows=by_role
        if hasattr(self,'monitor_budget_label'):
            if state:
                nb=summarize_native_dispatch_budget(state)
                pause_req=state.get('pause_request')
                pause_bit=''
                if isinstance(pause_req,dict) and pause_req.get('active'):
                    pause_bit=' · ⏳ Güvenli adım sonu duraklatma istendi'
                elif isinstance(pause_req,dict) and pause_req.get('acknowledged') and state.get('state')=='paused':
                    pause_bit=f" · Güvenli sınırda duraklatıldı (#{pause_req.get('acknowledged_ref','?')})"
                critic_info=by_role.get('critic') or {}
                critic_bit=''
                if critic_info.get('missing_requirements'):
                    critic_bit=f" · Critic: {len(critic_info['missing_requirements'])} eksik gereksinim"
                self.monitor_budget_label.setText(nb['summary_text']+pause_bit+critic_bit)
            else:
                ndl=self.native_dispatch_spin.value() if hasattr(self,'native_dispatch_spin') else NATIVE_DISPATCH_DEFAULT
                self.monitor_budget_label.setText(
                    f'Native statik araç bütçesi: görev başlatılmadı (yapılandırılan sınır: {ndl}/{NATIVE_DISPATCH_MAX})'
                )
        for idx,role in enumerate(ACTIVE_MONITOR_ROLES):
            info=by_role.get(role)
            if info is None:
                vals=(role,'Sırada','—','—','—','henüz kanıt yok')
                tips=(role,'Sırada','Model atanmadı','—','Henüz SQLite ölçümü yok','henüz kanıt yok')
            else:
                state_str=info['state_label']
                if role in getattr(self,'_deferred_reassignments',{}):
                    state_str+=' (değişim bekliyor)'
                model_str=f"{info['provider']}/{info['model']}" + (' [yeniden atandı]' if info['reassigned'] else '')
                tools_str=info.get('tools_compact') or (', '.join(info['tools']) if info['tools'] else '—')
                metrics_str=info.get('compact_metrics') or '—'
                val_str=info.get('validation_compact') or info['validation_status']
                if info['blocked_reason']:
                    val_str=f"ENGELLİ: {info['blocked_reason'][:90]} | {val_str}"
                vals=(role,state_str,model_str,tools_str,metrics_str,val_str)
                tips=(
                    f"Rol: {role} ({info.get('decision_count',0)} karar çağrısı)",
                    info['blocked_reason'] or f"Durum: {state_str}",
                    f"Sağlayıcı: {info['provider']}\nModel: {info['model']}\nBağlam: {info.get('context')} · Kuant.: {info.get('quantization')}",
                    info.get('tools_tooltip') or tools_str,
                    info.get('metrics_tooltip') or metrics_str,
                    info.get('validation_tooltip') or info['validation_status'],
                )
            for col,(val,tip) in enumerate(zip(vals,tips)):
                item=QTableWidgetItem(str(val))
                item.setToolTip(str(tip))
                self.role_monitor_table.setItem(idx,col,item)
        if hasattr(self,'drilldown_text'):
            if state:
                dd=summarize_evidence_drilldown(state)
                self.drilldown_text.setPlainText(format_evidence_drilldown_text(dd))
            else:
                self.drilldown_text.clear()
        if state and self.role_monitor_table.currentRow()>=0:
            self._on_role_monitor_selected()
        elif hasattr(self,'role_detail_label') and not state:
            self.role_detail_label.setText('İpucu: Bir rol satırına tıklayarak makbuz, araç ve eksiklik ayrıntısını inceleyin; tam iddia/kanıt kırılımı için "İddia & Kanıt İnceleme" sekmesine bakın.')

    def _render_blocked_guidance(self,state,*,corruption_error=None):
        if not hasattr(self,'action_guidance_label'):return
        if corruption_error:
            self.action_guidance_label.setText(
                f"ENGELLİ (Bozuk / tutarsız kayıt): {corruption_error}\n"
                'Önerilen işlem: Bozuk veya belirsiz checkpoint güvenlik gereği açılmaz ve devam ettirilmez. '
                '"Yeni analiz" ile temiz bir görev başlatın.'
            )
            self.action_guidance_label.setVisible(True)
            return
        guidance=build_blocked_guidance(state)
        if guidance.get('blocked'):
            acts=' | '.join(guidance.get('actions') or ())
            self.action_guidance_label.setText(
                f"DURUM / ENGEL: {guidance['reason']}" + (f"\nİşlem seçenekleri: {acts}" if acts else '')
            )
            self.action_guidance_label.setVisible(True)
        else:
            self.action_guidance_label.clear()
            self.action_guidance_label.setVisible(False)

    def _apply_deferred_reassignments(self,state):
        if not self._deferred_reassignments or not self.state_path or not self.run_id:
            return
        run_state=state.get('state') if isinstance(state,dict) else None
        if run_state in ('completed','cancelled'):
            self._deferred_reassignments.clear()
            self.status_label.setText('Bekleyen rol ataması iptal edildi: tamamlanmış veya iptal edilmiş görev değiştirilemez.')
            return
        mon={r['role']:r for r in summarize_role_monitor(state)}
        applied=[]
        for role in list(self._deferred_reassignments):
            if mon.get(role,{}).get('state')=='running':
                continue
            profile,reason=self._deferred_reassignments.pop(role)
            try:
                from rea_role_policy import reassign_role_model
                res=reassign_role_model(self.state_path,self.run_id,role,profile,reason=reason)
                applied.append(f"{role}→{profile['provider']}/{profile['model']} (#{res['evidence_ref']})")
            except Exception as exc:
                self.status_label.setText(f'Ertelenen rol ataması ({role}) uygulanamadı: {exc}')
        if applied:
            self.status_label.setText('Güvenli sınırda rol ataması uygulandı: '+', '.join(applied))

    def request_safe_pause(self):
        if not self.is_running or not self.state_path or not self.run_id or self._stopping:
            return
        try:
            res=request_safe_pause(self.state_path,self.run_id,reason='operator_gui_safe_pause')
            self._safe_pause_requested=True
            ev_ref=res.get('evidence_ref')
            suffix=f' (kanıt #{ev_ref})' if ev_ref else ''
            self.status_label.setText(
                f'Güvenli adım sonu duraklatma kaydedildi{suffix}. '
                'Mevcut adım tamamlanınca duraklatılacak; anında kesmek için "Yerel işlemi duraklat" seçilebilir.'
            )
            self._refresh()
        except Exception as exc:
            self.status_label.setText('Güvenli duraklatma kaydedilemedi: '+str(exc))
        self._controls()

    def cancel(self):
        if not self.job_dir or not self.run_id or not self.state_path:
            return
        if self.snapshot and self.snapshot.get('state') in ('completed','cancelled'):
            return
        if self.is_running:
            self._stopping=True
            self.process.terminate()
            self.process.waitForFinished(3000)
        self._safe_pause_requested=False
        self._deferred_reassignments.clear()
        self._state_corrupted=False
        try:
            res=cancel_run(self.state_path,self.run_id,reason='operator_gui_cancel')
            if hasattr(self,'privilege_panel'):
                self.privilege_panel.set_task_context(
                    run_id=self.run_id,
                    target_sha256=(self.snapshot.get('target_sha256') if isinstance(self.snapshot,dict) else None),
                    run_state='cancelled',
                )
            self._refresh()
            ev_ref=res.get('evidence_ref')
            suffix=f' (kanıt #{ev_ref})' if ev_ref else ''
            self.status_label.setText(f'Görev operatör tarafından kalıcı olarak iptal edildi{suffix}. Yeni görev için "Yeni analiz" seçin.')
        except Exception as exc:
            self.status_label.setText('Görev iptal edilemedi: '+str(exc))
        self._controls()

    def new(self,_checked=False,*,_for_record=False):
        if self.is_running or self.engineer_running:return
        was_record=self.job_dir is not None
        if _for_record or was_record:
            self._cancel_startup_catalog_refresh()
        else:
            self._startup_refresh_timer.stop()
        super().new()
        self.set_policy(None)
        self._set_lab(None)
        self.contract_edit.clear()
        self.task_form.reset();self.legacy_contract_group.setChecked(False)
        self.routing_text.clear()
        if hasattr(self,'drilldown_text'):self.drilldown_text.clear()
        if hasattr(self,'events_text'):self.events_text.clear()
        self._safe_pause_requested=False
        self._deferred_reassignments.clear()
        self._state_corrupted=False
        if hasattr(self,'native_dispatch_spin'):
            self.native_dispatch_spin.setValue(NATIVE_DISPATCH_DEFAULT)
        if hasattr(self,'tool_allowlist_group'):
            self.tool_allowlist_group.setChecked(False)
            for cb in self.tool_allowlist_checks.values():cb.setChecked(True)
        if hasattr(self,'codex_intervention_box'):
            self.codex_intervention_box.setChecked(False)
        if hasattr(self,'privilege_panel'):
            self.privilege_panel.reset_for_new_task()
        if hasattr(self,'engineer_mode_combo'):
            self.engineer_mode_combo.blockSignals(True)
            self.engineer_mode_combo.setCurrentIndex(0)
            self.engineer_mode_combo.blockSignals(False)
            self.engineer_max_invocations_spin.setValue(ENGINEER_MAX_INVOCATIONS_DEFAULT)
            self.engineer_max_actions_spin.setValue(ENGINEER_MAX_ACTIONS_DEFAULT)
            for op_name,cb in self.engineer_ops_checks.items():
                cb.setChecked(op_name in ('functions','radare_disassemble'))
            self.engineer_purpose_edit.clear()
            self.engineer_focus_edit.clear()
            self.engineer_action_status.clear()
            if hasattr(self,'engineer_diff_preview'):
                self.engineer_diff_preview.clear()
                self.engineer_diff_preview.setVisible(False)
            if hasattr(self,'engineer_source_container'):
                self.engineer_project_kind_combo.setCurrentIndex(0)
                self.engineer_confirm_dev_box.setChecked(False)
                self.engineer_source_root_edit.clear()
                self.engineer_allowed_files_edit.clear()
            self._render_engineer_panel(None)
            self._on_engineer_setup_changed()
        self._render_role_monitor(None)
        self._render_blocked_guidance(None)
        self._update_tool_allowlist_note()
        self._update_readiness_view()
        if _for_record:
            self._programmatic_role_enable=True
            try:self.role_panel.reset_defaults()
            finally:self._programmatic_role_enable=False
            self._user_role_enabled_override=None
            self._model_user_edited=False
        elif was_record:
            self._programmatic_role_enable=True
            try:self.role_panel.reset_defaults()
            finally:self._programmatic_role_enable=False
            self._user_role_enabled_override=None
            self._model_user_edited=False
            self._set_model_text_programmatic(self._initial_model)
            self._schedule_startup_catalog_refresh()
        else:
            for row in self.role_panel.rows.values():row['authority'].setChecked(False)
            match=self.role_panel.apply_default(include_manual=False)
            if match is not None and self._user_role_enabled_override is None and not self.cloud_model.text().strip():
                self._set_role_enabled_programmatic(True)
            elif not any(e['profile']['provider']=='lmstudio' for e in self.role_panel.catalog.values()):
                self._schedule_startup_catalog_refresh()
        self._controls()
        self.status_label.setText('Yeni görev için hedef, amaç ve model seçin.')

    def _reassign_role_model(self):
        if not self.job_dir or not self.run_id or not self.record or 'role_policy' not in self.record:
            return
        if not self.snapshot or self.snapshot.get('state') in ('completed','cancelled'):
            self.status_label.setText('Tamamlanmış veya iptal edilmiş RUN içinde rol modeli değiştirilemez.')
            return
        candidates=list(self.role_panel.catalog.values())
        seen_ids={c['id'] for c in candidates}
        for pid,profile in self.record['role_policy']['profiles'].items():
            if pid not in seen_ids:
                candidates.append(dict(id=pid,label=profile['provider']+' · '+profile['model'],profile=profile))
                seen_ids.add(pid)
        mon={r['role']:r for r in summarize_role_monitor(self.snapshot)}
        transfer=self.record['role_policy'].get('transfer') or {}
        cloud_allowed=bool(transfer.get('allow_goal') and transfer.get('allow_task_scope'))
        dlg=QDialog(self)
        dlg.setWindowTitle('Rol modelini değiştir (aynı RUN · denetimli)')
        form=QFormLayout(dlg)
        role_combo=QComboBox()
        for role in ('planner','analyst','analyst-review','critic','semantic','critic-final'):
            info=mon.get(role)
            if info:
                lbl=f"{role} [{info['state_label']} · {info['provider']}/{info['model']}]"
            else:
                lbl=role
            role_combo.addItem(lbl,role)
        model_combo=QComboBox()
        comparison_label=QLabel('')
        comparison_label.setWordWrap(True)
        comparison_label.setTextFormat(Qt.PlainText)
        pinned_fb=(self.record['role_policy'].get('fallback') or {})
        pinned_per_role=pinned_fb.get('per_role') if isinstance(pinned_fb.get('per_role'),dict) else {}
        pinned_profiles=self.record['role_policy'].get('profiles') or {}
        def _update_comparison():
            sel_role=role_combo.currentData()
            cur_info=mon.get(sel_role) or {}
            prop=model_combo.currentData()
            cur_prov=cur_info.get('provider') or '?'
            cur_mod=cur_info.get('model') or '—'
            cur_ctx=cur_info.get('context')
            if isinstance(prop,dict):
                from rea_role_policy import profile_capability_summary
                from rea_role_models import transfer_direction
                ps=profile_capability_summary(prop,transfer=transfer)
                direction=transfer_direction(cur_prov,prop.get('provider'))
                consent_bit=('İZİNLİ' if (not ps['is_cloud'] or cloud_allowed) else 'ENGELLİ (bulut izni KAPALI)')
                comparison_label.setText(
                    f"Mevcut: {cur_prov}/{cur_mod} (bağlam={cur_ctx})\n"
                    f"Önerilen: {ps['provider']}/{ps['model']} (bağlam={ps['context']} · {ps['thinking_label']})\n"
                    f"Kimlik/Uç nokta: {ps['endpoint_identity']} · {ps['account_identity']}\n"
                    f"Geçiş yönü: {direction} · İzin: {consent_bit} · Önceki karar provenance kaydı değişmez."
                )
            else:
                comparison_label.setText(f"Mevcut: {cur_prov}/{cur_mod} · Önerilen: seçilmedi")
        def _populate_models_for_role():
            sel_role=role_combo.currentData()
            model_combo.clear()
            pref_entries=self.role_panel.get_role_fallback_preferences(sel_role) if sel_role in ACTIVE_MONITOR_ROLES else []
            if not pref_entries and sel_role in pinned_per_role:
                for pid in pinned_per_role.get(sel_role,()):
                    if pid in pinned_profiles:
                        prof=pinned_profiles[pid]
                        pref_entries.append(dict(id=pid,label=f"{prof['provider']} · {prof['model']}",profile=prof))
            pref_ids=[e['id'] for e in pref_entries]
            ordered=[]
            for idx_p,pe in enumerate(pref_entries,start=1):
                ordered.append((f"[Rol yedek tercihi #{idx_p}] {pe['label']}",pe['profile']))
            for entry in candidates:
                if entry['id'] in pref_ids:
                    continue
                ordered.append((entry['label'],entry['profile']))
            for lbl_txt,prof in ordered:
                is_cloud=prof.get('provider') in ('chatgpt','gemini','antigravity','api_provider')
                ag_missing_acct=False
                if prof.get('provider')=='antigravity':
                    try:
                        prof=self.role_panel.bind_antigravity_profile(prof)
                    except ValueError:
                        ag_missing_acct=True
                suffix=' [Bulut izni KAPALI — engelli]' if (is_cloud and not cloud_allowed) else ''
                if ag_missing_acct:
                    suffix+=' [Beklenen hesap seçilmedi — engelli]'
                model_combo.addItem(lbl_txt+suffix,prof)
            _update_comparison()
        role_combo.currentIndexChanged.connect(lambda _:_populate_models_for_role())
        model_combo.currentIndexChanged.connect(lambda _:_update_comparison())
        _populate_models_for_role()
        reason_edit=QLineEdit('operator_gui_reassignment')
        defer_box=QCheckBox('Rol şu an çalışıyorsa güvenli sınırda (duraklama/tur sonunda) uygula')
        defer_box.setChecked(False)
        defer_box.setToolTip('Çalışan rol çağrısı ortasında güvenli olmayan değişiklik yapılmaz; önceki kararların provenance kaydı değişmez.')
        form.addRow('Rol',role_combo)
        form.addRow('Yeni model',model_combo)
        form.addRow('Mevcut vs Önerilen',comparison_label)
        form.addRow('Gerekçe',reason_edit)
        form.addRow('',defer_box)
        buttons=QDialogButtonBox(QDialogButtonBox.Ok|QDialogButtonBox.Cancel)
        buttons.accepted.connect(dlg.accept);buttons.rejected.connect(dlg.reject)
        form.addRow(buttons)
        if not dlg.exec_():return
        role=role_combo.currentData()
        profile=model_combo.currentData()
        reason=reason_edit.text().strip() or 'operator_gui_reassignment'
        if not profile:return
        role_running=(mon.get(role,{}).get('state')=='running')
        if role_running and defer_box.isChecked():
            # Validate profile locally before deferring so invalid/unapproved cloud switches still fail immediately.
            try:
                from rea_role_policy import _validate_profile_entry,SCHEMA as ROLE_SCHEMA
                modern=self.record['role_policy'].get('schema')==ROLE_SCHEMA
                from rea_model_capabilities import enrich_profile
                norm=enrich_profile(profile) if modern and 'capability_snapshot' not in profile else profile
                _validate_profile_entry(norm,modern=modern,transfer=transfer)
            except Exception as exc:
                self.status_label.setText('Ertelenen rol ataması reddedildi: '+str(exc))
                return
            self._deferred_reassignments[role]=(profile,reason)
            self._render_role_monitor(self.snapshot)
            self.status_label.setText(
                f"⏳ {role} rolü şu an çalışıyor; {profile['provider']}/{profile['model']} ataması güvenli sınırda uygulanmak üzere ertelendi "
                '(önceki kararların provenance kaydı değişmez).'
            )
            return
        try:
            from rea_role_policy import reassign_role_model
            from rea_antigravity_accounts import require_production_antigravity_account_binding
            require_production_antigravity_account_binding(profile, context='rehkc_goal_ui.reassign_role')
            res=reassign_role_model(self.state_path,self.run_id,role,profile,reason=reason)
            self._deferred_reassignments.pop(role,None)
            self._refresh()
            self.status_label.setText(f"{role} rolü {profile['provider']}/{profile['model']} olarak güncellendi (kanıt #{res['evidence_ref']}).")
        except Exception as exc:
            self.status_label.setText('Rol modeli değiştirilemedi: '+str(exc))

    def _choose_policy(self):
        path,_=QFileDialog.getOpenFileName(self._active_dialog_parent(self.policy_button),'Model geçiş politikası','','Politika (*.json)')
        if path:
            try:self.set_policy(load_json(Path(path),private=False))
            except (ValueError,OSError,TypeError,KeyError) as exc:self.status_label.setText('Politika reddedildi: '+str(exc))

    def set_policy(self,value):
        if self.is_running or self.job_dir:return
        policy=decision_policy(value) if value is not None else None
        self.routing_policy=policy
        if policy is None:self.policy_summary.setText('Model geçişi kapalı')
        else:
            lines=[p['provider']+' / '+p['model']+' → '+', '.join(p['tasks'])+'; öncelik '+str(p['priority']) for p in policy['profiles']]
            lines.append('Ortak bütçe: '+json.dumps(policy['limits'],ensure_ascii=False))
            lines.append('Bulut: '+('hedefe özel izin ve OAuth profili yapılandırılmış' if policy['cloud_consent'] and policy['cloud_auth_directory'] else 'izinli değil'))
            self.policy_summary.setText('\n'.join(lines))
        self.cloud_model.setEnabled(policy is None)
        self._sync_workspace_views()

    def _choose_record(self):
        path,_=QFileDialog.getOpenFileName(self,'Statik görev kaydı',str(data_dir()/'goal-runs'),'Görev (run.json)')
        if path:self.open_record(path)

    def start(self):
        if self.is_running or self.engineer_running or self.job_dir:return
        try:
            target=Path(self.target_edit.text().strip()).resolve(strict=True)
            engine=None if self.lab_selection else Path(self.engine_edit.text().strip()).resolve(strict=True)
            if not target.is_file() or (engine is not None and not engine.is_file()):
                raise ValueError('Hedef ve yürütme ortamı seçilmeli')
            goal=self.goal_edit.text().strip()
            procedure=self.ida_procedure.text().strip() if self.lab_ida_profile else ''
            if procedure:
                from rea_ida import validate_ida_action
                validate_ida_action(dict(operation='ida_pseudocode',procedure=procedure))
                if not goal:goal='IDA pseudocode · '+procedure
            assigned=self.role_panel.enabled_box.isChecked()
            if procedure and assigned:
                raise ValueError('Modelsiz doğrudan IDA fonksiyon çağrısı ile rol politikası birlikte seçilemez.')
            if self.lab_selection and (self.routing_policy or self.cloud_model.text().strip()):
                raise ValueError('Seçili statik LAB akışı için doğrudan yerel model veya rol politikası seçin.')
            if self.lab_selection:
                from rea_lab_selection import check_binding
                check_binding(self.lab_selection['profile'],self.lab_selection['binding'])
            primary=self.model.text().strip() or ('role-policy-primary' if assigned else '')
            if not goal or len(goal)>1500 or (not procedure and not primary):raise ValueError('Amaç ve model kimliği gerekli')
            if not procedure:LocalModelAdapter(self.provider.currentText(),self.base.text().strip(),primary)
            if not procedure and not assigned and self.provider.currentText()=='lmstudio':
                lm_state=self.role_panel.lmstudio_state()
                if lm_state is not None and lm_state.get('base')==self.base.text().strip():
                    if lm_state.get('status')=='empty':
                        raise ValueError('LM Studio üzerinde yüklü model bulunamadı; otomatik model yüklenmez. Model yükleyip kataloğu yenileyin veya başka bir sağlayıcı seçin.')
                    if lm_state.get('status')=='loaded' and primary not in (lm_state.get('models') or ()):
                        raise ValueError(f'Seçili LM Studio modeli ({primary}) yüklü katalogda bulunamadı; otomatik model yüklenmez. Yüklü bir model seçin veya kataloğu yenileyin.')
            contract=None
            if self.contract_edit.text().strip():
                if self.task_form.has_requirements():raise ValueError('Form ile eski sözleşme birlikte seçilemez; birini temizleyin.')
                from rea_task_contract import TaskContract
                from rea_analysis import digest_file
                contract=TaskContract.parse(load_json(Path(self.contract_edit.text().strip()),private=False),digest_file(target)).document
            else:
                from rea_analysis import digest_file
                contract=self.task_form.build(digest_file(target))
            ida_spec=None
            if self.lab_ida_profile:
                from rea_lab_ida import parse_profile
                from rea_analysis import digest_file
                target_digest=digest_file(target)
                parse_profile(self.lab_ida_profile,self.lab_selection['binding'])
                pin=self.lab_ida_profile['targets'].get(target_digest)
                if pin is None:raise ValueError('Seçilen PE SHA256, IDA profilinde bulunmuyor')
                if self.ida_open.isChecked() and not pin['isolated_copy']:
                    raise ValueError('Bu IDB izole açmaya yetkili değil')
                if contract is not None:
                    from rea_task_contract import TaskContract
                    parsed_contract=TaskContract.parse(contract,target_digest)
                    req_engine=contract['required_engine']
                    if req_engine and 'ida' not in (req_engine,*contract['alternative_engines']):
                        raise ValueError('Seçili IDA motoru görev şartlarıyla uyuşmuyor')
                    if procedure:
                        parsed_contract.action(dict(operation='ida_pseudocode',procedure=procedure))
                ida_spec=dict(profile=self.lab_ida_profile,allow_isolated_open=self.ida_open.isChecked())
            if self.routing_policy and self.cloud_model.text().strip():raise ValueError('Geçiş politikası ile eski bulut alanı birlikte kullanılamaz')
            role_policy=None
            if assigned:
                if self.routing_policy or self.cloud_model.text().strip():raise ValueError('Rol atamaları ile eski model geçişi/bulut fallback birlikte seçilemez')
                from rea_analysis import digest_file
                role_policy=self.role_panel.document(digest_file(target))
                if role_policy['authority']['full_intervention'] and self.lab_selection is None:
                    raise ValueError('Geniş müdahale yetkisi yalnızca seçilmiş sanal LAB ile kullanılabilir; yerel Kubuntu yetkilendirilemez')
                gos_ctx=getattr(self,'lab_guest_os',None)
                if role_policy['authority']['full_intervention'] and isinstance(gos_ctx,dict) and gos_ctx.get('family')=='linux':
                    raise ValueError('LAB geniş (Windows terminal/x64dbg) yetkisi Linux LAB üzerinde desteklenmez')
            allowed_tools=self.selected_allowed_tools()
            native_dispatch_limit=validate_native_dispatch_limit(
                self.native_dispatch_spin.value() if hasattr(self,'native_dispatch_spin') else NATIVE_DISPATCH_DEFAULT
            )
            codex_policy=None
            if hasattr(self,'codex_intervention_box') and self.codex_intervention_box.isChecked():
                from rea_analysis import digest_file
                candidate_codex=default_codex_intervention_policy(digest_file(target),gateway_status=self.codex_gateway_status)
                candidate_codex['enabled']=True
                codex_policy=validate_codex_intervention_policy(candidate_codex,target_sha256=digest_file(target),gateway_status=self.codex_gateway_status)
            storage=get_platform().storage
            root=storage.private_directory(data_dir()/'goal-runs')
            candidate_job_dir=root/uuid.uuid4().hex
            engineer_policy=None
            if hasattr(self,'engineer_mode_combo') and self.engineer_mode_combo.currentData()!=ENGINEER_MODE_OFF:
                from rea_analysis import digest_file
                scratch_path=candidate_job_dir/'engineer-scratch'
                if self.engineer_mode_combo.currentData()==ENGINEER_MODE_SCOPED_EDIT:
                    storage.private_directory(candidate_job_dir)
                try:
                    engineer_policy=self._build_engineer_policy_for_start(
                        digest_file(target),allowed_tools,scratch_root=scratch_path,
                    )
                except Exception:
                    if candidate_job_dir.exists():
                        import shutil as _shutil
                        _shutil.rmtree(candidate_job_dir,ignore_errors=True)
                    raise
            if self.routing_policy and self.routing_policy['cloud_consent']:
                import hashlib
                digest=hashlib.sha256(target.read_bytes()).hexdigest()
                if self.routing_policy['cloud_consent']['target_sha256']!=digest:raise ValueError('Bulut izni farklı hedefe ait')
            self.job_dir=storage.private_directory(candidate_job_dir)
            if engineer_policy is not None and engineer_policy.get('mode')==ENGINEER_MODE_SCOPED_EDIT:
                stage_isolated_scratch(engineer_policy['source_edit'])
            self.state_path=self.job_dir/'state.sqlite'
            self.record=dict(schema=SCHEMA,target=str(target),engine=str(engine) if engine is not None else '',goal=goal,
                provider=self.provider.currentText(),base=self.base.text().strip(),model=primary,
                cloud_model=self.cloud_model.text().strip(),run_id=None)
            if self.lab_selection:
                self.record['lab_selection']=self.lab_selection
                self._write_pinned_json('lab_selection','lab-selection.json')
                if isinstance(self.lab_hypervisor,dict) and isinstance(self.lab_hypervisor.get('association'),dict):
                    from rea_lab_associations import validate_association
                    assoc=validate_association(self.lab_hypervisor['association'])
                    self.record['lab_association']=assoc
                    self.record['lab_association_sha256']=fingerprint(assoc)
                    self._write_pinned_json('lab_association','lab-association.json')
            if self.x64dbg_gui_enable.isChecked():
                if self.lab_selection is None:
                    raise ValueError('İnteraktif x64dbg GUI yalnızca seçilmiş Windows LAB ile kullanılabilir')
                if procedure:
                    raise ValueError('Modelsiz doğrudan IDA fonksiyon çağrısı ile interaktif x64dbg GUI birlikte seçilemez.')
                self.record['lab_x64dbg_gui']=dict(enabled=True,rounds=4)
            if ida_spec is not None:
                self.record.update(lab_ida=ida_spec,lab_ida_sha256=fingerprint(ida_spec),ida_procedure=procedure)
                self._write_pinned_json('lab_ida','lab-ida-config.json')
            if contract is not None:
                self.record.update(task_contract=contract,task_contract_sha256=fingerprint(contract))
                self._write_pinned_json('task_contract','task-contract.json')
                self.task_form.set_document(contract)
            if self.routing_policy:
                self.record['decision_policy']=self.routing_policy
                self.record['policy_sha256']=fingerprint(self.routing_policy)
                self._write_policy()
            if role_policy is not None:
                self.record.update(role_policy=role_policy,role_policy_sha256=fingerprint(role_policy))
                self._write_pinned_json('role_policy','role-policy.json')
            if role_policy is not None or native_dispatch_limit!=NATIVE_DISPATCH_DEFAULT:
                self.record.update(
                    native_dispatch_limit=native_dispatch_limit,
                    native_dispatch_limit_sha256=fingerprint(dict(native_dispatch_limit=native_dispatch_limit)),
                )
            if allowed_tools is not None:
                self.record.update(allowed_tools=allowed_tools,allowed_tools_sha256=fingerprint(allowed_tools))
            if codex_policy is not None:
                self.record.update(codex_intervention=codex_policy,codex_intervention_sha256=fingerprint(codex_policy))
                self._write_pinned_json('codex_intervention','codex-intervention.json')
            if engineer_policy is not None:
                self.record.update(engineer_policy=engineer_policy,engineer_policy_sha256=fingerprint(engineer_policy))
                self._write_pinned_json('engineer_policy','engineer-policy.json')
            self._write_record()
            if hasattr(self,'privilege_panel'):
                from rea_analysis import digest_file
                self.privilege_panel.bind_durable_run(
                    job_dir=self.job_dir,
                    state_path=self.state_path,
                    run_id=None,
                    target_sha256=digest_file(target),
                    run_state='waiting',
                )
            self._launch()
        except (ValueError,OSError,ContractViolation,RuntimeError) as exc:self.status_label.setText('Başlatılamadı: '+str(exc))
        self._controls()

    def open_record(self,path):
        if self.is_running or self.engineer_running:return
        self._cancel_startup_catalog_refresh()
        try:
            path=Path(path).absolute()
            if path.name!='run.json':raise ValueError('run.json seçin')
            get_platform().storage.private_directory(path.parent)
            record=load_json(path,private=True)
            keys={'schema','target','engine','goal','provider','base','model','cloud_model','run_id'}
            routed=bool(set(record)&{'decision_policy','policy_sha256'})
            if routed:keys|={'decision_policy','policy_sha256'}
            contracted=bool(set(record)&{'task_contract','task_contract_sha256'})
            if contracted:keys|={'task_contract','task_contract_sha256'}
            assigned=bool(set(record)&{'role_policy','role_policy_sha256'})
            if assigned:keys|={'role_policy','role_policy_sha256'}
            remote='lab_selection' in record
            if remote:keys.add('lab_selection')
            has_assoc=bool(set(record)&{'lab_association','lab_association_sha256'})
            if has_assoc:keys|={'lab_association','lab_association_sha256'}
            ida='lab_ida' in record
            if ida:keys|={'lab_ida','lab_ida_sha256','ida_procedure'}
            gui_opt='lab_x64dbg_gui' in record
            if gui_opt:keys.add('lab_x64dbg_gui')
            has_allowed_tools=bool(set(record)&{'allowed_tools','allowed_tools_sha256'})
            if has_allowed_tools:keys|={'allowed_tools','allowed_tools_sha256'}
            has_native_budget=bool(set(record)&{'native_dispatch_limit','native_dispatch_limit_sha256'})
            if has_native_budget:keys|={'native_dispatch_limit','native_dispatch_limit_sha256'}
            has_codex=bool(set(record)&{'codex_intervention','codex_intervention_sha256'})
            if has_codex:keys|={'codex_intervention','codex_intervention_sha256'}
            has_engineer=bool(set(record)&{'engineer_policy','engineer_policy_sha256'})
            if has_engineer:keys|={'engineer_policy','engineer_policy_sha256'}
            if set(record)!=keys or record['schema']!=SCHEMA:raise ValueError('Statik görev kaydı gerekli')
            if any(not isinstance(record[k],str) for k in keys-{'run_id','decision_policy','task_contract','role_policy','lab_selection','lab_association','lab_ida','lab_x64dbg_gui','allowed_tools','native_dispatch_limit','codex_intervention','engineer_policy'}):raise ValueError('Geçersiz kayıt')
            if gui_opt:
                gcfg=record['lab_x64dbg_gui']
                if (not remote or not isinstance(gcfg,dict) or set(gcfg)!={'enabled','rounds'}
                        or gcfg.get('enabled') is not True or type(gcfg.get('rounds')) is not int
                        or not 1<=gcfg['rounds']<=6):
                    raise ValueError('Geçersiz x64dbg GUI görev kaydı')
            if not Path(record['target']).is_absolute() or (not remote and not Path(record['engine']).is_absolute()):
                raise ValueError('Tam dosya yolu gerekli')
            if remote:
                selection=record['lab_selection']
                if (not isinstance(selection,dict) or set(selection)!={'profile','binding'}
                        or not isinstance(selection['profile'],str) or not Path(selection['profile']).is_absolute()
                        or not isinstance(selection['binding'],dict)
                        or record['engine'] or routed or record['cloud_model']
                        or (record.get('ida_procedure') and assigned)
                        or load_json(path.parent/'lab-selection.json',private=True)!=selection):
                    raise ValueError('LAB görev seçimi değişmiş')
            saved_assoc=None
            if has_assoc:
                if not remote:raise ValueError('Proxmox eşlemesi için LAB seçimi gerekli')
                from rea_lab_associations import validate_association
                saved_assoc=validate_association(record['lab_association'])
                if (saved_assoc!=record['lab_association']
                        or fingerprint(saved_assoc)!=record['lab_association_sha256']
                        or load_json(path.parent/'lab-association.json',private=True)!=saved_assoc):
                    raise ValueError('Proxmox LAB eşleme kaydı değişmiş')
                if (saved_assoc.get('worker') is None
                        or saved_assoc['worker']['enrollment_sha256']!=selection['binding'].get('enrollment_sha256')):
                    raise ValueError('Proxmox LAB eşlemesi seçili Worker pini ile uyuşmuyor')
            if record['run_id'] is not None and not re.fullmatch('[a-f0-9]{32}',record['run_id']):raise ValueError('Geçersiz RUN_ID')
            if ida:
                if not remote:raise ValueError('IDA kaydı için LAB gerekli')
                self._saved_ida(record,path.parent)
            if not record.get('ida_procedure'):LocalModelAdapter(record['provider'],record['base'],record['model'])
            if contracted:
                from rea_task_contract import TaskContract
                contract=TaskContract.parse(record['task_contract'])
                if contract.document!=record['task_contract'] or contract.digest!=record['task_contract_sha256']:raise ValueError('Görev şartları kimliği değişmiş')
                if load_json(path.parent/'task-contract.json',private=True)!=contract.document:raise ValueError('Görev şartları dosyası değişmiş')
            policy=decision_policy(record['decision_policy']) if routed else None
            if policy is not None:
                if policy!=record['decision_policy'] or fingerprint(policy)!=record['policy_sha256'] or record['cloud_model']:raise ValueError('Politika kimliği geçersiz')
                if load_json(path.parent/'decision-policy.json',private=True)!=policy:raise ValueError('Politika dosyası değişmiş')
            state=read_state(path.parent/'state.sqlite')
            role_policy=None
            if assigned:
                from rea_role_policy import validate_policy
                role_policy=validate_policy(record['role_policy'])
                if routed or record['cloud_model'] or fingerprint(role_policy)!=record['role_policy_sha256'] or load_json(path.parent/'role-policy.json',private=True)!=role_policy:raise ValueError('Rol ataması değişmiş')
            if has_allowed_tools:
                at=record['allowed_tools']
                if not isinstance(at,list) or not at or any(not isinstance(x,str) or not x for x in at) or fingerprint(at)!=record['allowed_tools_sha256']:
                    raise ValueError('İzinli araç listesi değişmiş')
            if has_native_budget:
                ndl=validate_native_dispatch_limit(record['native_dispatch_limit'])
                if fingerprint(dict(native_dispatch_limit=ndl))!=record['native_dispatch_limit_sha256']:
                    raise ValueError('Yerel statik araç bütçesi bütünlüğü değişmiş')
            if has_codex:
                cp=validate_codex_intervention_policy(record['codex_intervention'],gateway_status=self.codex_gateway_status)
                if cp!=record['codex_intervention'] or fingerprint(cp)!=record['codex_intervention_sha256'] or load_json(path.parent/'codex-intervention.json',private=True)!=cp:
                    raise ValueError('Codex/Bican müdahale politikası değişmiş')
            if has_engineer:
                ep=validate_engineer_policy(
                    record['engineer_policy'],
                    allowed_tools=record.get('allowed_tools'),
                    lab_selected=remote,
                )
                if ep!=record['engineer_policy'] or fingerprint(ep)!=record['engineer_policy_sha256'] or load_json(path.parent/'engineer-policy.json',private=True)!=ep:
                    raise ValueError('Yardımcı Mühendis politikası değişmiş')
            if state and state['configuration'].get('role_policy')!=role_policy:raise ValueError('Kalıcı rol ataması eşleşmiyor')
            if state and state['configuration'].get('allowed_tools')!=record.get('allowed_tools'):raise ValueError('Kalıcı izinli araç listesi eşleşmiyor')
            if state and has_native_budget and state['configuration'].get('native_dispatch_limit')!=record['native_dispatch_limit']:
                raise ValueError('Kalıcı yerel statik araç bütçesi eşleşmiyor')
            if state and state['configuration'].get('codex_intervention')!=record.get('codex_intervention'):raise ValueError('Kalıcı Codex/Bican politikası eşleşmiyor')
            if state and state['configuration'].get('engineer_policy')!=record.get('engineer_policy'):raise ValueError('Kalıcı Yardımcı Mühendis politikası eşleşmiyor')
            if state and state['configuration'].get('decision_routing')!=policy:raise ValueError('Kalıcı politika eşleşmiyor')
            if state and state['configuration'].get('task_contract')!=record.get('task_contract'):raise ValueError('Kalıcı görev şartları eşleşmiyor')
            if state and state['configuration'].get('lab_selection')!=(selection['binding'] if remote else None):
                raise ValueError('Kalıcı LAB kimliği eşleşmiyor')
            if state and state['configuration'].get('lab_association')!=saved_assoc:
                raise ValueError('Kalıcı Proxmox LAB eşlemesi eşleşmiyor')
            if state:self._check_ida_state(record,state['configuration'],state.get('target_sha256'))
            if state and (record['run_id'] not in (None,state['run_id']) or record['target']!=state['target_path']):raise ValueError('Kayıt kimliği eşleşmiyor')
            self._restoring_record=True
            try:
                self.new(_for_record=True);self.set_policy(policy);self.record=record;self.job_dir=path.parent;self.state_path=path.parent/'state.sqlite';self.run_id=record['run_id']
                self.provider.setCurrentText(record['provider'])
                for widget,key in ((self.target_edit,'target'),(self.engine_edit,'engine'),(self.goal_edit,'goal'),(self.base,'base'),(self.model,'model'),(self.cloud_model,'cloud_model')):widget.setText(record[key])
                self.contract_edit.setText(str(path.parent/'task-contract.json') if contracted else '')
                self.task_form.set_document(record.get('task_contract'))
                self._programmatic_role_enable=True
                try:self.role_panel.set_document(record.get('role_policy'))
                finally:self._programmatic_role_enable=False
                self.ida_procedure.setText(record.get('ida_procedure',''))
                self.ida_open.setChecked(record.get('lab_ida',{}).get('allow_isolated_open',False))
                restored_hv = None
                if saved_assoc is not None:
                    vm = saved_assoc['vm']
                    restored_hv = {
                        'provider': saved_assoc['provider'],
                        'association_id': saved_assoc['id'],
                        'label': saved_assoc['label'],
                        'endpoint': saved_assoc['endpoint'],
                        'node': vm['node'],
                        'vmid': vm['vmid'],
                        'vm_name': vm['last_observed_name'],
                        'association': saved_assoc,
                    }
                restored_gos = state['configuration'].get('lab_guest_os') if state else None
                self._set_lab(record.get('lab_selection'),record.get('lab_ida',{}).get('profile'),
                              hypervisor=restored_hv,guest_os=restored_gos)
                self.x64dbg_gui_enable.setChecked(bool(record.get('lab_x64dbg_gui',{}).get('enabled',False)))
                if has_allowed_tools:
                    self.tool_allowlist_group.setChecked(True)
                    allowed_set=set(record['allowed_tools'])
                    for op_name,cb in self.tool_allowlist_checks.items():cb.setChecked(op_name in allowed_set)
                if hasattr(self,'native_dispatch_spin'):
                    saved_ndl=record.get('native_dispatch_limit')
                    if saved_ndl is None and state:
                        st_ndl=state['configuration'].get('native_dispatch_limit')
                        if type(st_ndl) is int and NATIVE_DISPATCH_MIN<=st_ndl<=NATIVE_DISPATCH_MAX:
                            saved_ndl=st_ndl
                    self.native_dispatch_spin.setValue(saved_ndl if saved_ndl is not None else NATIVE_DISPATCH_DEFAULT)
                if has_codex:
                    self.codex_intervention_box.setChecked(bool(record['codex_intervention'].get('enabled',False)))
                if hasattr(self,'privilege_panel'):
                    self.privilege_panel.load_reopened_run(
                        self.state_path,
                        self.run_id or '',
                        target_sha256=(state['target_sha256'] if state else None),
                        run_state=(state['state'] if state else 'reopened'),
                    )
                if has_engineer and hasattr(self,'engineer_mode_combo'):
                    ep_rec=record['engineer_policy']
                    idx_m=self.engineer_mode_combo.findData(ep_rec.get('mode',ENGINEER_MODE_OFF))
                    self.engineer_mode_combo.blockSignals(True)
                    self.engineer_mode_combo.setCurrentIndex(max(0,idx_m))
                    self.engineer_mode_combo.blockSignals(False)
                    self.engineer_max_invocations_spin.setValue(ep_rec.get('max_invocations',ENGINEER_MAX_INVOCATIONS_DEFAULT))
                    if ep_rec.get('max_executed_actions',0)>=1:
                        self.engineer_max_actions_spin.setValue(ep_rec['max_executed_actions'])
                    ops_set=set(ep_rec.get('allowed_operations') or ())
                    for op_name,cb in self.engineer_ops_checks.items():
                        cb.setChecked(op_name in ops_set)
                    se_rec=ep_rec.get('source_edit')
                    if isinstance(se_rec,dict) and hasattr(self,'engineer_source_container'):
                        idx_pk=self.engineer_project_kind_combo.findData(se_rec.get('project_kind',PROJECT_KIND_EXTERNAL))
                        self.engineer_project_kind_combo.blockSignals(True)
                        self.engineer_project_kind_combo.setCurrentIndex(max(0,idx_pk))
                        self.engineer_project_kind_combo.blockSignals(False)
                        self.engineer_confirm_dev_box.setChecked(se_rec.get('project_kind')==PROJECT_KIND_ANKARE_DEV)
                        self.engineer_source_root_edit.setText(str(se_rec.get('source_root','')))
                        self.engineer_allowed_files_edit.setText(', '.join(se_rec.get('allowed_files') or ()))
                    ep_prof=ep_rec.get('profile')
                    if isinstance(ep_prof,dict):
                        ep_pid=fingerprint(ep_prof)
                        self.engineer_provider_combo.blockSignals(True)
                        self.engineer_provider_combo.clear()
                        self.engineer_provider_combo.addItem(ep_prof['provider'],ep_prof['provider'])
                        self.engineer_provider_combo.setCurrentIndex(0)
                        self.engineer_provider_combo.blockSignals(False)
                        self.engineer_model_combo.blockSignals(True)
                        self.engineer_model_combo.clear()
                        self.engineer_model_combo.addItem(ep_prof['model'],ep_pid)
                        self.engineer_model_combo.setCurrentIndex(0)
                        self.engineer_model_combo.blockSignals(False)
                    self._on_engineer_setup_changed()
                self._update_tool_allowlist_note()
                self._update_readiness_view()
                self._refresh();self._controls()
            finally:
                self._restoring_record=False
        except (ValueError,OSError,TypeError,KeyError,RuntimeError) as exc:
            self.status_label.setText('Kayıt açılamadı: '+str(exc))
            self._render_blocked_guidance(None,corruption_error=str(exc))

    def _write_policy(self):
        self._write_pinned_json('decision_policy','decision-policy.json')

    def _write_pinned_json(self,key,name):
        storage=get_platform().storage
        temporary,stream=storage.temporary_file(self.job_dir,'policy-')
        try:
            with stream:
                stream.write((json.dumps(self.record[key],ensure_ascii=False,indent=2)+'\n').encode())
                storage.flush_file(stream)
            storage.atomic_replace(temporary,self.job_dir/name);storage.flush_directory(self.job_dir)
        finally:temporary.unlink(missing_ok=True)

    def _command(self,argv):
        return sys.executable,['-E','-s','-B',str(Path(__file__).with_name('rea_goal_analysis.py')),*argv]

    @staticmethod
    def _saved_ida(record,job):
        from rea_lab_ida import parse_profile
        path=job/'lab-ida-config.json'
        spec=load_json(path,private=True)
        if (spec!=record['lab_ida'] or fingerprint(spec)!=record['lab_ida_sha256']
                or set(spec)!={'profile','allow_isolated_open'} or type(spec['allow_isolated_open']) is not bool):
            raise ValueError('IDA görev profili değişmiş')
        parse_profile(spec['profile'],record['lab_selection']['binding'])
        return path

    @staticmethod
    def _check_ida_state(record,config,target_sha256=None):
        if (config.get('lab_ida')!=record.get('lab_ida')
                or config.get('procedure')!=(record.get('ida_procedure') or None)):
            raise ValueError('SQLite IDA görev kimliği eşleşmiyor')
        worker=config.get('lab_worker') or {}
        if 'lab_ida' not in record:
            if 'ida_sidecar' in worker:
                raise ValueError('SQLite IDA sidecar kaydı beklenmiyordu')
            return
        sidecar=worker.get('ida_sidecar')
        profile=record['lab_ida']['profile']
        if (not isinstance(sidecar,dict) or sidecar.get('endpoint')!=profile['endpoint']
                or not isinstance(sidecar.get('route'),dict)
                or sidecar['route'].get('unit')!=profile['unit']
                or not str(sidecar['route'].get('forward','')).endswith(':'+str(profile['remote_port']))):
            raise ValueError('SQLite IDA sidecar kimliği eşleşmiyor')
        if target_sha256 is not None:
            pin=profile['targets'].get(target_sha256)
            instances=sidecar.get('instances') or {}
            if (pin is None or sidecar.get('databases')!={target_sha256:pin['database']}
                    or sidecar.get('inputs')!={target_sha256:pin['input_path']}
                    or not isinstance(instances.get(target_sha256),str)
                    or not instances[target_sha256]):
                raise ValueError('SQLite IDA hedef veya instance kimliği eşleşmiyor')

    def resume(self):
        if self.engineer_running:return
        if self.record and self.record.get('lab_ida') and self.snapshot and self.snapshot['state']=='completed':
            self._refresh()
            return
        super().resume()

    def _launch(self,resume=False):
        self._output=self._errors=b'';self._stopping=False;self._safe_pause_requested=False
        r=self.record
        args=[r['target'],'--state',str(self.state_path),'--goal',r['goal'],
              '--provider',r['provider'],'--base',r['base'],'--model',r['model'],'--output-tokens','1024','--context','16384']
        if 'lab_selection' in r:
            try:
                path=self.job_dir/'lab-selection.json'
                selection=load_json(path,private=True)
                if selection!=r['lab_selection']:raise ValueError('Yerel LAB seçimi değişmiş')
            except (ValueError,OSError,KeyError,TypeError) as exc:
                self.status_label.setText('Devam reddedildi: '+str(exc));return
            args+=['--lab-config',selection['profile'],'--lab-binding',str(path)]
            if 'lab_association' in r:
                try:
                    from rea_lab_associations import validate_association
                    apath=self.job_dir/'lab-association.json'
                    assoc=validate_association(load_json(apath,private=True))
                    if assoc!=r['lab_association'] or fingerprint(assoc)!=r['lab_association_sha256']:
                        raise ValueError('Yerel Proxmox LAB eşlemesi değişmiş')
                except (ValueError,OSError,KeyError,TypeError) as exc:
                    self.status_label.setText('Devam reddedildi: '+str(exc));return
                args+=['--lab-association',str(apath)]
        else:args+=['--engine',r['engine']]
        if 'lab_ida' in r:
            try:args+=['--lab-ida-config',str(self._saved_ida(r,self.job_dir))]
            except (OSError,ValueError,KeyError,TypeError) as exc:
                self.status_label.setText('IDA görev kaydı reddedildi: '+str(exc));return
            if r['ida_procedure']:args+=['--lab-ida-procedure',r['ida_procedure']]
        if r.get('lab_x64dbg_gui',{}).get('enabled'):
            args+=['--enable-x64dbg-gui','--rounds',str(r['lab_x64dbg_gui'].get('rounds',4))]
        args+=['--resume',self.run_id] if resume else ['--durable']
        if 'task_contract' in r:
            try:
                from rea_task_contract import TaskContract
                contract=TaskContract.parse(load_json(self.job_dir/'task-contract.json',private=True))
                if contract.document!=r['task_contract'] or contract.digest!=r['task_contract_sha256']:raise ValueError('Görev şartları değişmiş')
            except (ValueError,OSError,KeyError,TypeError,RuntimeError) as exc:
                self.status_label.setText('Devam reddedildi: '+str(exc));return
            args+=['--task-contract',str(self.job_dir/'task-contract.json')]
        if 'decision_policy' in r:
            try:
                policy=decision_policy(load_json(self.job_dir/'decision-policy.json',private=True))
                if policy!=r['decision_policy'] or fingerprint(policy)!=r['policy_sha256']:raise ValueError('Politika değişmiş')
            except (ValueError,OSError,KeyError,TypeError) as exc:
                self.status_label.setText('Devam reddedildi: '+str(exc));return
            args+=['--decision-policy',str(self.job_dir/'decision-policy.json')]
        if r['cloud_model']:args+=['--allow-cloud','--cloud-model',r['cloud_model']]
        if 'role_policy' in r:
            try:
                from rea_role_policy import validate_policy
                from rea_antigravity_accounts import require_production_antigravity_account_binding
                role_policy=validate_policy(load_json(self.job_dir/'role-policy.json',private=True))
                if role_policy!=r['role_policy'] or fingerprint(role_policy)!=r['role_policy_sha256']:raise ValueError('Rol atamaları değişmiş')
                if not resume:
                    require_production_antigravity_account_binding(role_policy, context='rehkc_goal_ui.start')
                else:
                    eff_profiles={}
                    ov_map=(self.snapshot.get('role_overrides') or {}) if isinstance(self.snapshot,dict) else {}
                    for _rn,_rr in role_policy['roles'].items():
                        if _rn in ov_map and isinstance(ov_map[_rn],dict) and isinstance(ov_map[_rn].get('profile'),dict):
                            eff_profiles[_rn]=ov_map[_rn]['profile']
                        else:
                            eff_profiles[_rn]=role_policy['profiles'][_rr['profile']]
                    require_production_antigravity_account_binding({'profiles':eff_profiles}, context='rehkc_goal_ui.resume')
                _uses_ag=any(isinstance(p,dict) and p.get('provider')=='antigravity' for p in (role_policy.get('profiles') or {}).values())
                if _uses_ag:
                    from rea_antigravity_adapter import is_login_terminal_session_active
                    if is_login_terminal_session_active():
                        raise RuntimeError('Resmi Antigravity CLI oturum geçiş terminali açıkken görev başlatılamaz (önce terminali kapatıp yeniden doğrulayın)')
                    if hasattr(self,'role_panel') and (self.role_panel.antigravity_state() or {}).get('status')=='reprobe_required':
                        raise RuntimeError('Antigravity CLI oturumu yeniden doğrulanmadan (reprobe_required) görev başlatılamaz')
            except (ValueError,OSError,KeyError,TypeError,RuntimeError) as exc:
                self.status_label.setText('Devam reddedildi: '+str(exc));return
            args+=['--role-policy',str(self.job_dir/'role-policy.json')]
        if 'allowed_tools' in r:
            if fingerprint(r['allowed_tools'])!=r.get('allowed_tools_sha256'):
                self.status_label.setText('Devam reddedildi: İzinli araç listesi değişmiş');return
            args+=['--allowed-tools',','.join(r['allowed_tools'])]
        if 'native_dispatch_limit' in r:
            try:
                ndl=validate_native_dispatch_limit(r['native_dispatch_limit'])
                if fingerprint(dict(native_dispatch_limit=ndl))!=r.get('native_dispatch_limit_sha256'):
                    raise ValueError('Yerel statik araç bütçesi değişmiş')
            except (ValueError,TypeError) as exc:
                self.status_label.setText('Devam reddedildi: '+str(exc));return
            args+=['--native-dispatch-limit',str(ndl)]
        if 'codex_intervention' in r:
            try:
                cp_path=self.job_dir/'codex-intervention.json'
                cp_doc=validate_codex_intervention_policy(load_json(cp_path,private=True),gateway_status=self.codex_gateway_status)
                if cp_doc!=r['codex_intervention'] or fingerprint(cp_doc)!=r.get('codex_intervention_sha256'):
                    raise ValueError('Codex/Bican müdahale politikası değişmiş')
            except (ValueError,OSError,KeyError,TypeError,RuntimeError) as exc:
                self.status_label.setText('Devam reddedildi: '+str(exc));return
            args+=['--codex-intervention-policy',str(cp_path)]
        if 'engineer_policy' in r:
            try:
                ep_path=self.job_dir/'engineer-policy.json'
                ep_doc=validate_engineer_policy(
                    load_json(ep_path,private=True),
                    allowed_tools=r.get('allowed_tools'),
                    lab_selected='lab_selection' in r,
                )
                if ep_doc!=r['engineer_policy'] or fingerprint(ep_doc)!=r.get('engineer_policy_sha256'):
                    raise ValueError('Yardımcı Mühendis politikası değişmiş')
                from rea_antigravity_accounts import require_production_antigravity_account_binding
                if not resume:
                    require_production_antigravity_account_binding(ep_doc, context='rehkc_goal_ui.start.engineer')
                else:
                    eff_ep_prof=ep_doc.get('profile')
                    if isinstance(self.snapshot,dict) and isinstance(self.snapshot.get('engineer_override'),dict):
                        ov_p=self.snapshot['engineer_override'].get('profile')
                        if isinstance(ov_p,dict):eff_ep_prof=ov_p
                    if isinstance(eff_ep_prof,dict):
                        require_production_antigravity_account_binding(eff_ep_prof, context='rehkc_goal_ui.resume.engineer')
                _ep_prof=ep_doc.get('profile') if not resume else eff_ep_prof
                if isinstance(_ep_prof,dict) and _ep_prof.get('provider')=='antigravity':
                    from rea_antigravity_adapter import is_login_terminal_session_active
                    if is_login_terminal_session_active():
                        raise RuntimeError('Resmi Antigravity CLI oturum geçiş terminali açıkken Yardımcı Mühendis başlatılamaz')
                    if hasattr(self,'role_panel') and (self.role_panel.antigravity_state() or {}).get('status')=='reprobe_required':
                        raise RuntimeError('Antigravity CLI oturumu yeniden doğrulanmadan (reprobe_required) Yardımcı Mühendis başlatılamaz')
            except (ValueError,OSError,KeyError,TypeError,RuntimeError) as exc:
                self.status_label.setText('Devam reddedildi: '+str(exc));return
            args+=['--engineer-policy',str(ep_path)]
        program,args=self._command(args)
        self.process.setProgram(program);self.process.setArguments(args)
        self.status_label.setText('Ajan görevi başlatılıyor…');self.process.start();self.timer.start();self._controls()

    def _render_tasks(self,tasks):
        self.stages.setRowCount(len(tasks));self.progress.setRange(0,max(1,len(tasks)))
        self.progress.setValue(sum(t['state']=='completed' for t in tasks.values()))
        for row,(name,task) in enumerate(tasks.items()):
            for col,value in enumerate((name,STATES.get(task['state'],task['state']),str(task['attempts']))):self.stages.setItem(row,col,QTableWidgetItem(value))

    def _refresh(self):
        if not self.state_path:return
        try:
            state=read_state(self.state_path)
            if state is None:return
            if self.run_id and self.run_id!=state['run_id']:raise ValueError('RUN_ID değişti')
            if self.record['target']!=state['target_path'] or self.record['goal']!=state['configuration']['goal']:raise ValueError('Hedef/amaç eşleşmiyor')
            if not self.run_id:
                self.run_id=state['run_id'];self.record['run_id']=self.run_id;self._write_record()
            cfg=state['configuration'];self._check_ida_state(self.record,cfg,state.get('target_sha256'))
            identity=cfg.get('model',{})
            primary=identity.get('primary',identity)
            if not self.record.get('ida_procedure') and 'role_policy' not in self.record and any(primary.get(k)!=self.record[v] for k,v in (('provider','provider'),('origin','base'),('model','model'))):raise ValueError('Model yapılandırması eşleşmiyor')
            if cfg.get('role_policy')!=self.record.get('role_policy'):raise ValueError('Rol ataması yapılandırması eşleşmiyor')
            if 'native_dispatch_limit' in self.record and cfg.get('native_dispatch_limit')!=self.record['native_dispatch_limit']:
                raise ValueError('Yerel statik araç bütçesi yapılandırması eşleşmiyor')
            if 'lab_selection' in self.record:
                if cfg.get('lab_selection')!=self.record['lab_selection']['binding'] or 'engine' in cfg:
                    raise ValueError('LAB yapılandırması eşleşmiyor')
                if cfg.get('lab_association')!=self.record.get('lab_association'):
                    raise ValueError('Proxmox LAB eşleme yapılandırması eşleşmiyor')
            elif cfg['engine']['path']!=self.record['engine']:raise ValueError('Motor yapılandırması eşleşmiyor')
            if cfg.get('decision_routing')!=self.record.get('decision_policy'):raise ValueError('Politika yapılandırması eşleşmiyor')
            if cfg.get('task_contract')!=self.record.get('task_contract'):raise ValueError('Görev şartları yapılandırması eşleşmiyor')
            if cfg.get('engineer_policy')!=self.record.get('engineer_policy'):raise ValueError('Yardımcı Mühendis politikası yapılandırması eşleşmiyor')
            self.snapshot=state
            self._state_corrupted=False
            events=[e for e in state['evidence'] if e['agent']=='model-router' or e['kind'] in (
                'model_failure','critic_quality_assessment','narrative_audit',
                'role_model_reassignment','role_explicit_fallback','role_fallback_blocked','role_fallback_exhausted',
                'routing_inference_receipt','model_provider_stop','operator_run_cancelled',
                'operator_pause_requested','operator_safe_pause_reached',
                'native_dispatch_budget_pinned','codex_intervention_audit',
                'engineer_proposal','engineer_action_decision','engineer_action_result',
                'engineer_patch_decision','engineer_patch_result',
                'engineer_promotion_decision','engineer_promotion_result',
                'engineer_invocation_failed','engineer_model_reassignment','engineer_action_audit')]
            self.routing_text.setPlainText(json.dumps(dict(budget=state.get('consumed'),linked_runs=state.get('linked_runs',[]),events=events),ensure_ascii=False,indent=2))
            if hasattr(self,'events_text'):
                durable_ev=read_events(self.state_path,self.run_id,limit=80)
                self.events_text.setPlainText(json.dumps(durable_ev,ensure_ascii=False,indent=2))
            self.run_label.setText('RUN_ID: '+self.run_id+'\nKayıt: '+str(self.job_dir/'run.json'))
            self._render_tasks(state['tasks'])
            self._render_role_monitor(state)
            self._render_engineer_panel(state)
            self._render_blocked_guidance(state)
            if hasattr(self,'privilege_panel'):
                real_fence=None
                real_state=state.get('state','waiting')
                try:
                    auth_ctx=read_authoritative_run_context(self.state_path,expected_run_id=self.run_id)
                    real_fence=auth_ctx['run_lifecycle_fence']
                    real_state=auth_ctx['run_state']
                except Exception:
                    pass
                self.privilege_panel.bind_durable_run(
                    job_dir=self.job_dir,
                    state_path=self.state_path,
                    run_id=self.run_id,
                    target_sha256=state.get('target_sha256'),
                    run_state=real_state,
                    run_fence=real_fence,
                    reopened=bool(self._restoring_record),
                )
            if self._deferred_reassignments and not self.is_running:
                self._apply_deferred_reassignments(state)
            report=state['report']
            if report and report.get('mode')=='lab-ida-static':
                self.report_text.setPlainText(self._render_ida_report(report,state))
                self.status_label.setText('Görev: '+STATES.get(state['state'],state['state'])+
                    ' — IDA pseudocode araç gözlemidir; fonksiyonel doğruluk ispatı değildir.')
            elif report:
                from rea_narrative import render_report
                sections=[s for s in (self._render_role_summary(state),self._render_ida_observations(state),self._render_lab_tool_observations(state),render_report(report)) if s]
                self.report_text.setPlainText('\n\n'.join(sections))
                self.status_label.setText('Görev: '+STATES.get(state['state'],state['state'])+' — model yorumu bağımsız ispat değildir.')
            else:
                sections=[s for s in (self._render_role_summary(state),self._render_ida_observations(state),self._render_lab_tool_observations(state)) if s]
                if sections:self.report_text.setPlainText('\n\n'.join(sections))
                self.status_label.setText('Görev: '+STATES.get(state['state'],state['state'])+
                    (' — IDA araç gözlemi; fonksiyonel doğruluk ispatı değildir.'
                     if self.record.get('ida_procedure') else ' — model yorumu bağımsız ispat değildir.'))
            self.evidence_table.blockSignals(True)
            self.evidence_table.setRowCount(len(state['evidence']))
            for row,e in enumerate(state['evidence']):
                for col,value in enumerate((e['agent'],str(e['id']),e['kind'])):self.evidence_table.setItem(row,col,QTableWidgetItem(value))
            self.evidence_table.blockSignals(False);self._controls()
        except (ValueError,OSError,KeyError) as exc:
            self.snapshot=None;self._state_corrupted=True;self.routing_text.clear();self.report_text.clear();self.evidence_table.setRowCount(0);self.evidence_text.clear()
            if hasattr(self,'events_text'):self.events_text.clear()
            self._render_role_monitor(None)
            self._render_engineer_panel(None)
            self._render_blocked_guidance(None,corruption_error=str(exc))
            self.status_label.setText('Kayıt doğrulanamadı: '+str(exc))
            self._controls()

    @staticmethod
    def _render_ida_report(report, state):
        value=report['result']
        op=value['lab_operation']
        info=op['identity']
        prov=value.get('provenance') or {}
        server=prov.get('server') or {}
        route=info.get('route') or {}
        refs=[]
        for row in state.get('evidence',[]):
            if row['kind'] in ('lab_ida_completion','static_provider_observation','tool_result','operation_receipt','lab_ida_finished'):
                refs.append(row['kind']+' #'+str(row['id']))
        task_receipts=[name+'=#'+str(t['receipt']) for name,t in (state.get('tasks') or {}).items() if t.get('receipt')]
        lines=[
            'IDA · '+str(value['result']['name'])+' · '+str(value['address']),
            'RUN_ID: '+str(info['run_id']),
            'Operation ID: '+str(op['operation_id']),
            'LAB: '+str(info['lab']['lab_id']),
            'Worker: '+str(info['lab']['worker_id']),
            'Makine: '+str(info['lab']['machine_id']),
            'Tünel: '+str(route.get('unit',''))+' ('+str(route.get('forward',''))+')',
            'IDB: '+str(info['database']['path']),
            'Instance: '+str(info['database']['instance']),
            'Gömülü PE yolu (IDB): '+str(info['database']['input_path']),
            'Hedef PE SHA256: '+str(info['target_sha256']),
            'MCP kaynak: '+str(prov.get('source','official Hex-Rays IDA MCP'))
                +' · '+str(server.get('name','ida'))+' '+str(server.get('version',''))
                +' · '+str(prov.get('endpoint',''))+' · '+str(prov.get('transport',''))
                +' / '+str(prov.get('protocol','')),
            'Şablon / Domain API: '+str(prov.get('template_version',''))
                +' / '+str(prov.get('domain_reference_version','')),
            'Kanıt #'+str(value['evidence_ref'])
                +(' · Referanslar: '+', '.join(refs) if refs else '')
                +(' · Receipt: '+', '.join(task_receipts) if task_receipts else ''),
            'Doğrulama sınırı: Bu çıktı araç gözlemidir (functional_equivalence_verified=false); '
                'fonksiyonel doğruluk ispatı değildir ve model yorumu içermez. '
                'IDB içindeki db.sha256 güncel disk tasdiki değildir.',
            '',
            '--- IDA PSEUDOCODE (DÜZ METİN ARAÇ GÖZLEMİ) ---',
            str(value['result']['text']),
        ]
        return '\n'.join(lines)

    @staticmethod
    def _render_role_summary(state):
        decisions=[e for e in state.get('evidence',[]) if e['kind']=='agent_decision']
        fallbacks=[e for e in state.get('evidence',[]) if e['kind']=='role_explicit_fallback']
        blocked_fbs=[e for e in state.get('evidence',[]) if e['kind']=='role_fallback_blocked']
        exhausted=[e for e in state.get('evidence',[]) if e['kind']=='role_fallback_exhausted']
        reassignments=[e for e in state.get('evidence',[]) if e['kind']=='role_model_reassignment']
        if not decisions and not fallbacks and not blocked_fbs and not exhausted and not reassignments:return ''
        lines=['ÇOK AJANLI MODEL KAYITLARI (model yorumları bağımsız ispat değildir)']
        for row in decisions:
            p=row.get('payload') or {}
            tr=p.get('transport') or {}
            dec=p.get('decision') or {}
            usage=p.get('usage') or {}
            lines.append(
                f"• #{row['id']} [{p.get('role',row['agent'])}] {tr.get('provider','?')}/{p.get('model','?')} "
                f"· assessment={dec.get('assessment','?')} · actions={len(dec.get('actions') or [])} "
                f"· refs={dec.get('evidence_refs') or []} · usage={usage}")
        for row in fallbacks:
            p=row.get('payload') or {}
            prev=p.get('from_model') or {}
            nxt=p.get('to_model') or {}
            slot=p.get('bench_index','?')
            cat=p.get('category','')
            scope=p.get('fallback_scope','shared_bench')
            direction=p.get('transfer_direction','')
            dir_bit=f", {direction}" if direction else ''
            lines.append(
                f"• YEDEK GEÇİŞİ #{row['id']} [{p.get('role')}] ({scope} #{slot}, {cat}{dir_bit}) {p.get('timestamp_utc','')} : "
                f"{prev.get('provider')}/{prev.get('model')} → {nxt.get('provider')}/{nxt.get('model')} ({p.get('reason','')})")
        for row in blocked_fbs:
            p=row.get('payload') or {}
            fm=p.get('failed_model') or {}
            lines.append(
                f"• YEDEK ENGELLENDİ #{row['id']} [{p.get('role')}] ({p.get('block_reason','')}, {p.get('category','')}) : "
                f"{fm.get('provider')}/{fm.get('model')} · auto_fallback={p.get('auto_fallback_enabled')}")
        for row in exhausted:
            p=row.get('payload') or {}
            lines.append(
                f"• YEDEKLER TÜKENDİ #{row['id']} [{p.get('role')}] {p.get('timestamp_utc','')} : "
                f"denenen={p.get('attempted_slots')} · {p.get('last_error','')}")
        for row in reassignments:
            p=row.get('payload') or {}
            prev=p.get('previous_model') or {}
            nxt=p.get('new_model') or {}
            lines.append(
                f"• ROL DEĞİŞİKLİĞİ #{row['id']} [{p.get('role')}] {p.get('timestamp_utc','')} : "
                f"{prev.get('provider')}/{prev.get('model')} → {nxt.get('provider')}/{nxt.get('model')} ({p.get('reason','')})")
        return '\n'.join(lines)

    @staticmethod
    def _render_ida_observations(state):
        blocks=[]
        for row in state.get('evidence',[]):
            if row['kind']!='tool_result':continue
            payload=row.get('payload') or {}
            result=payload.get('result') or {}
            if not isinstance(result,dict) or result.get('engine')!='ida':continue
            data=result.get('result') or {}
            prov=result.get('provenance') or {}
            server=prov.get('server') or {}
            db=result.get('database') or {}
            lab_op=result.get('lab_operation') or {}
            info=lab_op.get('identity') or {}
            lab=info.get('lab') or {}
            blocks.append('\n'.join((
                'ARAÇ GÖZLEMİ (IDA MCP — model yorumundan ayrı, fonksiyonel doğruluk ispatı değildir)',
                'Fonksiyon: '+str(data.get('name',''))+' · '+str(result.get('address','')),
                'LAB: '+str(lab.get('lab_id',''))+' · Worker: '+str(lab.get('worker_id','')),
                'IDB: '+str(db.get('path',''))+' · Instance: '+str(db.get('instance_id','')),
                'Hedef PE SHA256: '+str(prov.get('target_sha256','')),
                'MCP kaynak: '+str(prov.get('source',''))+' · '+str(server.get('name','ida'))+' '+str(server.get('version','')),
                'Kanıt: tool_result #'+str(row['id'])+' / static_provider_observation #'+str(result.get('evidence_ref','')),
                '',
                str(data.get('text','')),
            )))
        return '\n\n'.join(blocks)

    @staticmethod
    def _render_lab_tool_observations(state):
        blocks=[]
        for row in state.get('evidence',[]):
            if row['kind']=='x64dbg_gui_cleanup':
                p=row.get('payload') or {}
                origin=p.get('cleanup_origin','?')
                is_model=origin=='model_action'
                title=('OTURUM TEMİZLİĞİ (İNTERAKTİF x64dbg GUI · Model Kararı)'
                       if is_model else 'OTURUM TEMİZLİĞİ (İNTERAKTİF x64dbg GUI · Güvenlik Ağı)')
                role_line=(f" · Rol: {p.get('role','?')} (karar #{p.get('decision_evidence','?')})"
                           if is_model and p.get('role') else '')
                blocks.append('\n'.join((
                    title,
                    f"Durum: {p.get('status','?')} · Kaynak: {origin}{role_line} · Gerekçe: {p.get('reason','')}",
                    f"Debugger PID={p.get('debugger_pid')} · Çıkış doğrulandı={p.get('debugger_verified_exited')} "
                    f"· Debuggee çıkışı={p.get('debuggee_verified_exited')} · Fixture SHA256 korundu={p.get('fixture_sha256_unchanged')} "
                    f"· Geçici dizin silindi={p.get('session_dir_removed')} · Kanıt #{row['id']}",
                )))
                continue
            if row['kind']!='tool_result':continue
            payload=row.get('payload') or {}
            result=payload.get('result') or {}
            if not isinstance(result,dict) or result.get('engine') not in ('windows-lab-tools','windows-x64dbg-gui'):continue
            prov=result.get('provenance') or {}
            data=result.get('result') or {}
            lab_op=result.get('lab_operation') or {}
            is_gui=result.get('engine')=='windows-x64dbg-gui'
            header=('ARAÇ GÖZLEMİ (İNTERAKTİF x64dbg GUI · Session 1, model yorumundan ayrı)'
                    if is_gui else 'ARAÇ GÖZLEMİ (SEÇİLİ WINDOWS LAB — LAB geniş, model yorumundan ayrı)')
            obs_kind='x64dbg_gui_observation' if is_gui else 'lab_tool_observation'
            lines=[
                header,
                f"İşlem: {result.get('operation','')} v{result.get('version','')} · Konak: {result.get('host_name','')} · Hesap: {result.get('account','')}",
                f"LAB: {prov.get('lab_id','')} · Makine: {prov.get('machine_id','')} · Rol: {prov.get('role','')} (karar #{prov.get('decision_evidence','')})",
                f"Operation ID: {lab_op.get('operation_id','')} · Kanıt: tool_result #{row['id']} / {obs_kind} #{result.get('evidence_ref','')}",
            ]
            if is_gui and isinstance(data.get('debugger'),dict):
                dbg=data['debugger']
                lines.append(
                    f"Debugger PID={dbg.get('pid')} · Session={dbg.get('session_id')} · SID={dbg.get('user_sid')} "
                    f"· HWND={dbg.get('hwnd')} · Görünür={dbg.get('window_visible')} · Pencere={dbg.get('window_title','')}"
                )
            if 'exit_code' in data:
                lines.append(f"Çıkış: {data.get('exit_code')} · Zaman aşımı: {data.get('timed_out')} · Süre: {data.get('elapsed_ms')} ms")
                if data.get('stdout'):lines.append('STDOUT:\n'+str(data['stdout'])[:1000])
                if data.get('stderr'):lines.append('STDERR:\n'+str(data['stderr'])[:500])
            else:
                lines.append(json.dumps(data,ensure_ascii=False,indent=2)[:1500])
            blocks.append('\n'.join(lines))
        return '\n\n'.join(blocks)

    def _show_evidence(self):
        row=self.evidence_table.currentRow();item=self.evidence_table.item(row,1)
        if not item or not self.snapshot:return
        value=next((e for e in self.snapshot['evidence'] if e['id']==int(item.text())),None)
        self.evidence_text.setPlainText(json.dumps(value,ensure_ascii=False,indent=2))

    def _finished(self,code,status):
        self.timer.stop();self._drain();self._safe_pause_requested=False;self._refresh()
        if status==QProcess.CrashExit:self.status_label.setText('Yerel istemci kesildi. Aynı görevden devam kaydı korundu.')
        elif code!=0:self.status_label.setText('Görev tamamlanamadı; işlem günlüğünü inceleyin.')
        else:
            try:
                value=json.loads(self._output)
                if not isinstance(value,dict) or not self.snapshot or value.get('run_id')!=self.run_id or value.get('target_sha256')!=self.snapshot['target_sha256']:raise ValueError('Kimlik eşleşmiyor')
                if value.get('status')=='paused':
                    prefix='Güvenli adımda duraklatıldı: ' if value.get('safe_pause') else ''
                    self.status_label.setText((prefix+str(value.get('reason','Görev duraklatıldı')))[:300])
            except (ValueError,TypeError):self.status_label.setText('İstemci yanıtı doğrulanamadı; kalıcı kaydı inceleyin.')
        self._controls()


def install_goal_action(window):
    menu=window.menuBar().addMenu('Otonom analiz')
    action=menu.addAction('Amaç odaklı statik analiz…')
    action.setObjectName('goal_analysis');window.goal_dialog=None
    def _ensure_goal_dialog():
        if window.goal_dialog is None:
            window.goal_dialog=GoalDialog(window,getattr(window,'target_path',''),window.settings.get('rea_bin',''),
                                          copy.deepcopy(window.settings),reuse_on_close=True)
            QApplication.instance().aboutToQuit.connect(window.goal_dialog._on_application_quit)
        return window.goal_dialog
    def show():
        dlg=_ensure_goal_dialog()
        dlg.show();dlg.setWindowState(dlg.windowState() & ~Qt.WindowMinimized);dlg.raise_();dlg.activateWindow()
    action.triggered.connect(show)

    settings_action=menu.addAction('Analiz ayarları…')
    settings_action.setObjectName('goal_analysis_settings')
    settings_action.triggered.connect(lambda:(show(),_ensure_goal_dialog().show_analysis_settings()))

    roles_action=menu.addAction('Rol ve model atamaları…')
    roles_action.setObjectName('goal_role_assignments')
    roles_action.triggered.connect(lambda:(show(),_ensure_goal_dialog().show_role_assignments()))

    providers_action=menu.addAction('Sağlayıcı ve hesap yönetimi (Antigravity / OAuth / Yerel)…')
    providers_action.setObjectName('goal_provider_accounts')
    providers_action.triggered.connect(lambda:(show(),_ensure_goal_dialog().show_provider_accounts()))

    menu.addSeparator()

    evaluation_action=menu.addAction('Bağımsız model değerlendirmesi…')
    evaluation_action.setObjectName('model_evaluation');window.model_evaluation_dialog=None
    def evaluate():
        from rehkc_model_evaluation_ui import ModelEvaluationDialog
        if window.model_evaluation_dialog is None:window.model_evaluation_dialog=ModelEvaluationDialog(window,window.settings.get('rea_bin',''))
        window.model_evaluation_dialog.show();window.model_evaluation_dialog.raise_()
    evaluation_action.triggered.connect(evaluate)

    lab_action=menu.addAction('LAB bağlantıları (Proxmox VE / Worker)…')
    lab_action.setObjectName('lab_connections');window.lab_dialog=None
    def manage_labs():
        if window.lab_dialog is None:window.lab_dialog=LabDialog(window,choose=False)
        elif window.lab_dialog.probe.state()==QProcess.NotRunning:window.lab_dialog._reload()
        window.lab_dialog.show();window.lab_dialog.raise_();window.lab_dialog.activateWindow()
    lab_action.triggered.connect(manage_labs)
