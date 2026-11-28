"""Qt operator role assignments. Catalogue reads only; never load/probe/infer."""
import copy
import json
from pathlib import Path
import threading
from PyQt5.QtCore import QEvent,Qt,QThread,QTimer,pyqtSignal
from PyQt5.QtWidgets import (QApplication,QGroupBox,QVBoxLayout,QHBoxLayout,QCheckBox,QPushButton,QLabel,
    QTableWidget,QTableWidgetItem,QComboBox,QSpinBox,QFileDialog,QDialog,QPlainTextEdit,
    QDialogButtonBox,QLineEdit,QFormLayout,QListWidget,QListWidgetItem)
from rea_antigravity_accounts import (
    ACCOUNT_KINDS,
    AntigravityAccountStore,
    _sanitize_diagnostic_text,
    expected_account_binding,
    format_account_display,
    inspect_legacy_antigravity_profiles,
    launch_official_cli_login,
    official_cli_switch_plan,
    terminate_login_session,
)
from rea_role_policy import (ROLES,ACTIVE_STATIC_ROLES,OPTIONAL_LEGACY_ROLES,ACTIVE_FALLBACK_ROLES,
                             SCHEMA,LEGACY_SCHEMA,AUTHORITY,validate_policy,local_catalog,
                             ollama_catalog,chatgpt_catalog,gemini_catalog,cloud_proof,antigravity_catalog,
                             api_provider_catalog,test_model_connection,profile_capability_summary,
                             evaluate_role_map_diagnostics,inspect_provider_health,
                             parse_antigravity_model_meta,summarize_antigravity_catalog_counts,
                             format_antigravity_catalog_counts)
from rea_model_capabilities import LEGACY,enrich_profile
from rea_operations import fingerprint
from rea_task_store import RecoveryRequired
_workers=set()


def _worker_running(worker):
    if worker is None:return False
    try:return bool(worker.isRunning())
    except RuntimeError:return False


class CatalogueWorker(QThread):
    result=pyqtSignal(list,str)
    def __init__(self,base,*,request_seq=0,auto=False):
        super().__init__()
        self.base=base
        self.request_seq=request_seq
        self.auto=auto
        self.ok=False
        self.error=''
    def run(self):
        if self.isInterruptionRequested():return
        try:
            entries=local_catalog(self.base)
            self.ok=True
            self.error=''
            self.result.emit(entries,'Yalnız metadata okundu; model yüklenmedi veya sınanmadı.')
        except Exception as exc:
            self.ok=False
            self.error=str(exc)[:300]
            self.result.emit([],self.error)


class OllamaCatalogueWorker(QThread):
    result=pyqtSignal(list,str)
    def __init__(self,base):super().__init__();self.base=base
    def run(self):
        if self.isInterruptionRequested():return
        try:self.result.emit(ollama_catalog(self.base,check=self._check_cancelled),'Ollama kurulu modeller listelendi; inference yapılmadı.')
        except Exception as exc:self.result.emit([],'Ollama katalog hatası: '+str(exc)[:300])

    def _check_cancelled(self):
        if self.isInterruptionRequested():
            raise RuntimeError('Ollama katalog yenilemesi iptal edildi.')


class ChatGPTCatalogueWorker(QThread):
    result=pyqtSignal(list,str)
    def __init__(self,auth_directory):super().__init__();self.auth_directory=auth_directory
    def run(self):
        if self.isInterruptionRequested():return
        try:self.result.emit(chatgpt_catalog(self.auth_directory,check=self._check_cancelled),'ChatGPT OAuth modelleri listelendi (token gösterilmedi; inference yapılmadı).')
        except Exception as exc:self.result.emit([],'ChatGPT OAuth katalog hatası: '+str(exc)[:300])

    def _check_cancelled(self):
        if self.isInterruptionRequested():
            raise RuntimeError('ChatGPT katalog yenilemesi iptal edildi.')


class GeminiCatalogueWorker(QThread):
    result=pyqtSignal(list,str)
    def run(self):
        if self.isInterruptionRequested():return
        try:self.result.emit(gemini_catalog(),'Gemini REST API modelleri listelendi.')
        except Exception as exc:self.result.emit([],'Gemini API kullanılamıyor: '+str(exc)[:300])


class AntigravityCatalogueWorker(QThread):
    result=pyqtSignal(list,str,dict)
    def __init__(self,*,expected_account=None):
        super().__init__()
        self.expected_account=copy.deepcopy(expected_account) if expected_account is not None else None
    def run(self):
        if self.isInterruptionRequested():return
        import rea_antigravity_adapter as _ag
        try:
            if _ag.list_models is _ag._REAL_LIST_MODELS:
                info=_ag.probe_health(
                    _ag.ACCOUNT_VERIFIED_BRIDGE,
                    expected_account=self.expected_account,
                    check=self._check_cancelled,
                )
                st=info.get('status','cli_error')
                raw_models=info.get('models') if isinstance(info.get('models'),dict) else {}
                if st=='auth_required':
                    state=dict(
                        status='auth_required',
                        cli_version=info.get('cli_version'),
                        account_status='auth_required',
                        account_verified=False,
                        error=info.get('diagnostic',''),
                    )
                    self.result.emit([], 'Antigravity CLI oturumu gerekli: resmi agy oturumunda Google hesabınızla giriş yapıp yeniden doğrulayın.', state)
                    return
                if st=='quota_exhausted':
                    state=dict(
                        status='quota_exhausted',
                        cli_version=info.get('cli_version'),
                        account_status='quota_exhausted',
                        account_verified=False,
                        error=info.get('diagnostic',''),
                    )
                    self.result.emit([], 'Antigravity CLI kota sınırında (HTTP 429 RESOURCE_EXHAUSTED).', state)
                    return
                if not raw_models:
                    state=dict(
                        status=st,
                        cli_version=info.get('cli_version'),
                        account_status=info.get('account_status','cli_error'),
                        account_verified=bool(info.get('account_verified')),
                        account_sha256=info.get('account_sha256'),
                        account_masked=info.get('account_masked'),
                        account_match=info.get('account_match'),
                        error=info.get('diagnostic') or st,
                    )
                    self.result.emit([], 'Antigravity katalog hatası: ' + str(info.get('diagnostic') or st)[:300], state)
                    return
                b_path=str(_ag.ACCOUNT_VERIFIED_BRIDGE.resolve()) if self.expected_account is not None else str(_ag.DEFAULT_BRIDGE.resolve())
                b_sha=_ag.bridge_digest(b_path)
                entries=[]
                for slug,lbl in sorted(raw_models.items()):
                    meta=parse_antigravity_model_meta(slug,lbl)
                    prof=dict(
                        provider='antigravity',base=None,model=slug,context=32768,
                        bridge_path=b_path,bridge_sha256=b_sha,
                    )
                    if self.expected_account is not None:
                        prof['expected_account']=copy.deepcopy(self.expected_account)
                    prof=enrich_profile(prof)
                    fam_tag=meta['family'].upper() if not meta['is_orchestrator'] else 'ORCHESTRATOR'
                    entries.append(dict(
                        id=fingerprint(prof),
                        label=f"{lbl} [{fam_tag} · {slug}] — Antigravity CLI; model kimliği bağımsız doğrulanmadı",
                        profile=prof,
                        metadata=meta,
                    ))
                ag_counts=summarize_antigravity_catalog_counts(entries)
                if isinstance(info.get('models_count'),int) and info.get('models_count')==ag_counts['total']:
                    for k_src,k_dst in (
                        ('gemini_models_count','gemini'),
                        ('claude_models_count','claude'),
                        ('gpt_models_count','gpt_oss'),
                        ('orchestrator_models_count','orchestrator'),
                    ):
                        if isinstance(info.get(k_src),int):
                            ag_counts[k_dst]=info[k_src]
                    rem=ag_counts['total']-(ag_counts['gemini']+ag_counts['claude']+ag_counts['gpt_oss']+ag_counts['orchestrator'])
                    ag_counts['other']=max(0,rem)
                state=dict(
                    status=st,
                    cli_version=info.get('cli_version'),
                    models_count=ag_counts['total'],
                    gemini_models_count=ag_counts['gemini'],
                    claude_models_count=ag_counts['claude'],
                    gpt_models_count=ag_counts['gpt_oss'],
                    orchestrator_models_count=ag_counts['orchestrator'],
                    other_models_count=ag_counts['other'],
                    env_isolation=info.get('env_isolation'),
                    account_status=info.get('account_status'),
                    account_verified=bool(info.get('account_verified')),
                    account_sha256=info.get('account_sha256'),
                    account_masked=info.get('account_masked'),
                    auth_method=info.get('auth_method'),
                    auth_source=info.get('auth_source'),
                    account_identity_attestation=info.get('account_identity_attestation'),
                    account_cryptographically_attested=False,
                    account_match=info.get('account_match'),
                    observed_at_utc=info.get('observed_at_utc'),
                    error='' if st=='ready' else (info.get('diagnostic') or st),
                )
                acct_note=''
                if st=='account_mismatch':
                    acct_note=f" UYARI: Aktif CLI hesabı ({info.get('account_masked')}) seçili beklenen hesapla UYUŞMUYOR — canlı sevk engelli!"
                elif not info.get('account_verified'):
                    acct_note=' UYARI: Aktif CLI hesap kimliği doğrulanamadı — canlı sevk engelli!'
                elif self.expected_account is None:
                    acct_note=' UYARI: Beklenen Antigravity hesabı seçilmedi — canlı sevk engelli!'
                self.result.emit(
                    entries,
                    f'Antigravity MCP karar modeli seçilebilir ({format_antigravity_catalog_counts(ag_counts)}); '
                    'GUI gerekmez. Gerçek model kimliği CLI tarafından bağımsız doğrulanmaz.' + acct_note,
                    state,
                )
                return
            entries=antigravity_catalog(expected_account=self.expected_account)
            ag_counts=summarize_antigravity_catalog_counts(entries)
            state=dict(
                status='loaded',
                models_count=ag_counts['total'],
                gemini_models_count=ag_counts['gemini'],
                claude_models_count=ag_counts['claude'],
                gpt_models_count=ag_counts['gpt_oss'],
                orchestrator_models_count=ag_counts['orchestrator'],
                other_models_count=ag_counts['other'],
                account_status='unprobed',
                account_verified=False,
                error='',
            )
            self.result.emit(
                entries,
                f'Antigravity MCP karar modeli seçilebilir ({format_antigravity_catalog_counts(ag_counts)}); '
                'GUI gerekmez. Gerçek model kimliği CLI tarafından bağımsız doğrulanmaz.',
                state,
            )
        except Exception as exc:
            prov=getattr(exc,'provenance',None) or {}
            http_st=prov.get('http_status') if isinstance(prov,dict) else None
            err_code=str(prov.get('error_code') or '') if isinstance(prov,dict) else ''
            if http_st in (401,403) or err_code in ('unauthorized','permission_denied'):
                state=dict(status='auth_required',account_status='auth_required',account_verified=False,error=str(exc)[:240])
                msg='Antigravity CLI oturumu gerekli: yerel terminalde ~/.gemini/bin/agy çalıştırıp Google hesabınızla giriş yapın.'
            elif http_st==429 or err_code=='resource_exhausted':
                state=dict(status='quota_exhausted',account_status='quota_exhausted',account_verified=False,error=str(exc)[:240])
                msg='Antigravity CLI kota sınırında (HTTP 429 RESOURCE_EXHAUSTED).'
            else:
                state=dict(status='error',account_status='cli_error',account_verified=False,error=str(exc)[:240])
                msg='Antigravity katalog hatası: '+str(exc)[:300]
            self.result.emit([],msg,state)

    def _check_cancelled(self):
        if self.isInterruptionRequested():
            raise RuntimeError('Antigravity katalog yenilemesi iptal edildi.')


class AntigravityHealthWorker(QThread):
    result=pyqtSignal(dict)
    def __init__(self,*,expected_account=None):
        super().__init__()
        self.expected_account=copy.deepcopy(expected_account) if expected_account is not None else None
    def run(self):
        if self.isInterruptionRequested():return
        from rea_antigravity_adapter import ACCOUNT_VERIFIED_BRIDGE, probe_health
        try:
            info=probe_health(ACCOUNT_VERIFIED_BRIDGE, expected_account=self.expected_account,
                              check=self._check_cancelled)
            self.result.emit(info)
        except Exception as exc:
            self.result.emit(dict(
                status='cli_error',
                authenticated=False,
                account_status='cli_error',
                account_verified=False,
                diagnostic=str(exc)[:260],
                error=str(exc)[:260],
            ))

    def _check_cancelled(self):
        if self.isInterruptionRequested():
            raise RuntimeError('Antigravity sağlık kontrolü iptal edildi.')


class AntigravityLoginLaunchWorker(QThread):
    result=pyqtSignal(dict)
    def __init__(self,*,agy_path=None,launcher=None,environ=None,active_job=False,
                 sandbox_dir=None,startup_probe_seconds=0.75,workdir_base=None,
                 cancel_event=None,_x11_socket_dir=None):
        super().__init__()
        self.agy_path=agy_path
        self.launcher=launcher
        self.environ=dict(environ) if isinstance(environ,dict) else None
        self.active_job=bool(active_job)
        self.sandbox_dir=sandbox_dir
        self.startup_probe_seconds=startup_probe_seconds
        self.workdir_base=workdir_base
        self.cancel_event=cancel_event if cancel_event is not None else threading.Event()
        self._x11_socket_dir=_x11_socket_dir
    def request_cancel(self):
        self.cancel_event.set()
    def run(self):
        try:
            res=launch_official_cli_login(
                agy_path=self.agy_path,
                launcher=self.launcher,
                environ=self.environ,
                active_job=self.active_job,
                sandbox_dir=self.sandbox_dir,
                startup_probe_seconds=self.startup_probe_seconds,
                workdir_base=self.workdir_base,
                cancel_event=self.cancel_event,
                _x11_socket_dir=self._x11_socket_dir,
            )
            if isinstance(res,dict) and self.cancel_event.is_set() and res.get('launched') and res.get('lease_id'):
                # Deterministic cleanup if cancellation raced with the final return step.
                terminate_login_session(res.get('lease_id'),timeout=2.5)
                res=dict(
                    launched=False,
                    launch_state='cancelled',
                    window_verified=False,
                    verified=False,
                    requires_reprobe=True,
                    reason='Resmi agy oturum terminali zaman aşımı/iptal nedeniyle sonlandırıldı ve kilit bırakıldı (fail-closed).',
                )
            self.result.emit(res if isinstance(res,dict) else dict(
                launched=False,launch_state='launch_error',window_verified=False,
                verified=False,requires_reprobe=True,reason='Beklenmeyen başlatıcı yanıtı.',
            ))
        except Exception as exc:
            self.result.emit(dict(
                launched=False,
                launch_state='launch_exception',
                window_verified=False,
                verified=False,
                requires_reprobe=True,
                reason='Resmi agy terminali başlatılırken beklenmeyen hata oluştu: '+_sanitize_diagnostic_text(str(exc),max_len=240),
            ))


class ConnectionTestWorker(QThread):
    result=pyqtSignal(list)
    def __init__(self,profiles,transfer,allow_ollama_load=False,api_runtime_context=None):
        super().__init__();self.profiles=profiles;self.transfer=transfer;self.allow_ollama_load=allow_ollama_load
        self._cancel_requested=threading.Event()
        if api_runtime_context is None:
            from rea_api_provider_runtime import current_api_provider_runtime_context
            api_runtime_context=current_api_provider_runtime_context()
        self._api_runtime_context=api_runtime_context

    def request_cancel(self):
        self._cancel_requested.set()
        self.requestInterruption()

    def _check_cancelled(self):
        if self._cancel_requested.is_set() or self.isInterruptionRequested():
            raise RuntimeError('Bağlantı testi iptal edildi.')

    def run(self):
        from contextlib import nullcontext
        from rea_api_provider_runtime import api_provider_runtime_scope
        ctx_mgr=api_provider_runtime_scope(self._api_runtime_context) if self._api_runtime_context is not None else nullcontext()
        outcomes=[]
        with ctx_mgr:
            for label,profile in self.profiles:
                if self._cancel_requested.is_set() or self.isInterruptionRequested():
                    return
                res=test_model_connection(profile,transfer=self.transfer,allow_ollama_load=self.allow_ollama_load,
                                          check=self._check_cancelled)
                res['slot']=label
                outcomes.append(res)
        if not self._cancel_requested.is_set() and not self.isInterruptionRequested():
            self.result.emit(outcomes)


class RolePanel(QGroupBox):
    readinessChanged = pyqtSignal()

    def __init__(self,primary,parent=None,*,antigravity_account_store=None,workspace_mode=False,
                 api_provider_registry=None,api_provider_registry_dir=None,local_bases_provider=None):
        super().__init__('' if workspace_mode else 'Ajan rol ve model dağıtımı',parent);self.primary=primary;self.catalog={};self.rows={};self.locked=False;self.worker=None
        self._workspace_mode=bool(workspace_mode)
        self._api_provider_registry=api_provider_registry
        self._api_provider_registry_dir=Path(api_provider_registry_dir) if api_provider_registry_dir is not None else None
        self._local_bases_provider=local_bases_provider
        self._api_inadmissible_entries={}
        self._api_last_selected_meta={}
        self._api_registry_error=''
        if self._workspace_mode:
            self.setFlat(True)
            self.setStyleSheet('QGroupBox { border: none; margin-top: 0px; padding: 0px; background: transparent; }')
        self.policy_schema=SCHEMA
        self.last_connection_tests=[]
        self.role_fallback_preferences={r:[] for r in ('planner','analyst','analyst-review','critic')}
        self._lab_context=None
        self._closed=False
        self._activity_generation=0
        self._owned_workers=set()
        self._lmstudio_request_seq=0
        self._lmstudio_worker=None
        self._lmstudio_worker_seq=0
        self._lmstudio_state=None
        self._antigravity_state=None
        self._antigravity_state_seq=0
        self._antigravity_health_worker=None
        self._antigravity_login_worker=None
        self._antigravity_login_launcher=None
        self._antigravity_login_kwargs={}
        self._antigravity_login_timeout_ms=8000
        self._antigravity_login_probe_seconds=0.75
        self._antigravity_legacy_notice=''
        self.antigravity_account_store=(
            antigravity_account_store if antigravity_account_store is not None else AntigravityAccountStore()
        )
        self._lmstudio_pre_apply=None
        self._lmstudio_post_apply=None
        layout=QVBoxLayout(self)
        if self._workspace_mode:
            layout.setContentsMargins(0,0,0,0)
            layout.setSpacing(8)
        self.enabled_box=QCheckBox('Rol bazlı sabit atamaları kullan (model geçiş politikasından ayrı)');layout.addWidget(self.enabled_box)
        self.refresh_button=QPushButton('LM Studio modellerini listele')
        self.ollama_button=QPushButton('Ollama modellerini listele')
        self.chatgpt_button=QPushButton('ChatGPT OAuth modelleri')
        self.gemini_button=QPushButton('Gemini API modelleri')
        self.antigravity_button=QPushButton('Antigravity modellerini listele')
        if not self._workspace_mode:
            buttons=QHBoxLayout()
            for w in (self.refresh_button,self.ollama_button,self.chatgpt_button,self.gemini_button,self.antigravity_button):buttons.addWidget(w)
            layout.addLayout(buttons)
        ag_acct_group=QGroupBox('Antigravity Hesap Seçimi ve Aktif CLI Oturumu (Manuel Seçim ≠ Fiili Oturum)')
        self.antigravity_section=ag_acct_group
        ag_acct_lay=QVBoxLayout(ag_acct_group)
        ag_acct_lay.setSpacing(8)
        ag_acct_row=QHBoxLayout()
        ag_acct_row.setSpacing(8)
        ag_acct_row.addWidget(QLabel('Beklenen hesap (Manuel seçim):'))
        self.antigravity_account_combo=QComboBox()
        self.antigravity_account_combo.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
        self.antigravity_account_combo.setMinimumContentsLength(22)
        self.antigravity_account_combo.setMinimumWidth(200)
        self.antigravity_account_combo.currentIndexChanged.connect(self._on_antigravity_account_combo_changed)
        ag_acct_row.addWidget(self.antigravity_account_combo,1)
        ag_acct_lay.addLayout(ag_acct_row)
        ag_btn_row=QHBoxLayout()
        ag_btn_row.setSpacing(8)
        self.antigravity_manage_accounts_button=QPushButton('Hesapları yönet…')
        self.antigravity_manage_accounts_button.clicked.connect(self.manage_antigravity_accounts_dialog)
        self.antigravity_verify_account_button=QPushButton('Aktif CLI oturumunu doğrula (0 çağrı)')
        self.antigravity_verify_account_button.clicked.connect(self.verify_antigravity_session)
        self.antigravity_login_button=QPushButton('Resmi agy oturum/hesap geçişi…')
        self.antigravity_login_button.clicked.connect(self.open_antigravity_official_login_dialog)
        for w in (self.antigravity_manage_accounts_button,self.antigravity_verify_account_button,self.antigravity_login_button):
            ag_btn_row.addWidget(w)
        ag_btn_row.addStretch(1)
        ag_acct_lay.addLayout(ag_btn_row)
        self.antigravity_session_label=QLabel('')
        self.antigravity_session_label.setWordWrap(True)
        self.antigravity_session_label.setTextFormat(Qt.PlainText)
        ag_acct_lay.addWidget(self.antigravity_session_label)
        if not self._workspace_mode:
            layout.addWidget(ag_acct_group)
        self.default_button=QPushButton('Varsayılan kuralı uygula')
        self.proof_button=QPushButton('Doğrulanmış OAuth kaydı ekle…')
        self.test_models_button=QPushButton('Seçili modelleri test et')
        self.role_map_button=QPushButton('Rol haritası / doğrula…')
        self.role_fallback_button=QPushButton('Rol yedek tercihleri…')
        self.provider_health_button=QPushButton('Sağlayıcı sağlığı / kimlik…')
        from rea_chatgpt import AUTH_DIR
        self.auth_directory=Path(AUTH_DIR);self.auth_button=QPushButton('OAuth profil dizini…')
        buttons2=QHBoxLayout()
        buttons2.setSpacing(8)
        if self._workspace_mode:
            for w in (self.default_button,self.test_models_button,self.role_map_button,self.role_fallback_button):
                buttons2.addWidget(w)
            buttons2.addStretch(1)
        else:
            for w in (self.default_button,self.test_models_button,self.role_map_button,self.role_fallback_button,self.provider_health_button,self.proof_button,self.auth_button):buttons2.addWidget(w)
        self.auth_button.clicked.connect(self.choose_auth_directory)
        self.role_map_button.clicked.connect(self.edit_role_map)
        self.role_fallback_button.clicked.connect(self.edit_role_fallback_preferences)
        self.provider_health_button.clicked.connect(self.inspect_providers_dialog)
        self.provider_health_button.setToolTip(
            'Yerel ve bulut sağlayıcıların kimlik/uç nokta/izin/Thinking hazırlık durumunu salt-okunur gösterir '
            '(sıfır faturalandırılabilir çağrı, sıfır sır sızıntısı).'
        )
        self.role_fallback_button.setToolTip(
            'Her aktif rol için en fazla 3 sıralı yedek tercihini düzenler. '
            'Otomatik geçiş VARSAYILAN KAPALIDIR; yalnızca operatör otomatik yedek onay kutusunu açıkça '
            'işaretlediğinde doğrulanmış erişilemezlikte (kota 429 / yüklü değil / bağlantı kurulmadı) rol-bazlı denetimli devreye girer.'
        )
        layout.addLayout(buttons2)
        self.notice=QLabel('Otomatik seçenek: formdaki mevcut yerel modeli kullanır. Başarı/performans seçicisi değildir.');self.notice.setWordWrap(True);self.notice.setTextFormat(Qt.PlainText)
        if not self._workspace_mode:
            layout.addWidget(self.notice)
        self.table=QTableWidget(len(ROLES),10);self.table.setHorizontalHeaderLabels(['Karar rolü','Atama','Sağlayıcı','Model','Thinking','Çağrı\nbütçesi','Seçim\nkilidi','LAB geniş\nyetkisi','Bağlam /\nKuant.','Yetenek / Durum'])
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(34)
        self.table.setAlternatingRowColors(True)
        self.table.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setMinimumHeight(260);layout.addWidget(self.table,1 if self._workspace_mode else 0)
        self._user_resized_table_cols=False
        self._syncing_table_cols=False
        self.table.horizontalHeader().sectionResized.connect(self._on_table_column_resized)
        self.table.viewport().installEventFilter(self)
        for i,role in enumerate(ROLES):
            label=QTableWidgetItem(role+(' *' if role in ('semantic','critic-final') else ''))
            label.setToolTip('Mevcut karar rolü; bu statik akışta çağrılmaz.' if role in ('semantic','critic-final') else role)
            label.setFlags(label.flags() & ~Qt.ItemIsEditable);self.table.setItem(i,0,label)
            mode=QComboBox();mode.addItem('Varsayılan kural','default');mode.addItem('Manuel','manual')
            provider=QComboBox();model=QComboBox();thinking=QComboBox();thinking.addItem('Varsayılan',None);thinking.setEnabled(False)
            for cb_cell in (mode,provider,model,thinking):
                cb_cell.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
                cb_cell.setMinimumContentsLength(4)
            calls=QSpinBox();calls.setRange(1,24);calls.setValue(4 if role=='critic' else 2)
            pin=QCheckBox('Sabitle');authority=QCheckBox('LAB geniş');authority.setEnabled(role not in ('semantic','critic-final'))
            authority.setToolTip(
                'Yalnız seçilen uzak Windows LAB VM üzerinde bu rolün kabul edilmiş kararları için: '
                '2-dispatch sınırını kaldırır ve kayıtlı tipli LAB araçlarını açar (PowerShell/CMD terminal, '
                'dosya sistemi list/stat/read/hash/write/copy/move/remove, kurulu RE araç keşfi ve çalıştırma). '
                'Yerel Kubuntu makinesinde ASLA çalışmaz; orijinal PE/IDB ve sistem dizinleri lab_fs_* işlemlerinde korunur. '
                'PowerShell/CMD/araç çalıştırma LAB VM içinde OS sandbox garantisi vermez.')
            thinking.setToolTip('Yerel adaptör reasoning=off; OAuth modelinin seçilebilir Thinking seviyeleri doğrulanmadı. Tahmini seçenek sunulmaz.')
            context_opt=QComboBox();context_opt.addItem('—',None);context_opt.setEnabled(False)
            context_opt.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
            context_opt.setMinimumContentsLength(4)
            context_opt.setToolTip('Bağlam bütçesi ve kuantizasyon bilgisi. Ollama manuel seçiminde bağlam ayarlanabilir; LM Studio yüklü örnek bağlamına sabitlenir.')
            cap_item=QTableWidgetItem('—');cap_item.setFlags(cap_item.flags() & ~Qt.ItemIsEditable)
            self.table.setItem(i,9,cap_item)
            row=dict(mode=mode,provider=provider,model=model,thinking=thinking,calls=calls,pin=pin,authority=authority,context_opt=context_opt,capability=cap_item);self.rows[role]=row
            for col,w in enumerate((mode,provider,model,thinking,calls,pin,authority,context_opt),1):self.table.setCellWidget(i,col,w)
            provider.currentIndexChanged.connect(lambda _,r=role:self._models(r))
            mode.currentIndexChanged.connect(lambda _,r=role:self._manual(r))
            model.currentIndexChanged.connect(lambda _,r=role:self._on_role_model_changed(r))
            thinking.currentIndexChanged.connect(lambda _:self._update_notice())
            context_opt.currentIndexChanged.connect(lambda _:self._update_notice())
            calls.valueChanged.connect(lambda _:self._update_validation_notice())
            pin.toggled.connect(lambda _:self._update_notice())
            authority.toggled.connect(lambda _:self._update_notice())
            provider.addItem('LM Studio','lmstudio')
        self._apply_role_table_column_widths(1184)
        footnote=QLabel('* semantic ve critic-final bu statik akışta çağrılmaz. Aktif akış: planner → analyst → analyst-review → critic. LAB geniş KAPALI iken salt-okunur / varsayılan 2-dispatch sınırı korunur; AÇIK iken yalnız seçili uzak LAB VM üzerinde tipli terminal (PowerShell/CMD), dosya sistemi ve kurulu RE araçları açılır.')
        footnote.setWordWrap(True);footnote.setTextFormat(Qt.PlainText)
        layout.addWidget(footnote)
        self.validation_notice=QLabel()
        self.validation_notice.setWordWrap(True)
        self.validation_notice.setTextFormat(Qt.PlainText)
        layout.addWidget(self.validation_notice)
        self.lab_capability_notice=QLabel()
        self.lab_capability_notice.setWordWrap(True)
        self.lab_capability_notice.setTextFormat(Qt.PlainText)
        layout.addWidget(self.lab_capability_notice)
        if self._workspace_mode:
            layout.addWidget(self.notice)
        self._update_lab_capability_notice()
        fb_group=QGroupBox('Yedek kulübesi — en fazla 3 sıralı yedek (isteğe bağlı, ortak öncelik sırası)')
        self.fallback_section=fb_group
        fb_layout=QVBoxLayout(fb_group)
        fb_layout.setSpacing(8)
        self.auto_fallback=QCheckBox('Doğrulanmış erişilemezlikte sıralı yedekleri kullan (kota / yüklü değil / bağlantı yok)')
        self.auto_fallback.setToolTip(
            'Doğrulanmış erişilemezlikte sıralı yedekleri kullanır (kota / yüklü değil / bağlantı kurulmadı; belirsiz sonuçta geçiş yapılmaz).'
        )
        self.auto_fallback.setChecked(False)
        fb_layout.addWidget(self.auto_fallback)
        self.fallback_policy_notice=QLabel()
        self.fallback_policy_notice.setWordWrap(True)
        self.fallback_policy_notice.setTextFormat(Qt.PlainText)
        fb_layout.addWidget(self.fallback_policy_notice)
        self.fallback_slots=[]
        for idx in range(1,4):
            slot_row=QHBoxLayout()
            slot_row.addWidget(QLabel(f'{idx}. Yedek:'))
            combo=QComboBox()
            combo.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
            combo.setMinimumContentsLength(22)
            combo.addItem('— Seçilmedi —',None)
            combo.currentIndexChanged.connect(lambda _,c=combo:self._on_fallback_slot_changed(c))
            slot_row.addWidget(combo,1)
            fb_layout.addLayout(slot_row)
            self.fallback_slots.append(combo)
        self.fallback_model=self.fallback_slots[0]
        self.auto_fallback.toggled.connect(self._on_auto_fallback_toggled)
        self.allow_ollama_load=QCheckBox('Ollama: bellekte çalışmayan kurulu modeli başlatmaya açıkça izin ver (varsayılan: kapalı)')
        self.allow_ollama_load.setChecked(False)
        self.allow_ollama_load.toggled.connect(lambda _:self._refresh_role_capabilities())
        if not self._workspace_mode:
            fb_layout.addWidget(self.allow_ollama_load)
            layout.addWidget(fb_group)
        self.goal_grant=QCheckBox('Buluta amaç ve gerekli kanıt kimlikleri aktarılabilir')
        self.scope_grant=QCheckBox('Buluta TaskContract, critic_scope ve çıktı şeması aktarılabilir')
        self.excerpt_grant=QCheckBox('Buluta sınırlı araç/kod alıntıları aktarılabilir')
        for w in (self.goal_grant,self.scope_grant,self.excerpt_grant):
            w.toggled.connect(lambda _:self._refresh_role_capabilities())
            if not self._workspace_mode:
                layout.addWidget(w)
        self._update_fallback_policy_notice()
        self.reload_antigravity_accounts()
        self._refresh_role_capabilities()
        self.refresh_button.clicked.connect(self.refresh);self.ollama_button.clicked.connect(self.refresh_ollama);self.chatgpt_button.clicked.connect(self.refresh_chatgpt);self.gemini_button.clicked.connect(self.refresh_gemini);self.default_button.clicked.connect(lambda:self.apply_default());self.proof_button.clicked.connect(self.choose_proof);self.antigravity_button.clicked.connect(self.refresh_antigravity);self.test_models_button.clicked.connect(self.test_connections)

    _ROLE_COL_MIN=(80,96,96,120,90,58,66,82,90,110)
    _ROLE_COL_IDEAL=(96,128,134,164,138,60,70,84,132,178)

    def _on_table_column_resized(self,index,_old,_new):
        if not getattr(self,'_syncing_table_cols',False) and index!=9 and QApplication.mouseButtons()!=Qt.NoButton:
            self._user_resized_table_cols=True

    def eventFilter(self,obj,event):  # noqa: N802
        if hasattr(self,'table') and obj is self.table.viewport() and event.type()==QEvent.Resize:
            self._apply_role_table_column_widths(self.table.viewport().width())
        return super().eventFilter(obj,event)

    def _apply_role_table_column_widths(self,vp_w):
        if not hasattr(self,'table') or getattr(self,'_user_resized_table_cols',False):
            return
        if vp_w<320:
            return
        min_sum=sum(self._ROLE_COL_MIN)
        ideal_sum=sum(self._ROLE_COL_IDEAL)
        self._syncing_table_cols=True
        try:
            used=0
            if vp_w>=ideal_sum:
                for col in range(9):
                    w=self._ROLE_COL_IDEAL[col]
                    self.table.setColumnWidth(col,w)
                    used+=w
            elif vp_w>=min_sum:
                ratio=(vp_w-min_sum)/float(ideal_sum-min_sum)
                for col in range(9):
                    w=int(round(self._ROLE_COL_MIN[col]+(self._ROLE_COL_IDEAL[col]-self._ROLE_COL_MIN[col])*ratio))
                    self.table.setColumnWidth(col,w)
                    used+=w
            else:
                scale=vp_w/float(min_sum)
                for col in range(9):
                    w=max(46,int(self._ROLE_COL_MIN[col]*scale))
                    self.table.setColumnWidth(col,w)
                    used+=w
            self.table.setColumnWidth(9,max(84,vp_w-used))
        finally:
            self._syncing_table_cols=False

    def showEvent(self,event):  # noqa: N802
        super().showEvent(event)
        self._apply_role_table_column_widths(self.table.viewport().width())

    def resizeEvent(self,event):  # noqa: N802
        super().resizeEvent(event)
        self._apply_role_table_column_widths(self.table.viewport().width())

    def _dialog_parent(self,anchor=None):
        """Resolve visible host window for modal sub-dialogs in both standalone and multi-window modes."""
        if anchor is not None:
            try:
                win=anchor.window()
                if win is not None and win.isVisible():
                    return win
            except RuntimeError:
                pass
        return self

    def _manual(self,role):
        row=self.rows[role];manual=row['mode'].currentData()=='manual' and not self.locked
        row['provider'].setEnabled(manual);row['model'].setEnabled(manual)
        row['mode'].setToolTip(row['mode'].currentText())
        row['provider'].setToolTip(row['provider'].currentText())
        row['model'].setToolTip(row['model'].currentText() or 'Model seçilmedi')
        self._update_role_capability_row(role)
        self._update_notice()

    def _on_role_model_changed(self,role):
        self._update_role_capability_row(role)
        self._update_notice()

    def _transfer_grants(self):
        return dict(
            allow_goal=bool(getattr(self,'goal_grant',None) and self.goal_grant.isChecked()),
            allow_task_scope=bool(getattr(self,'scope_grant',None) and self.scope_grant.isChecked()),
            allow_excerpts=bool(getattr(self,'excerpt_grant',None) and self.excerpt_grant.isChecked()),
        )

    def _update_fallback_policy_notice(self):
        if not hasattr(self,'fallback_policy_notice'):return
        tested_ok={(t.get('provider'),t.get('model')) for t in getattr(self,'last_connection_tests',()) if t.get('ok')}
        transfer=self._transfer_grants()
        cloud_ok=bool(transfer['allow_goal'] and transfer['allow_task_scope'])
        slot_statuses=[]
        for idx,combo in enumerate(getattr(self,'fallback_slots',()),start=1):
            key=combo.currentData()
            entry=self.catalog.get(key) if key is not None else None
            if entry is None:continue
            prof=entry['profile']
            pair=(prof.get('provider'),prof.get('model'))
            is_cloud=prof.get('provider') in ('chatgpt','gemini','antigravity','api_provider')
            if is_cloud and not cloud_ok:
                st='yapılandırılmış · BULUT İZNİ KAPALI (engelli)'
            elif pair in tested_ok:
                st='bağlantı testi DOĞRULANDI (çalışma zamanı geçişi yalnız erişilemezlikte)'
            else:
                st='yapılandırılmış tercih (canlı yönlendirme kanıtlanmadı)'
            slot_statuses.append(f"{idx}. {self._entry_short_label(entry)} [{st}]")
        pref_roles=[
            f"{r}:{len(keys)}"
            for r,keys in getattr(self,'role_fallback_preferences',{}).items()
            if keys
        ]
        if pref_roles:
            if self.auto_fallback.isChecked():
                pref_bit=(
                    f"\nRol bazlı sıralı yedekler ({', '.join(pref_roles)}): AÇIK — denetimli rol-bazlı çalışma zamanı yönlendirmesi etkin "
                    '(atomik, rol izolasyonlu, sıfır taahhütlü yanıt doğrulamalı; bulut geçişi yalnız açık aktarım izniyle).'
                )
            else:
                pref_bit=(
                    f"\nRol bazlı yedek tercihleri ({', '.join(pref_roles)}): yalnız operatör tercihi / manuel yeniden atama önceliği "
                    '(otomatik yedek geçişi KAPALI — etkinleştirmek için yukarıdaki açık onay kutusunu işaretleyin).'
                )
        else:
            pref_bit=''
        slots_bit=('\nSıralı ortak yedek durumu: '+' | '.join(slot_statuses)) if slot_statuses else ''
        if self.auto_fallback.isChecked():
            self.fallback_policy_notice.setText(
                'AÇIK RIZA POLİTİKASI (Yedek Geçişi AÇIK): Sıralı yedek yalnızca doğrulanmış sıfır-etkili erişilemezlikte '
                '(HTTP 429/kota, yüklü değil, bağlantı kurulmadı, katalogda yok) devreye girer. 401/403 yetki hataları, zaman aşımı/'
                'belirsiz yanıtlar, red/kimlik uyuşmazlığı, bağlam veya şema hatalarında ASLA sessiz geçiş yapılmaz; bulut yedeği yalnız '
                'açık veri aktarım izniyle kullanılır.' + slots_bit + pref_bit
            )
        else:
            self.fallback_policy_notice.setText(
                'Politika (Varsayılan KAPALI): Kota tükenmesi, 401/403, zaman aşımı, geçersiz bağlam veya çıktı hatasında '
                'sessiz geçiş yapılmaz; görev duraklatılır ve manuel rol atama seçenekleri sunulur.' + slots_bit + pref_bit
            )

    def _bump_antigravity_seq(self):
        self._antigravity_state_seq+=1
        return self._antigravity_state_seq

    def antigravity_state(self):
        return copy.deepcopy(self._antigravity_state) if self._antigravity_state is not None else None

    def selected_antigravity_account(self):
        """Return currently selected expected Antigravity account binding (masked/hashed) or None."""
        if not hasattr(self,'antigravity_account_combo'):
            return None
        aid=self.antigravity_account_combo.currentData()
        if not aid:
            return None
        entry=self.antigravity_account_store.get_account(aid)
        if entry is None:
            return None
        return expected_account_binding(entry)

    def reload_antigravity_accounts(self):
        """Reload user-defined Antigravity accounts from disk without mutating actual CLI session state."""
        if not hasattr(self,'antigravity_account_combo'):
            return
        try:
            doc=self.antigravity_account_store.load()
            accounts=doc['accounts']
            sel_id=doc['selected_account_id']
        except Exception as exc:
            accounts=[]
            sel_id=None
            self._antigravity_legacy_notice=f'Antigravity hesap deposu okunamadı (fail-closed): {str(exc)[:180]}'
        self.antigravity_account_combo.blockSignals(True)
        self.antigravity_account_combo.clear()
        self.antigravity_account_combo.addItem('— Seçilmedi (canlı çağrı engelli) —',None)
        for acct in accounts:
            self.antigravity_account_combo.addItem(format_account_display(acct),acct['id'])
        idx=self.antigravity_account_combo.findData(sel_id) if sel_id is not None else 0
        self.antigravity_account_combo.setCurrentIndex(idx if idx>=0 else 0)
        self.antigravity_account_combo.blockSignals(False)
        self._update_antigravity_session_label()

    def _sync_antigravity_state_match(self):
        """Re-evaluate match against last observed actual CLI session WITHOUT assuming CLI switched."""
        if not (isinstance(self._antigravity_state,dict) and self._antigravity_state.get('account_verified')):
            return
        exp=self.selected_antigravity_account()
        obs_sha=self._antigravity_state.get('account_sha256')
        if exp is None:
            self._antigravity_state['account_match']=None
            if self._antigravity_state.get('status')=='ready':
                self._antigravity_state['status']='account_unselected'
        elif obs_sha:
            matched=(obs_sha==exp['account_sha256'])
            self._antigravity_state['account_match']=matched
            if self._antigravity_state.get('status') in ('ready','loaded','account_mismatch','account_unselected'):
                self._antigravity_state['status']='ready' if matched else 'account_mismatch'

    def select_antigravity_account(self,account_id):
        """Explicitly select a user-defined Antigravity account while idle/unlocked."""
        if self.locked:
            raise ValueError('Aktif görev çalışırken Antigravity hesabı değiştirilemez; önce görevi durdurun/duraklatın.')
        self._bump_antigravity_seq()
        self.antigravity_account_store.select_account(account_id)
        self.reload_antigravity_accounts()
        self._sync_antigravity_state_match()
        self._update_antigravity_session_label()
        self._refresh_role_capabilities()
        self._update_notice()

    def _on_antigravity_account_combo_changed(self):
        if self.locked:
            self.reload_antigravity_accounts()
            return
        aid=self.antigravity_account_combo.currentData()
        try:
            self.antigravity_account_store.select_account(aid)
        except Exception as exc:
            self._update_notice('Antigravity hesap seçimi kaydedilemedi: '+str(exc)[:200])
            return
        self._bump_antigravity_seq()
        self._sync_antigravity_state_match()
        self._update_antigravity_session_label()
        self._refresh_role_capabilities()
        self._update_notice()

    def _update_antigravity_session_label(self):
        if not hasattr(self,'antigravity_session_label'):
            return
        exp=self.selected_antigravity_account()
        st=self._antigravity_state if isinstance(self._antigravity_state,dict) else None
        exp_txt=format_account_display(exp) if exp is not None else 'SEÇİLMEDİ (canlı sevk engelli)'
        if st is None:
            obs_txt='Doğrulanmadı (henüz taranmadı)'
            verdict_txt=(
                'DURUM: Önce açıkça bir Antigravity hesabı seçin.'
                if exp is None else
                'DURUM: Beklenen hesap seçili; canlı çağrı öncesi "Aktif CLI oturumunu doğrula (0 çağrı)" ile taze oturumu doğrulayın.'
            )
        else:
            obs_status=st.get('status','unprobed')
            obs_acct_status=st.get('account_status','unprobed')
            obs_sha=st.get('account_sha256')
            obs_masked=st.get('account_masked')
            reg_match=self.antigravity_account_store.find_by_sha256(obs_sha) if obs_sha else None
            if obs_status=='reprobe_required':
                l_state=st.get('launch_state')
                if l_state=='launching':
                    obs_txt='Terminal başlatılıyor (pencere henüz doğrulanmadı) — yeniden doğrulama gerekli'
                    verdict_txt='DURUM: Resmi agy terminali başlatılıyor; işlem bitince "Aktif CLI oturumunu doğrula (0 çağrı)" ile doğrulayın.'
                elif l_state=='launched_unverified':
                    obs_txt='Terminal başlatıldı (pencere doğrulanmadı) — yeniden doğrulama gerekli (oturum değişimi varsayılmaz)'
                    verdict_txt='DURUM: Resmi agy oturum işlemini tamamladıktan sonra "Aktif CLI oturumunu doğrula (0 çağrı)" düğmesine tıklayın.'
                elif l_state and l_state!='launched_unverified':
                    obs_txt=f'Oturum terminali başlatılamadı / doğrulanmadı ({l_state}) — yeniden doğrulama gerekli'
                    verdict_txt='DURUM: ENGELLİ (fail-closed) — Terminal açılamadı veya hemen kapandı; manuel geçiş sonrası yeniden doğrulayın.'
                else:
                    obs_txt='Oturum akışı açıldı — yeniden doğrulama gerekli (başarılı varsayılmaz)'
                    verdict_txt='DURUM: Resmi agy oturum işlemini tamamladıktan sonra "Aktif CLI oturumunu doğrula (0 çağrı)" düğmesine tıklayın.'
            elif obs_status=='auth_required':
                obs_txt='Oturum kapalı (giriş gerekli)'
                verdict_txt='DURUM: ENGELLİ — "Resmi agy oturum/hesap geçişi…" ile giriş yapıp yeniden doğrulayın.'
            elif obs_status=='quota_exhausted':
                obs_txt='Kota sınırı (HTTP 429 RESOURCE_EXHAUSTED)'
                verdict_txt='DURUM: ENGELLİ — Kota tükenmiş; otomatik geçiş kapalıdır.'
            elif obs_status in ('account_conflicting',) or obs_acct_status=='conflicting_identity':
                obs_txt='ÇELİŞKİLİ KİMLİK (çağrı günlüğünde birden fazla hesap)'
                verdict_txt='DURUM: ENGELLİ (fail-closed) — Oturumu temizleyip yeniden doğrulayın.'
            elif not st.get('account_verified') or not obs_sha:
                obs_txt=f'Doğrulanamadı ({obs_acct_status or obs_status})'
                verdict_txt='DURUM: ENGELLİ (fail-closed) — Yalnız authenticated=true yeterli değildir; yeniden doğrulayın.'
            else:
                if reg_match is not None:
                    obs_txt=f"{format_account_display(reg_match)} [kanıt: cli_invocation_log · kriptografik değil]"
                else:
                    obs_txt=f"Kayıtsız CLI hesabı: {obs_masked} (#{obs_sha[:10]}) [kanıt: cli_invocation_log]"
                if exp is None:
                    verdict_txt='DURUM: ENGELLİ — Beklenen hesap seçilmedi (sessiz varsayılan atanmaz).'
                elif obs_sha==exp['account_sha256']:
                    verdict_txt='DURUM: EŞLEŞTİ — Sevk öncesi eşleşme doğrulandı (tek küresel CLI oturumu; eşzamanlı farklı hesap engelli).'
                else:
                    verdict_txt=(
                        f"DURUM: UYUŞMAZLIK (ENGELLİ) — Beklenen ({exp['masked_email']}) != Aktif CLI ({obs_masked}). "
                        'Çözüm: "Resmi agy oturum/hesap geçişi…" ile /logout + beklenen hesapla giriş yapıp yeniden doğrulayın.'
                    )
        lines=[
            f"Beklenen hesap (Manuel seçim): {exp_txt}",
            f"Fiili aktif agy CLI oturumu: {obs_txt}",
            verdict_txt,
            "Sınır: Resmi agy CLI çoklu-hesap veya otomatik geçiş API'si sunmaz; tek küresel oturum kullanır (actual_model_verified=False).",
        ]
        if self._antigravity_legacy_notice:
            lines.append('Göç / Uyarı: ' + self._antigravity_legacy_notice)
        self.antigravity_session_label.setText('\n'.join(lines))

    def manage_antigravity_accounts_dialog(self):
        """User dialog to add/remove secret-free Antigravity account labels (normal/GOG/custom)."""
        if self.locked:
            self._update_notice('Aktif görev çalışırken Antigravity hesap listesi değiştirilemez.')
            return
        dlg=QDialog(self._dialog_parent(self.antigravity_manage_accounts_button))
        dlg.setWindowTitle('Antigravity Hesaplarını Yönet (Sır / Ham E-posta Saklanmaz)')
        dlg.resize(620,420)
        lay=QVBoxLayout(dlg)
        info=QLabel(
            'Normal, GOG veya özel Antigravity hesaplarınızı burada tanımlayın.\n'
            'Güvenlik: Girdiğiniz e-posta adresi anında SHA-256 özetine ve maskelenmiş etikete dönüştürülür; '
            'hiçbir token, parola veya ham e-posta diske/loglara yazılmaz.'
        )
        info.setWordWrap(True);info.setTextFormat(Qt.PlainText);lay.addWidget(info)
        lst=QListWidget();lay.addWidget(lst,1)
        form=QFormLayout()
        lbl_edit=QLineEdit();lbl_edit.setPlaceholderText('Örn. Normal Hesap veya GOG')
        kind_combo=QComboBox()
        kind_combo.addItem('Normal','normal')
        kind_combo.addItem('GOG','gog')
        kind_combo.addItem('Özel','custom')
        email_edit=QLineEdit();email_edit.setPlaceholderText('kullanici@alan.com (yalnız özet + maskeli saklanır)')
        form.addRow('Hesap etiketi',lbl_edit)
        form.addRow('Hesap türü',kind_combo)
        form.addRow('Google e-posta',email_edit)
        lay.addLayout(form)
        status=QLabel('');status.setWordWrap(True);status.setTextFormat(Qt.PlainText);lay.addWidget(status)
        btn_row=QHBoxLayout()
        add_btn=QPushButton('Hesap ekle')
        rem_btn=QPushButton('Seçili hesabı sil')
        close_btn=QPushButton('Kapat')
        for b in (add_btn,rem_btn,close_btn):btn_row.addWidget(b)
        lay.addLayout(btn_row)

        def _refresh_list():
            lst.clear()
            for acct in self.antigravity_account_store.list_accounts():
                item=QListWidgetItem(format_account_display(acct))
                item.setData(Qt.UserRole,acct['id'])
                lst.addItem(item)

        def _on_add():
            try:
                entry=self.antigravity_account_store.add_account(
                    lbl_edit.text().strip(),
                    email_edit.text().strip(),
                    kind=kind_combo.currentData(),
                    select=False,
                )
                lbl_edit.clear();email_edit.clear()
                status.setText(f"Eklendi: {format_account_display(entry)} (aktif seçim otomatik değişmedi).")
                _refresh_list()
                self.reload_antigravity_accounts()
            except Exception as exc:
                status.setText('Eklenemedi: '+str(exc))

        def _on_remove():
            cur=lst.currentItem()
            if cur is None:
                status.setText('Silmek için listeden bir hesap seçin.')
                return
            aid=cur.data(Qt.UserRole)
            if self.antigravity_account_store.remove_account(aid):
                self._bump_antigravity_seq()
                status.setText('Hesap silindi (seçiliyse seçim temizlendi; otomatik başka hesap seçilmedi).')
                _refresh_list()
                self._sync_antigravity_state_match()
                self.reload_antigravity_accounts()

        add_btn.clicked.connect(_on_add)
        rem_btn.clicked.connect(_on_remove)
        close_btn.clicked.connect(dlg.accept)
        _refresh_list()
        dlg.exec_()
        self._refresh_role_capabilities()
        self._update_notice()

    def verify_antigravity_session(self):
        """Run a fresh read-only v5 health & active CLI account probe (0 inference calls)."""
        if self._closed or self.locked or _worker_running(self._antigravity_health_worker):
            return False
        from rea_antigravity_adapter import is_login_terminal_session_active
        if _worker_running(self._antigravity_login_worker) or is_login_terminal_session_active():
            self._update_notice('Resmi agy oturum geçiş terminali hâlâ açık/temizleniyor; önce terminali kapatıp sonra doğrulayın (fail-closed).')
            return False
        seq=self._bump_antigravity_seq()
        exp=self.selected_antigravity_account()
        self._update_notice('Resmi agy CLI aktif oturumu doğrulanıyor (0 faturalandırılabilir çağrı)…')
        w=AntigravityHealthWorker(expected_account=exp)
        self._antigravity_health_worker=w
        self._track_worker(w)
        def _done(res):
            if self._closed or self.locked or seq!=self._antigravity_state_seq:
                return
            has_cnt=isinstance(res.get('models_count'),int) or isinstance(res.get('model_details'),dict) or isinstance(res.get('models'),dict)
            ag_c=summarize_antigravity_catalog_counts(res) if has_cnt else None
            self._antigravity_state=dict(
                status=res.get('status','cli_error'),
                cli_version=res.get('cli_version'),
                models_count=ag_c['total'] if ag_c is not None else res.get('models_count'),
                gemini_models_count=ag_c['gemini'] if ag_c is not None else res.get('gemini_models_count'),
                claude_models_count=ag_c['claude'] if ag_c is not None else res.get('claude_models_count'),
                gpt_models_count=ag_c['gpt_oss'] if ag_c is not None else res.get('gpt_models_count'),
                orchestrator_models_count=ag_c['orchestrator'] if ag_c is not None else res.get('orchestrator_models_count'),
                other_models_count=ag_c['other'] if ag_c is not None else res.get('other_models_count'),
                env_isolation=res.get('env_isolation'),
                account_status=res.get('account_status','unverified'),
                account_verified=bool(res.get('account_verified')),
                account_sha256=res.get('account_sha256'),
                account_masked=res.get('account_masked'),
                auth_method=res.get('auth_method'),
                auth_source=res.get('auth_source'),
                account_identity_attestation=res.get('account_identity_attestation','unverified'),
                account_cryptographically_attested=False,
                account_match=res.get('account_match'),
                observed_at_utc=res.get('observed_at_utc'),
                error=_sanitize_diagnostic_text(str(res.get('diagnostic','')),max_len=240) if res.get('status')!='ready' else '',
            )
            self._update_antigravity_session_label()
            self._refresh_role_capabilities()
            self._update_notice(_sanitize_diagnostic_text(str(res.get('diagnostic') or f"Antigravity oturum durumu: {res.get('status')}"),max_len=240))
        w.result.connect(_done)
        w.start()
        return True

    def open_antigravity_official_login_dialog(self):
        """Present official interactive `agy` CLI account-switch flow asynchronously; never assumes success."""
        if self.locked or self._closed:
            self._update_notice('Aktif görev çalışırken Antigravity oturum geçişi başlatılamaz.')
            return None
        from rea_antigravity_adapter import is_login_terminal_session_active
        extra_kw=dict(self._antigravity_login_kwargs) if isinstance(self._antigravity_login_kwargs,dict) else {}
        plan=official_cli_switch_plan(extra_kw.get('agy_path'))
        exp=self.selected_antigravity_account()
        dlg=QDialog(self._dialog_parent(self.antigravity_login_button))
        dlg.setWindowTitle('Resmi Antigravity CLI Oturum / Hesap Geçişi (Kullanıcı Etkileşimli)')
        dlg.resize(680,380)
        lay=QVBoxLayout(dlg)
        exp_txt=format_account_display(exp) if exp is not None else 'Henüz seçilmedi (önce hesap seçin)'
        body=QPlainTextEdit();body.setReadOnly(True)
        body.setPlainText(
            f"Hedeflenen (Beklenen) Hesap: {exp_txt}\n\n"
            f"Resmi Sınır: {plan['limitation_note']}\n\n"
            "Adımlar:\n" + '\n'.join(plan['steps']) + '\n\n'
            f"Etkileşimli komut (boş geçici dizinde): {' '.join(plan['command_interactive'])}\n"
            f"Sadece giriş komutu: {' '.join(plan['command_login_only'])}\n"
        )
        lay.addWidget(body,1)
        status=QLabel('Not: Bu pencere kendi başına oturum değiştirmez; işlem bittikten sonra yeniden doğrulama zorunludur.')
        status.setWordWrap(True);status.setTextFormat(Qt.PlainText);lay.addWidget(status)
        btn_row=QHBoxLayout()
        launch_btn=QPushButton('Resmi agy terminalini aç (izole ortam)')
        reprobe_btn=QPushButton('Geri döndüm — Aktif CLI oturumunu yeniden doğrula (0 çağrı)')
        close_btn=QPushButton('Kapat')
        for b in (launch_btn,reprobe_btn,close_btn):btn_row.addWidget(b)
        lay.addLayout(btn_row)
        launch_outcome={}
        watchdog=QTimer(dlg)
        watchdog.setSingleShot(True)
        active_op={'seq':None,'worker':None,'cancel_event':None,'timed_out':False,'settled':False}
        dlg_closed=[False]

        if _worker_running(self._antigravity_login_worker) or is_login_terminal_session_active():
            status.setText('Resmi bir agy login terminali veya temizliği zaten devam ediyor; bitmeden yeni başlatma yapılamaz (fail-closed).')
            launch_btn.setEnabled(False)

        def _set_dialog_ui(text,*,btn_enabled=None):
            if dlg_closed[0]:
                return
            try:
                status.setText(text)
                if btn_enabled is not None:
                    busy=_worker_running(self._antigravity_login_worker) or is_login_terminal_session_active()
                    launch_btn.setEnabled(btn_enabled and not self.locked and not busy)
                    reprobe_btn.setEnabled(btn_enabled and not self.locked)
            except RuntimeError:
                pass

        def _apply_reprobe_state(res_dict):
            if self._closed:
                return
            cur_exp=self.selected_antigravity_account()
            self._antigravity_state=dict(
                status='reprobe_required',
                account_status='reprobe_required',
                account_verified=False,
                account_match=False if cur_exp is not None else None,
                launch_state=res_dict.get('launch_state'),
                window_verified=bool(res_dict.get('window_verified',False)),
                error=_sanitize_diagnostic_text(str(res_dict.get('reason','')),max_len=240),
            )
            self._update_antigravity_session_label()
            self._refresh_role_capabilities()
            self.readinessChanged.emit()

        def _on_launch():
            if self.locked or self._closed:
                res=dict(
                    launched=False,
                    launch_state='blocked_active_job',
                    window_verified=False,
                    verified=False,
                    requires_reprobe=True,
                    reason='Aktif görev çalışırken Antigravity oturum geçişi başlatılamaz (fail-closed).',
                )
                launch_outcome.clear();launch_outcome.update(res)
                _set_dialog_ui(res['reason'],btn_enabled=False)
                return
            if _worker_running(self._antigravity_login_worker) or is_login_terminal_session_active():
                res=dict(
                    launched=False,
                    launch_state='blocked_active_session_lease',
                    window_verified=False,
                    verified=False,
                    requires_reprobe=True,
                    reason='Resmi agy login terminali zaten aktif veya kapanış temizliği sürüyor (fail-closed).',
                )
                launch_outcome.clear();launch_outcome.update(res)
                _set_dialog_ui(res['reason'],btn_enabled=False)
                return
            seq=self._bump_antigravity_seq()
            cancel_ev=threading.Event()
            active_op.update(seq=seq,worker=None,cancel_event=cancel_ev,timed_out=False,settled=False)
            _set_dialog_ui('Resmi agy terminali izole ortamda başlatılıyor (pencere henüz doğrulanmadı)…',btn_enabled=False)
            # Invalidate prior verified session state AND any pre-launch probe immediately so user MUST re-probe.
            _apply_reprobe_state(dict(
                launch_state='launching',
                window_verified=False,
                reason='Resmi agy terminali başlatılıyor; yeniden doğrulama gereklidir.',
            ))
            cur_kw=dict(self._antigravity_login_kwargs) if isinstance(self._antigravity_login_kwargs,dict) else {}
            w=AntigravityLoginLaunchWorker(
                agy_path=cur_kw.get('agy_path'),
                launcher=self._antigravity_login_launcher,
                environ=cur_kw.get('environ'),
                active_job=self.locked,
                sandbox_dir=cur_kw.get('sandbox_dir'),
                startup_probe_seconds=cur_kw.get('startup_probe_seconds',self._antigravity_login_probe_seconds),
                workdir_base=cur_kw.get('workdir_base'),
                cancel_event=cancel_ev,
                _x11_socket_dir=cur_kw.get('_x11_socket_dir'),
            )
            active_op['worker']=w
            self._antigravity_login_worker=w
            self._track_worker(w)

            def _on_worker_finished(worker=w):
                if not dlg_closed[0] and active_op.get('worker') is worker:
                    # Only re-enable launch_btn once worker has truly exited and cleaned up.
                    if active_op.get('timed_out'):
                        _set_dialog_ui(launch_outcome.get('reason','Zaman aşımı temizliği tamamlandı.'),btn_enabled=True)

            w.finished.connect(_on_worker_finished)

            def _on_timeout():
                if seq!=self._antigravity_state_seq or active_op.get('settled') or dlg_closed[0]:
                    return
                active_op['timed_out']=True
                active_op['settled']=True
                cancel_ev.set()
                res=dict(
                    launched=False,
                    launch_state='launch_timeout',
                    window_verified=False,
                    verified=False,
                    requires_reprobe=True,
                    reason=(
                        'Resmi agy terminali başlatma gözlemi zaman aşımına uğradı; pencere doğrulanmadı ve '
                        'başlatma iptal/temizleme moduna alındı (fail-closed). '
                        'Gerekirse yerel terminalde manuel giriş yapıp yeniden doğrulayın.'
                    ),
                )
                launch_outcome.clear();launch_outcome.update(res)
                _apply_reprobe_state(res)
                # Keep launch_btn disabled until the cancelled worker finishes cleanup.
                _set_dialog_ui(res['reason'],btn_enabled=False)

            def _on_done(res):
                watchdog.stop()
                is_stale=(
                    dlg_closed[0]
                    or active_op.get('timed_out')
                    or cancel_ev.is_set()
                    or seq!=self._antigravity_state_seq
                    or self._closed
                )
                if is_stale:
                    # Deterministic orphan cleanup if a terminal slipped through right as timeout/close fired!
                    if isinstance(res,dict) and res.get('launched') and res.get('lease_id'):
                        terminate_login_session(res.get('lease_id'),timeout=2.5)
                    return
                active_op['settled']=True
                launch_outcome.clear();launch_outcome.update(res)
                _apply_reprobe_state(res)
                _set_dialog_ui(res.get('reason',''),btn_enabled=True)

            try:
                watchdog.timeout.disconnect()
            except TypeError:
                pass
            watchdog.timeout.connect(_on_timeout)
            w.result.connect(_on_done)
            watchdog.start(max(100,int(self._antigravity_login_timeout_ms)))
            w.start()

        def _on_dialog_finished(_code):
            dlg_closed[0]=True
            watchdog.stop()
            # If a launch worker is still in-flight (not yet settled) when the user closes the dialog,
            # cancel it and bump panel generation so its late signal can NEVER clobber later state!
            if not active_op.get('settled') and active_op.get('cancel_event') is not None:
                active_op['cancel_event'].set()
                self._bump_antigravity_seq()

        def _on_reprobe():
            watchdog.stop()
            dlg.accept()
            self.verify_antigravity_session()

        dlg.finished.connect(_on_dialog_finished)
        launch_btn.clicked.connect(_on_launch)
        reprobe_btn.clicked.connect(_on_reprobe)
        close_btn.clicked.connect(dlg.reject)
        dlg.exec_()
        return launch_outcome

    def bind_antigravity_profile(self,profile):
        """Pin an Antigravity profile to v5 bridge + explicitly selected expected_account (fail-closed)."""
        if not isinstance(profile,dict) or profile.get('provider')!='antigravity':
            return copy.deepcopy(profile)
        from rea_antigravity_adapter import ACCOUNT_VERIFIED_BRIDGE, bridge_digest, is_login_terminal_session_active
        if _worker_running(self._antigravity_login_worker) or is_login_terminal_session_active():
            raise ValueError(
                'Resmi Antigravity CLI oturum/hesap geçiş terminali açıkken Antigravity profili başlatılamaz; '
                'önce login terminalini kapatıp yeniden doğrulayın.'
            )
        if isinstance(self._antigravity_state,dict) and self._antigravity_state.get('status')=='reprobe_required':
            raise ValueError(
                'Antigravity CLI oturumu yeniden doğrulanmadan (reprobe_required) görev/bağlantı başlatılamaz; '
                '"Aktif CLI oturumunu doğrula (0 çağrı)" düğmesine tıklayın.'
            )
        exp=self.selected_antigravity_account()
        if exp is None:
            raise ValueError(
                'Antigravity sağlayıcısı için açık bir beklenen hesap seçilmelidir '
                '(sessiz varsayılan hesap atanmaz; önce "Hesapları yönet…" ile hesap tanımlayıp seçin).'
            )
        bound=dict(
            provider='antigravity',
            base=None,
            model=profile['model'],
            context=profile.get('context',32768),
            bridge_path=str(ACCOUNT_VERIFIED_BRIDGE.resolve()),
            bridge_sha256=bridge_digest(ACCOUNT_VERIFIED_BRIDGE),
            expected_account=copy.deepcopy(exp),
        )
        if self.policy_schema==SCHEMA:
            bound=enrich_profile(bound)
        return bound

    def _resolve_api_provider_registry(self):
        """Return explicit or channel-scoped read-only ApiProviderRegistry (0 network, 0 keyring)."""
        if self._api_provider_registry is not None:
            return self._api_provider_registry
        from rea_api_provider_registry import ApiProviderRegistry, default_registry_dir
        reg_dir = self._api_provider_registry_dir if self._api_provider_registry_dir is not None else default_registry_dir()
        return ApiProviderRegistry(directory=reg_dir)

    def set_api_provider_registry(self, registry=None, *, registry_dir=None):
        """Bind an explicit ApiProviderRegistry or directory (used by ProviderAccountsWindow & tests)."""
        self._api_provider_registry = registry
        self._api_provider_registry_dir = Path(registry_dir) if registry_dir is not None else None
        self.sync_api_provider_catalog()

    @staticmethod
    def _entry_model_combo_label(entry):
        prof = entry.get('profile') if isinstance(entry, dict) else None
        if not isinstance(prof, dict):
            return str(entry.get('label') or '—')
        if prof.get('provider') == 'api_provider':
            disp = prof.get('display_metadata') if isinstance(prof.get('display_metadata'), dict) else {}
            inst_n = disp.get('instance_display_name') or prof.get('instance_id', '?')[:10]
            acct_n = disp.get('account_display_label') or prof.get('account_id', '?')[:10]
            return f"{inst_n} · {acct_n} · {prof.get('model', '?')}"
        return str(prof.get('model', '—'))

    @staticmethod
    def _entry_short_label(entry):
        prof = entry.get('profile') if isinstance(entry, dict) else None
        if not isinstance(prof, dict):
            return str(entry.get('label') or '—')
        if prof.get('provider') == 'api_provider':
            return f"api_provider / {RolePanel._entry_model_combo_label(entry)}"
        return f"{prof.get('provider')}/{prof.get('model')}"

    def _api_identity_tuple(self, entry):
        if not isinstance(entry, dict):
            return None
        prof = entry.get('profile') if isinstance(entry.get('profile'), dict) else None
        if prof and prof.get('provider') == 'api_provider':
            return (prof.get('instance_id'), prof.get('account_id'), prof.get('model'))
        meta = entry.get('metadata') if isinstance(entry.get('metadata'), dict) else None
        if meta and meta.get('instance_id') and meta.get('account_id') and meta.get('raw_model_id'):
            return (meta['instance_id'], meta['account_id'], meta['raw_model_id'])
        return None

    def sync_api_provider_catalog(self):
        """Read-only sync of dynamic api_provider entries from audited registry (0 keyring, 0 network).

        Preserves existing valid selections (including across provider renames/catalog refreshes) and
        surfaces explicit blockers if a previously selected api_provider model was disabled/deleted/revoked.
        """
        if self.locked:
            return
        try:
            reg = self._resolve_api_provider_registry()
            raw_entries = api_provider_catalog(registry=reg, include_inadmissible=True)
            self._api_registry_error = ''
        except Exception as exc:
            self._api_registry_error = f'API sağlayıcı kaydı okunamadı: {str(exc)[:180]}'
            self._refresh_role_capabilities()
            self._update_notice()
            return

        admissible_entries = [e for e in raw_entries if e.get('admissible') and isinstance(e.get('profile'), dict)]
        inadmissible_by_id = {}
        for e in raw_entries:
            if not e.get('admissible'):
                ident = self._api_identity_tuple(e)
                if ident is not None:
                    inadmissible_by_id[ident] = copy.deepcopy(e)
        self._api_inadmissible_entries = inadmissible_by_id

        # Capture previous api_provider selections by opaque (instance_id, account_id, raw_model_id)
        prev_role_api = {}
        for role, row in self.rows.items():
            cur_k = row['model'].currentData()
            if cur_k in self.catalog and self.catalog[cur_k]['profile'].get('provider') == 'api_provider':
                ident = self._api_identity_tuple(self.catalog[cur_k])
                if ident is not None:
                    prev_role_api[role] = (ident, self._entry_model_combo_label(self.catalog[cur_k]))
            elif isinstance(cur_k, str) and cur_k.startswith('api_blocked:'):
                meta_rec = self._api_last_selected_meta.get(cur_k)
                if meta_rec is not None:
                    prev_role_api[role] = meta_rec

        prev_fb_api = {}
        for idx_fb, combo in enumerate(self.fallback_slots):
            cur_k = combo.currentData()
            if cur_k in self.catalog and self.catalog[cur_k]['profile'].get('provider') == 'api_provider':
                ident = self._api_identity_tuple(self.catalog[cur_k])
                if ident is not None:
                    prev_fb_api[idx_fb] = ident

        prev_pr_api = {}
        for role in ACTIVE_FALLBACK_ROLES:
            mapped = []
            for k in self.role_fallback_preferences.get(role, ()):
                if k in self.catalog and self.catalog[k]['profile'].get('provider') == 'api_provider':
                    mapped.append(('api', self._api_identity_tuple(self.catalog[k]), k))
                else:
                    mapped.append(('other', None, k))
            prev_pr_api[role] = mapped

        # Replace ONLY api_provider entries in catalog; preserve all 5 legacy providers untouched!
        self.catalog = {k: e for k, e in self.catalog.items() if e['profile']['provider'] != 'api_provider'}
        new_by_ident = {}
        for e in admissible_entries:
            self.catalog[e['id']] = copy.deepcopy(e)
            ident = self._api_identity_tuple(e)
            if ident is not None:
                new_by_ident[ident] = e['id']

        # Rebuild role combos preserving valid selections & flagging revoked/disabled/missing ones
        for role, row in self.rows.items():
            prev_prov = row['provider'].currentData()
            prev_key = row['model'].currentData()
            want_key = prev_key
            blocked_label = None
            if role in prev_role_api:
                ident, old_lbl = prev_role_api[role]
                if ident in new_by_ident:
                    want_key = new_by_ident[ident]
                else:
                    inad = inadmissible_by_id.get(ident)
                    reasons = ', '.join(inad.get('blocking_reasons') or ()) if inad else 'silindi veya devre dışı'
                    want_key = f"api_blocked:{ident[0]}:{ident[1]}:{ident[2]}"
                    blocked_label = f"ENGELLİ ({reasons}): {old_lbl}"
                    self._api_last_selected_meta[want_key] = (ident, old_lbl)

            row['provider'].blockSignals(True)
            row['provider'].clear()
            for key, label in (
                ('lmstudio', 'LM Studio'),
                ('ollama', 'Ollama'),
                ('chatgpt', 'ChatGPT OAuth'),
                ('gemini', 'Gemini API'),
                ('antigravity', 'Antigravity (MCP)'),
                ('api_provider', 'API Sağlayıcı'),
            ):
                has_entries = any(e['profile']['provider'] == key for e in self.catalog.values())
                keep_blocked_api = (key == 'api_provider' and (prev_prov == 'api_provider' or blocked_label is not None))
                if key == 'lmstudio' or has_entries or keep_blocked_api:
                    row['provider'].addItem(label, key)
            p_idx = row['provider'].findData(prev_prov)
            row['provider'].setCurrentIndex(max(0, p_idx))
            row['provider'].blockSignals(False)
            self._models(role, want_key, blocked_label=blocked_label)

        # Rebuild fallback slots preserving valid api_provider references by opaque identity
        for idx_fb, combo in enumerate(self.fallback_slots):
            fb_prev = combo.currentData()
            if idx_fb in prev_fb_api:
                fb_prev = new_by_ident.get(prev_fb_api[idx_fb])
            combo.blockSignals(True)
            combo.clear()
            combo.addItem('— Seçilmedi —', None)
            for key, entry in self.catalog.items():
                combo.addItem(self._entry_short_label(entry), key)
                combo.setItemData(combo.count() - 1, entry['label'], Qt.ToolTipRole)
            idx_m = combo.findData(fb_prev) if fb_prev is not None else 0
            combo.setCurrentIndex(idx_m if idx_m >= 0 else 0)
            combo.blockSignals(False)

        # Remap per-role fallback preferences by opaque identity
        for role in ACTIVE_FALLBACK_ROLES:
            remapped = []
            for kind, ident, orig_k in prev_pr_api.get(role, ()):
                if kind == 'api':
                    if ident in new_by_ident:
                        remapped.append(new_by_ident[ident])
                elif orig_k in self.catalog:
                    remapped.append(orig_k)
            self.role_fallback_preferences[role] = remapped

        self._refresh_role_capabilities()
        self._update_notice()

    def provider_health_snapshot(self):
        """Return safe read-only provider capability & onboarding status (zero network/billable calls)."""
        if self._local_bases_provider is not None:
            lm_base, ol_base = self._local_bases_provider()
        else:
            prov, base, _ = self.primary()
            lm_base = base if prov == 'lmstudio' and base else 'http://127.0.0.1:1234'
            ol_base = base if prov == 'ollama' and base else 'http://127.0.0.1:11434'
        api_reg = self._resolve_api_provider_registry()
        return inspect_provider_health(
            lmstudio_base=lm_base,
            lmstudio_state=self.lmstudio_state(),
            ollama_base=ol_base,
            auth_directory=self.auth_directory,
            transfer=self._transfer_grants(),
            antigravity_state=self.antigravity_state(),
            antigravity_expected_account=self.selected_antigravity_account(),
            api_provider_registry=api_reg,
        )

    def _format_provider_health_text(self,health):
        lines=[]
        for key in ('lmstudio','ollama','chatgpt','gemini','antigravity','api_provider','codex_bican'):
            p=health['providers'].get(key) or {}
            lines.append(f"=== {key.upper()} ({p.get('kind','?')}) ===")
            lines.append(f"  Durum: {p.get('state','?')} · Kullanılabilir: {p.get('available')}")
            if p.get('endpoint'):lines.append(f"  Uç nokta / Aktarım: {p.get('endpoint')} ({p.get('transport','—')})")
            if p.get('auth_mode'):lines.append(f"  Kimlik doğrulama: {p.get('auth_mode')}")
            if p.get('account_sha256'):lines.append(f"  Hesap özeti (SHA-256): {p['account_sha256'][:16]}… (istemci …{p.get('client_id_suffix') or '—'})")
            if key=='api_provider' and isinstance(p.get('instances_total'),int):
                lines.append(
                    f"  Dinamik API kaydı: {p.get('instances_total',0)} sağlayıcı · {p.get('accounts_total',0)} hesap · "
                    f"{p.get('admissible_models_count',0)} uygun rol modeli · "
                    f"uzlaştırma_temiz={p.get('reconciliation_clean')} · model_doğrulama={p.get('actual_model_verified',False)}"
                )
            if p.get('bridge_sha256'):
                ver_b=f" · agy v{p['cli_version']}" if p.get('cli_version') else ''
                cnt_b=(f" · katalog={format_antigravity_catalog_counts(p)}"
                       if isinstance(p.get('models_count'),int) else '')
                lines.append(
                    f"  MCP köprü ({p.get('bridge_version','?')}): {p['bridge_sha256']}… · agy CLI={p.get('cli_present')}{ver_b} "
                    f"· ortam={p.get('env_isolation','—')}{cnt_b} · model_doğrulama={p.get('actual_model_verified')}"
                )
                exp_m=p.get('expected_account_masked') or 'SEÇİLMEDİ'
                obs_m=p.get('observed_account_masked') or 'doğrulanmadı'
                lines.append(
                    f"  Hesap durumu: beklenen={exp_m} · aktif_CLI={obs_m} · eşleşme={p.get('account_match')} "
                    f"· kanıt={p.get('account_identity_attestation','unverified')} "
                    f"(kriptografik={p.get('account_cryptographically_attested',False)}) · "
                    f"çoklu_hesap_API={p.get('cli_multi_account_api_supported',False)}"
                )
            lines.append(f"  Thinking parametresi: {p.get('thinking_note','Desteklenmiyor')}")
            lines.append(f"  Rehber / Engel: {p.get('onboarding','')}")
            lines.append('')
        return '\n'.join(lines)

    def inspect_providers_dialog(self):
        """Read-only modal displaying sanitized provider/account/endpoint identity, wire contracts & onboarding."""
        health=self.provider_health_snapshot()
        dlg=QDialog(self._dialog_parent(self.provider_health_button))
        dlg.setWindowTitle('Sağlayıcı Sağlığı, Kimlik ve Bağlantı Rehberi (Salt-Okunur · Sır Gösterilmez)')
        dlg.resize(800,560)
        lay=QVBoxLayout(dlg)
        info=QLabel(
            'Aşağıdaki özet yalnız yerel/mevcut yapılandırmayı okur: sıfır ağ çağrısı, sıfır faturalandırılabilir inference, '
            'sıfır token yenileme ve sıfır sır/çerez/~/.codex okuması.\n'
            'Not: Google AI / Antigravity tüketici aboneliği, T3 Code oturumu ve doğrudan Gemini API anahtarı birbirinin yerine geçmez.'
        )
        info.setWordWrap(True);info.setTextFormat(Qt.PlainText);lay.addWidget(info)
        view=QPlainTextEdit();view.setReadOnly(True)
        view.setPlainText(self._format_provider_health_text(health))
        lay.addWidget(view,1)
        probe_status=QLabel('')
        probe_status.setWordWrap(True);probe_status.setTextFormat(Qt.PlainText)
        lay.addWidget(probe_status)
        btn_row=QHBoxLayout()
        ag_probe_btn=QPushButton('Antigravity CLI sağlık kontrolü (0 çağrı)')
        ag_probe_btn.setToolTip('Resmî ~/.gemini/bin/agy sürüm, ortam izolasyonu ve katalog oturumunu faturalandırılabilir inference yapmadan denetler.')
        btn_row.addWidget(ag_probe_btn)
        btn_row.addStretch(1)
        btns=QDialogButtonBox(QDialogButtonBox.Close)
        btns.rejected.connect(dlg.reject)
        btn_row.addWidget(btns)
        lay.addLayout(btn_row)

        def _on_ag_probe():
            if self._closed or self.locked or _worker_running(self._antigravity_health_worker):
                return
            from rea_antigravity_adapter import is_login_terminal_session_active
            if _worker_running(self._antigravity_login_worker) or is_login_terminal_session_active():
                probe_status.setText('Resmi agy login terminali açıkken sağlık kontrolü yapılamaz; önce terminali kapatın (fail-closed).')
                return
            seq=self._bump_antigravity_seq()
            ag_probe_btn.setEnabled(False)
            probe_status.setText('Resmî agy CLI sağlık & katalog kontrolü çalışıyor (0 faturalandırılabilir çağrı)…')
            w=AntigravityHealthWorker(expected_account=self.selected_antigravity_account())
            self._antigravity_health_worker=w
            self._track_worker(w)
            def _done(res):
                if self._closed or self.locked or seq!=self._antigravity_state_seq:
                    return
                has_cnt=isinstance(res.get('models_count'),int) or isinstance(res.get('model_details'),dict) or isinstance(res.get('models'),dict)
                ag_c=summarize_antigravity_catalog_counts(res) if has_cnt else None
                self._antigravity_state=dict(
                    status=res.get('status','cli_error'),
                    cli_version=res.get('cli_version'),
                    models_count=ag_c['total'] if ag_c is not None else res.get('models_count'),
                    gemini_models_count=ag_c['gemini'] if ag_c is not None else res.get('gemini_models_count'),
                    claude_models_count=ag_c['claude'] if ag_c is not None else res.get('claude_models_count'),
                    gpt_models_count=ag_c['gpt_oss'] if ag_c is not None else res.get('gpt_models_count'),
                    orchestrator_models_count=ag_c['orchestrator'] if ag_c is not None else res.get('orchestrator_models_count'),
                    other_models_count=ag_c['other'] if ag_c is not None else res.get('other_models_count'),
                    env_isolation=res.get('env_isolation'),
                    account_status=res.get('account_status','unverified'),
                    account_verified=bool(res.get('account_verified')),
                    account_sha256=res.get('account_sha256'),
                    account_masked=res.get('account_masked'),
                    auth_method=res.get('auth_method'),
                    auth_source=res.get('auth_source'),
                    account_identity_attestation=res.get('account_identity_attestation','unverified'),
                    account_cryptographically_attested=False,
                    account_match=res.get('account_match'),
                    observed_at_utc=res.get('observed_at_utc'),
                    error=_sanitize_diagnostic_text(str(res.get('diagnostic','')),max_len=240) if res.get('status')!='ready' else '',
                )
                self._update_antigravity_session_label()
                self._refresh_role_capabilities()
                try:
                    view.setPlainText(self._format_provider_health_text(self.provider_health_snapshot()))
                    probe_status.setText(_sanitize_diagnostic_text(str(res.get('diagnostic') or f"Durum: {res.get('status')}"),max_len=240))
                    ag_probe_btn.setEnabled(True)
                except RuntimeError:
                    pass
                self.readinessChanged.emit()
            w.result.connect(_done)
            w.start()

        ag_probe_btn.clicked.connect(_on_ag_probe)
        dlg.exec_()

    def set_role_fallback_preferences(self,role,catalog_keys):
        """Store up to 3 ordered operator fallback preferences for one active role WITHOUT enabling auto-fallback."""
        if role not in ('planner','analyst','analyst-review','critic'):
            raise ValueError('Yedek tercihi yalnız aktif 4 karar rolü için tanımlanabilir: '+str(role))
        cleaned=[]
        for key in (catalog_keys or ()):
            if key is None:
                continue
            if key not in self.catalog:
                raise ValueError('Yedek tercihi katalogda bulunmayan bir model içeriyor')
            if key in cleaned:
                raise ValueError('Aynı model bir rolün yedek tercihlerinde birden fazla kez seçilemez')
            cleaned.append(key)
        if len(cleaned)>3:
            raise ValueError('Her rol için en fazla 3 sıralı yedek tercihi seçilebilir')
        self.role_fallback_preferences[role]=cleaned
        self._update_fallback_policy_notice()
        self._update_notice()
        return list(cleaned)

    def get_role_fallback_preferences(self,role=None):
        """Return configured per-role fallback preferences (honestly marked as preference-only, never auto-routed)."""
        if role is not None:
            keys=self.role_fallback_preferences.get(role,())
            return [copy.deepcopy(self.catalog[k]) for k in keys if k in self.catalog]
        return {
            r:[copy.deepcopy(self.catalog[k]) for k in keys if k in self.catalog]
            for r,keys in self.role_fallback_preferences.items()
        }

    def edit_role_fallback_preferences(self):
        """Operator dialog to edit up to 3 ordered fallback preferences per active role (auto-fallback stays OFF unless opted in)."""
        dlg=QDialog(self._dialog_parent(self.role_fallback_button))
        mode_lbl='Otomatik Geçiş AÇIK (denetimli)' if self.auto_fallback.isChecked() else 'Otomatik Geçiş KAPALI (varsayılan)'
        dlg.setWindowTitle(f'Rol Bazlı Sıralı Yedek Tercihleri ({mode_lbl})')
        dlg.resize(780,480)
        lay=QVBoxLayout(dlg)
        info=QLabel(
            'Her aktif rol (planner, analyst, analyst-review, critic) için en fazla 3 sıralı yedek adayı tanımlayabilirsiniz.\n'
            'Yürütme kuralı: Otomatik yedek VARSAYILAN KAPALIDIR. Bu pencerede tercih kaydetmek otomatik geçişi AÇMAZ.\n'
            '• Otomatik yedek KAPALI iken: tercihler görev manifestinde kayıtlı kalır ve duraklama sonrası "Rol modelini değiştir…" içinde öncelikli manuel seçenek olur.\n'
            '• Otomatik yedek AÇIK iken: yalnız sıfır taahhütlü doğrulanmış erişilemezlikte (kota 429, yüklü değil, bağlantı yok, katalogda yok) ilgili rolün kendi listesi sırayla denenir (rol karışmaz; bulut geçişi için açık aktarım izni zorunludur).'
        )
        info.setWordWrap(True);info.setTextFormat(Qt.PlainText);lay.addWidget(info)
        tested_ok={(t.get('provider'),t.get('model')) for t in getattr(self,'last_connection_tests',()) if t.get('ok')}
        transfer=self._transfer_grants()
        cloud_ok=bool(transfer['allow_goal'] and transfer['allow_task_scope'])
        combos={}
        for role in ('planner','analyst','analyst-review','critic'):
            box=QGroupBox(f'Rol: {role}')
            row_lay=QHBoxLayout(box)
            role_combos=[]
            current_keys=list(self.role_fallback_preferences.get(role,()))
            for idx in range(3):
                c=QComboBox()
                c.addItem(f'{idx+1}. Tercih: — Seçilmedi —',None)
                for key,entry in self.catalog.items():
                    prof=entry['profile']
                    is_cloud=prof.get('provider') in ('chatgpt','gemini','antigravity','api_provider')
                    if is_cloud and not cloud_ok:
                        tag=' [tercih · bulut izni KAPALI]'
                    elif (prof.get('provider'),prof.get('model')) in tested_ok:
                        tag=' [tercih · bağlantı testi OK]'
                    else:
                        tag=' [yalnız tercih · kanıtlanmadı]'
                    c.addItem(f"{self._entry_short_label(entry)}{tag}",key)
                if idx<len(current_keys):
                    found=c.findData(current_keys[idx])
                    if found>=0:c.setCurrentIndex(found)
                c.setEnabled(not self.locked)
                row_lay.addWidget(c,1)
                role_combos.append(c)
            combos[role]=role_combos
            lay.addWidget(box)
        status=QLabel('');status.setWordWrap(True);status.setTextFormat(Qt.PlainText);lay.addWidget(status)
        btns=QDialogButtonBox(QDialogButtonBox.Ok|QDialogButtonBox.Cancel)
        btns.button(QDialogButtonBox.Ok).setEnabled(not self.locked)
        btns.rejected.connect(dlg.reject)
        def _on_ok():
            try:
                pending={}
                for role,rc in combos.items():
                    picked=[c.currentData() for c in rc if c.currentData() is not None]
                    if len(picked)!=len(set(picked)):
                        raise ValueError(f'{role}: aynı model birden fazla yedek sırasında seçilemez')
                    pending[role]=picked
                for role,picked in pending.items():
                    self.set_role_fallback_preferences(role,picked)
                dlg.accept()
            except Exception as exc:
                status.setText('Kaydedilemedi: '+str(exc))
        btns.accepted.connect(_on_ok)
        lay.addWidget(btns)
        dlg.exec_()

    def _update_role_capability_row(self,role):
        if role not in self.rows:return
        row=self.rows[role]
        key=row['model'].currentData()
        entry=self.catalog.get(key)
        prof=entry['profile'] if entry else None
        if isinstance(prof,dict) and prof.get('provider')=='antigravity':
            exp_acct=self.selected_antigravity_account()
            if exp_acct is not None and prof.get('expected_account')!=exp_acct:
                prof=copy.deepcopy(prof)
                prof['expected_account']=copy.deepcopy(exp_acct)
            elif exp_acct is None and 'expected_account' in prof:
                prof=copy.deepcopy(prof)
                prof.pop('expected_account',None)
        meta=entry.get('metadata') if isinstance(entry,dict) else None
        if meta is None and isinstance(entry,dict) and 'running' in entry:
            meta=dict(running=entry.get('running'))
        summary=profile_capability_summary(
            prof, entry_metadata=meta, transfer=self._transfer_grants(),
            allow_ollama_load=bool(getattr(self,'allow_ollama_load',None) and self.allow_ollama_load.isChecked()),
        )
        # Update thinking combo with honest model-specific options (never sends invented effort tokens).
        th_combo=row['thinking']
        prev_eff=th_combo.currentData()
        th_combo.blockSignals(True)
        th_combo.clear()
        if (
            isinstance(prof,dict)
            and prof.get('provider')=='api_provider'
            and prof.get('reasoning_mode')=='openai_reasoning_effort'
            and prof.get('reasoning_allowed_efforts')
        ):
            allowed_effs=list(prof.get('reasoning_allowed_efforts') or ())
            th_combo.addItem('Varsayılan (kapalı)',None)
            for eff in allowed_effs:
                th_combo.addItem(f'effort: {eff}',eff)
            pick_eff=prev_eff if prev_eff in allowed_effs else prof.get('reasoning_effort')
            idx_e=th_combo.findData(pick_eff) if pick_eff is not None else 0
            th_combo.setCurrentIndex(idx_e if idx_e>=0 else 0)
            th_combo.setEnabled(not self.locked and row['mode'].currentData()=='manual')
            th_combo.setToolTip(
                f"API Sağlayıcı reasoning_effort (beyan edilen seçenekler: {', '.join(allowed_effs)}).\n"
                'Yalnız kayıtlı katalog yeteneğinde izinli olan değerler gönderilir.'
            )
        else:
            th_combo.addItem(summary.get('thinking_label','Kapalı (doğrulanmadı)'),None)
            th_combo.setCurrentIndex(0)
            th_combo.setEnabled(False)
            th_combo.setToolTip(
                f"Thinking: {summary['thinking_status']}\n"
                f"{summary.get('thinking_reason','Doğrulanmamış Thinking seçeneği sunulmaz.')}"
            )
        th_combo.blockSignals(False)
        # Update context/quantization column.
        ctx_combo=row['context_opt']
        prev_ctx=ctx_combo.currentData()
        ctx_combo.blockSignals(True)
        ctx_combo.clear()
        if prof is None:
            ctx_combo.addItem('—',None)
            ctx_combo.setEnabled(False)
        elif summary['context_editable']:
            max_c=summary['max_context'] if isinstance(summary['max_context'],int) and summary['max_context']>=4096 else 16384
            opts=sorted({c for c in (4096,8192,16384,prof.get('context')) if isinstance(c,int) and 4096<=c<=min(max_c,16384)})
            if not opts:opts=[prof.get('context') or 16384]
            q_bit=f" · {summary['quantization']}" if summary['quantization'] not in ('—','bilinmiyor') else ''
            for val in opts:
                ctx_combo.addItem(f"{val}{q_bit}",val)
            pick=prev_ctx if prev_ctx in opts else prof.get('context')
            idx=ctx_combo.findData(pick)
            ctx_combo.setCurrentIndex(idx if idx>=0 else 0)
            ctx_combo.setEnabled(not self.locked and row['mode'].currentData()=='manual')
            ctx_combo.setToolTip(f"Ollama bağlam bütçesi (4096–{min(max_c,16384)}). Kuantizasyon: {summary['quantization']}")
        else:
            c_val=prof.get('context')
            loaded_c=summary.get('loaded_context')
            q_val=summary['quantization']
            if prof.get('provider')=='lmstudio' and isinstance(loaded_c,int) and loaded_c!=c_val:
                ctx_combo.addItem(f"{c_val} (sunucu:{loaded_c}) · {q_val}",c_val)
                ctx_combo.setToolTip(
                    f"İstemci bağlam bütçesi: {c_val} · LM Studio yüklü örnek bağlamı: {loaded_c} "
                    f"(maks: {summary['max_context']}) · Kuantizasyon: {q_val}. "
                    'LM Studio sunucu bağlamı arayüzden yeniden yüklenmez.'
                )
            else:
                ctx_combo.addItem(f"{c_val} · {q_val}",c_val)
                ctx_combo.setToolTip(f"Sabit bağlam: {c_val} (maks: {summary['max_context']}) · Kuantizasyon: {q_val}")
            ctx_combo.setCurrentIndex(0)
            ctx_combo.setEnabled(False)
        ctx_combo.blockSignals(False)
        # Update capability/status cell.
        cap_item=row['capability']
        if prof is None:
            if isinstance(key,str) and key.startswith('api_blocked:'):
                text='⚠ ' + (row['model'].currentText() or 'API modeli engelli/devre dışı')
                tip='Seçili dinamik API modeli devre dışı bırakıldı, silindi veya üretim kabul koşullarını artık sağlamıyor; geçerli bir model seçin.'
            elif role in OPTIONAL_LEGACY_ROLES:
                text='Opsiyonel (statik akışta çağrılmaz)'
                tip=(
                    f'{role} rolü bu statik analiz akışında çağrılmaz (aktif roller: planner, analyst, analyst-review, critic). '
                    'İsteğe bağlı olarak atanabilir; atanmazsa statik akışta engel oluşturmaz.'
                )
            else:
                text='Eksik / seçilmedi'
                tip='Bu rol için geçerli yüklü bir model seçilmedi.'
        elif summary['warnings']:
            text='⚠ ' + summary['warnings'][0]
            tip='\n'.join(summary['warnings'])
            if prof.get('provider')=='api_provider':
                tip=(
                    f"Sağlayıcı: api_provider ({(prof.get('display_metadata') or {}).get('instance_display_name','?')}) | "
                    f"Hesap: {(prof.get('display_metadata') or {}).get('account_display_label','?')}\n"
                    f"Model: {prof.get('model')} | Şema: {prof.get('structured_output_mode')}\n"
                    f"Bağlam: {prof.get('context')} | Çıktı: {prof.get('output_tokens')}\n"
                    + tip
                )
        else:
            prov_label='Yerel yüklü' if prof.get('provider') in ('lmstudio','ollama') else ('API hazır' if prof.get('provider')=='api_provider' else 'Bulut izinli')
            so_tag=f" · {prof.get('structured_output_mode')}" if prof.get('provider')=='api_provider' else ''
            text=f"{prov_label}{so_tag} · {summary['thinking_status']}"
            tip=(
                f"Sağlayıcı: {summary['provider']} | Model: {summary['model']}\n"
                f"Uç nokta: {summary.get('endpoint_identity','—')} | Kimlik: {summary.get('account_identity','—')}\n"
                f"Sözleşme: {summary.get('wire_contract','—')}\n"
                f"Bağlam: {summary['context']} | Kuant.: {summary['quantization']} | Thinking: {summary['thinking_status']} | Inference: {summary['inference_state']}"
            )
        cap_item.setText(text)
        cap_item.setToolTip(tip)

    def _refresh_role_capabilities(self):
        for role in ROLES:
            self._update_role_capability_row(role)
        self._update_validation_notice()

    def _update_validation_notice(self):
        if not hasattr(self,'validation_notice'):return
        det=self.validate_local_setup_detailed()
        if not det['ok']:
            self.validation_notice.setText('Rol/profil doğrulama engelleri: ' + ' | '.join(det['blocking_issues'][:4]))
        elif det['advisory_warnings']:
            n_adv=len(det['advisory_warnings'])
            self.validation_notice.setText(
                f"Rol/profil doğrulaması: HAZIR ({n_adv} bilgilendirme uyarısı; engel yok — {det['advisory_warnings'][0]})"
            )
        else:
            self.validation_notice.setText('Rol/profil doğrulaması: HAZIR (desteklenmeyen kombinasyon yok; güvenli varsayılanlar korunuyor).')

    def validate_local_setup_detailed(self,target_sha256=None):
        """Typed local pre-flight validation separating hard blockers from non-blocking advisories."""
        findings=[]
        blocking_issues=[]
        advisory_warnings=[]

        def _add(severity,code,role,message):
            formatted=f'[{role}] {message}' if (role and not message.startswith(f'[{role}]')) else message
            if not any(f['severity']==severity and f['message']==formatted for f in findings):
                findings.append(dict(severity=severity,code=code,role=role,message=formatted,raw_message=message))
            target_list=blocking_issues if severity=='error' else advisory_warnings
            if formatted not in target_list:
                target_list.append(formatted)

        if not self.catalog and not self.enabled_box.isChecked():
            return dict(ok=True,blocking_issues=[],advisory_warnings=[],findings=[])
        try:
            doc=self.document(target_sha256 or ('0'*64))
        except (ValueError,KeyError,TypeError) as exc:
            msg=str(exc)
            low=msg.lower()
            code='role_document_validation_failed'
            if 'api_blocked' in low or 'dinamik api' in low or 'pin_revoked' in low:
                code='api_provider_role_blocked'
            elif 'bulut' in low or 'cloud' in low or 'consent' in low or 'transfer' in low:
                code='cloud_transfer_consent_denied'
            elif 'antigravity' in low or 'beklenen hesap' in low:
                code='antigravity_account_blocked'
            _add('error',code,None,msg)
            doc=None
        if doc is not None:
            meta_map={
                k:(e.get('metadata') if isinstance(e.get('metadata'),dict) else (dict(running=e.get('running')) if 'running' in e else {}))
                for k,e in self.catalog.items()
            }
            diag=evaluate_role_map_diagnostics(
                doc,target_sha256=target_sha256 or ('0'*64),
                lab_context=self._lab_context,catalog_metadata=meta_map,
            )
            for f in diag['findings']:
                _add(f['severity'],f['code'],f['role'],f['raw_message'])
        else:
            applicable_roles=[
                r for r,row in self.rows.items()
                if r in ACTIVE_STATIC_ROLES or row['model'].currentData() in self.catalog
            ]
            total_calls=sum(self.rows[r]['calls'].value() for r in applicable_roles)
            if total_calls>24:
                _add('error','call_budget_exceeded',None,f'Toplam çağrı bütçesi ({total_calls}) ortak üst sınırı (24) aşıyor')
            has_lab=self._lab_context is not None
            gos=(self._lab_context.get('guest_os') if isinstance(self._lab_context,dict) else None) or {}
            is_linux=isinstance(gos,dict) and gos.get('family')=='linux'
            for role in ACTIVE_STATIC_ROLES:
                row=self.rows[role]
                if row['authority'].isChecked():
                    if not has_lab:
                        _add('error','lab_required_for_full_intervention',role,'LAB geniş yetkisi uzak LAB seçilmeden başlatılamaz')
                    elif is_linux:
                        _add('error','lab_linux_unsupported_for_full_intervention',role,'LAB geniş yetkisi Linux LAB üzerinde desteklenmez')
        return dict(
            ok=not blocking_issues,
            blocking_issues=blocking_issues,
            advisory_warnings=advisory_warnings,
            findings=findings,
        )

    def validate_local_setup(self,target_sha256=None):
        """Local pre-flight validation of all role/provider/consent/LAB/budget combinations (blocking issues only)."""
        det=self.validate_local_setup_detailed(target_sha256=target_sha256)
        return det['ok'],det['blocking_issues']

    def edit_role_map(self):
        """Operator-editable role/profile map JSON inspector & local validator."""
        dlg=QDialog(self._dialog_parent(self.role_map_button))
        dlg.setWindowTitle('Rol / Profil Haritası Düzenle ve Doğrula')
        dlg.resize(780,580)
        lay=QVBoxLayout(dlg)
        info=QLabel(
            'Her rolün sağlayıcı, model, bağlam, çağrı bütçesi ve yetki atamasını inceleyin veya düzenleyin. '
            'Yerel doğrulama tüm şema/izin/LAB sınırlarını denetler; desteklenmeyen kombinasyonlar açıkça reddedilir.'
        )
        info.setWordWrap(True);info.setTextFormat(Qt.PlainText);lay.addWidget(info)
        editor=QPlainTextEdit()
        try:
            current_doc=self.document('0'*64)
            editor.setPlainText(json.dumps(current_doc,ensure_ascii=False,indent=2))
        except ValueError as exc:
            snapshot=dict(
                note='Mevcut panel henüz tam geçerli değil: '+str(exc),
                roles={r:dict(mode=row['mode'].currentData(),provider=row['provider'].currentData(),
                              model=row['model'].currentText(),calls=row['calls'].value(),
                              pinned=row['pin'].isChecked(),full_intervention=row['authority'].isChecked())
                       for r,row in self.rows.items()},
            )
            editor.setPlainText(json.dumps(snapshot,ensure_ascii=False,indent=2))
        lay.addWidget(editor,1)
        status=QLabel('');status.setWordWrap(True);status.setTextFormat(Qt.PlainText);lay.addWidget(status)
        btn_row=QHBoxLayout()
        validate_btn=QPushButton('Yerel doğrula')
        import_btn=QPushButton('JSON içe aktar…')
        export_btn=QPushButton('JSON dışa aktar…')
        apply_btn=QPushButton('Haritayı uygula')
        apply_btn.setEnabled(not self.locked)
        close_btn=QPushButton('Kapat')
        for b in (validate_btn,import_btn,export_btn,apply_btn,close_btn):btn_row.addWidget(b)
        lay.addLayout(btn_row)

        def _parse_and_validate():
            raw=json.loads(editor.toPlainText())
            diag=evaluate_role_map_diagnostics(raw,lab_context=self._lab_context)
            if not diag['ok']:
                status.setText('Doğrulama BAŞARISIZ:\n• ' + '\n• '.join(diag['blocking_issues']))
                return None
            validated=validate_policy(raw)
            if diag['advisory_warnings']:
                status.setText(
                    f"Doğrulama BAŞARILI ({len(diag['advisory_warnings'])} bilgilendirme uyarısı; engel yok): "
                    + diag['advisory_warnings'][0]
                )
            else:
                status.setText('Doğrulama BAŞARILI: Şema, bütçe, transfer izinleri ve LAB uyumluluğu geçerli.')
            return validated

        def _on_validate():
            try:_parse_and_validate()
            except (ValueError, RecursionError) as exc:status.setText('Doğrulama hatası: '+str(exc))

        def _on_import():
            path,_=QFileDialog.getOpenFileName(dlg,'Rol haritası JSON seç','','JSON (*.json)')
            if not path:return
            try:
                editor.setPlainText(Path(path).read_text(encoding='utf-8'))
                _on_validate()
            except OSError as exc:status.setText('Dosya okunamadı: '+str(exc))

        def _on_export():
            path,_=QFileDialog.getSaveFileName(dlg,'Rol haritasını kaydet','','JSON (*.json)')
            if not path:return
            try:
                Path(path).write_text(editor.toPlainText(),encoding='utf-8')
                status.setText('Kaydedildi: '+path)
            except OSError as exc:status.setText('Kaydedilemedi: '+str(exc))

        def _on_apply():
            if self.locked:return
            try:
                validated=_parse_and_validate()
                if validated is None:return
                self.set_document(validated)
                dlg.accept()
            except (ValueError, OSError, RecoveryRequired, RecursionError) as exc:
                status.setText('Uygulanamadı: '+str(exc))

        validate_btn.clicked.connect(_on_validate)
        import_btn.clicked.connect(_on_import)
        export_btn.clicked.connect(_on_export)
        apply_btn.clicked.connect(_on_apply)
        close_btn.clicked.connect(dlg.reject)
        _on_validate()
        dlg.exec_()

    def set_lmstudio_hooks(self,*,pre_apply=None,post_apply=None):
        self._lmstudio_pre_apply=pre_apply
        self._lmstudio_post_apply=post_apply

    def lmstudio_state(self):
        return copy.deepcopy(self._lmstudio_state) if self._lmstudio_state is not None else None

    def invalidate_lmstudio_refresh(self):
        self._lmstudio_request_seq+=1
        self._lmstudio_state=None

    def _track_worker(self,worker):
        worker.activity_generation=self._activity_generation
        owned=self._owned_workers
        owned.add(worker)
        _workers.add(worker)

        def release():
            owned.discard(worker)
            _workers.discard(worker)

        worker.finished.connect(release)

    def pending_workers(self):
        return tuple(worker for worker in self._owned_workers if _worker_running(worker))

    def cancel_pending_actions(self):
        """Fence pending results without discarding the current selections or catalogue."""
        self._activity_generation+=1
        self._lmstudio_request_seq+=1
        self._bump_antigravity_seq()
        workers=self.pending_workers()
        for worker in workers:
            if isinstance(worker,(ConnectionTestWorker,AntigravityLoginLaunchWorker)):
                worker.request_cancel()
            else:
                worker.requestInterruption()
        if workers and not self._closed:
            self._update_notice('Çalışma alanı kapatıldı. Bekleyen işlemlerin sonuçları yoksayılacak.')

    def shutdown(self):
        self._closed=True
        self.cancel_pending_actions()
        self.test_models_button.setEnabled(False)

    def closeEvent(self,event):
        if not getattr(self,'_workspace_mode',False):
            self.shutdown()
        super().closeEvent(event)

    def _models(self,role,selected=None,*,blocked_label=None):
        row=self.rows[role];old=selected or row['model'].currentData()
        row['model'].blockSignals(True)
        row['model'].clear()
        for key,entry in self.catalog.items():
            if entry['profile']['provider']==row['provider'].currentData():
                row['model'].addItem(self._entry_model_combo_label(entry),key)
                row['model'].setItemData(row['model'].count()-1,entry['label'],Qt.ToolTipRole)
        index=row['model'].findData(old)
        if index>=0:
            row['model'].setCurrentIndex(index)
        elif selected is not None:
            row['model'].addItem(blocked_label or 'Önceki seçim artık kullanılabilir değil — yeniden seçin',selected)
            row['model'].setCurrentIndex(row['model'].count()-1)
        elif row['mode'].currentData()=='default' and not row['pin'].isChecked():
            row['model'].setCurrentIndex(-1)
        row['model'].blockSignals(False)
        self._manual(role)

    def _on_fallback_slot_changed(self,combo):
        if combo.currentData() is not None and not self.auto_fallback.isChecked():
            self.auto_fallback.blockSignals(True)
            self.auto_fallback.setChecked(True)
            self.auto_fallback.blockSignals(False)
        self._update_fallback_policy_notice()
        self._update_notice()

    def _on_auto_fallback_toggled(self,checked):
        if not checked:
            for combo in self.fallback_slots:
                combo.blockSignals(True)
                combo.setCurrentIndex(0)
                combo.blockSignals(False)
        self._update_fallback_policy_notice()
        self._update_notice()

    def set_catalog(self,entries):
        if self.locked:return
        # Collapse repeated proof receipts for the same account/model, no two-model limit.
        merged={}
        for e in [*self.catalog.values(),*entries]:
            p=e['profile']
            key=(
                p['provider'],p['model'],p.get('base'),
                p.get('account',{}).get('account_id'),p.get('bridge_path'),
                p.get('instance_id'),p.get('account_id'),
            )
            merged[key]=copy.deepcopy(e)
        self.catalog={e['id']:e for e in merged.values()}
        for role,row in self.rows.items():
            selected=row['model'].currentData();provider=row['provider'].currentData()
            row['provider'].blockSignals(True);row['provider'].clear()
            for key,label in [
                ('lmstudio','LM Studio'),('ollama','Ollama'),('chatgpt','ChatGPT OAuth'),
                ('gemini','Gemini API'),('antigravity','Antigravity (MCP)'),('api_provider','API Sağlayıcı'),
            ]:
                if key=='lmstudio' or any(e['profile']['provider']==key for e in self.catalog.values()):row['provider'].addItem(label,key)
            index=row['provider'].findData(provider);row['provider'].setCurrentIndex(max(0,index));row['provider'].blockSignals(False)
            self._models(role,selected)
        for combo in self.fallback_slots:
            fb_prev=combo.currentData()
            combo.blockSignals(True)
            combo.clear()
            combo.addItem('— Seçilmedi —',None)
            for key,entry in self.catalog.items():
                combo.addItem(self._entry_short_label(entry),key)
                combo.setItemData(combo.count()-1,entry['label'],Qt.ToolTipRole)
            idx=combo.findData(fb_prev)
            combo.setCurrentIndex(idx if idx>=0 else 0)
            combo.blockSignals(False)
        return self.apply_default(include_manual=False)

    def refresh(self,_checked=False,*,auto=False):
        if self.locked or self._closed:return False
        provider,base,model=self.primary()
        if provider!='lmstudio':
            if not auto:
                self._update_notice('Bu panelin LM Studio yenilemesi için yerel sağlayıcı LM Studio olmalı; Ollama için "Ollama modellerini listele" düğmesini kullanın.')
            return False
        from rea_model_adapter import LocalModelAdapter
        try:
            LocalModelAdapter('lmstudio',base,'catalog-only')
        except (ValueError,TypeError):
            if not auto:
                self._update_notice('Geçersiz yerel LM Studio adresi: yalnız yerel loopback HTTP adresi desteklenir.')
            return False
        if (_worker_running(self._lmstudio_worker)
                and self._lmstudio_worker.base==base
                and self._lmstudio_worker_seq==self._lmstudio_request_seq):
            return False
        self._lmstudio_request_seq+=1
        seq=self._lmstudio_request_seq
        worker=CatalogueWorker(base,request_seq=seq,auto=auto)
        self.worker=worker
        self._lmstudio_worker=worker
        self._lmstudio_worker_seq=seq
        self._track_worker(worker)
        worker.result.connect(self._handle_lmstudio_result)
        if auto and not self.catalog:
            self._update_notice('Yüklü LM Studio modelleri salt-okunur kontrol ediliyor…')
        worker.start()
        return True

    def _handle_lmstudio_result(self,entries,message):
        worker=self.sender()
        if worker is None or self._closed or self.locked:return
        if worker.request_seq!=self._lmstudio_request_seq:return
        cur_provider,cur_base,_=self.primary()
        if cur_provider!='lmstudio' or cur_base!=worker.base:return
        # Replace stale LM Studio availability while preserving Ollama/cloud entries.
        self.catalog={k:e for k,e in self.catalog.items() if e['profile']['provider']!='lmstudio'}
        if not worker.ok:
            err=worker.error or message
            self._lmstudio_state=dict(status='error',base=worker.base,models=(),error=err)
            self.set_catalog([])
            self._update_notice(
                f'LM Studio sunucusuna erişilemedi ({err}). Otomatik model yüklenmedi; '
                'bağlantıyı kontrol edip yenileyin veya Ollama/bulut/manuel seçimle devam edin.'
            )
            if self._lmstudio_post_apply is not None:
                self._lmstudio_post_apply(dict(status='error',base=worker.base,matched=False,auto=worker.auto,error=err))
            return
        loaded=[e for e in entries if e.get('profile',{}).get('provider')=='lmstudio' and e.get('profile',{}).get('base')==worker.base]
        if not loaded:
            self._lmstudio_state=dict(status='empty',base=worker.base,models=(),error='')
            self.set_catalog([])
            self._update_notice(
                'LM Studio üzerinde yüklü model bulunamadı. Otomatik model indirilmedi veya yüklenmedi; '
                'LM Studio içinde model yükleyip yenileyin ya da başka bir sağlayıcı/manuel model seçin.'
            )
            if self._lmstudio_post_apply is not None:
                self._lmstudio_post_apply(dict(status='empty',base=worker.base,matched=False,auto=worker.auto,error=''))
            return
        model_names=tuple(e['profile']['model'] for e in loaded)
        self._lmstudio_state=dict(status='loaded',base=worker.base,models=model_names,error='')
        if self._lmstudio_pre_apply is not None:
            self._lmstudio_pre_apply(loaded,worker.base,worker.auto)
        match=self.set_catalog(loaded)
        if match is not None:
            self._update_notice(message)
        if self._lmstudio_post_apply is not None:
            self._lmstudio_post_apply(dict(status='loaded',base=worker.base,matched=match is not None,auto=worker.auto,models=model_names))

    def refresh_ollama(self,base=None):
        if self._closed or self.locked or _worker_running(self.worker):return
        provider,form_base,_=self.primary()
        target_base=base or (form_base if provider=='ollama' else 'http://127.0.0.1:11434')
        self._start_catalogue_worker(OllamaCatalogueWorker(target_base))

    def refresh_chatgpt(self):
        if self._closed or self.locked or _worker_running(self.worker):return
        self._start_catalogue_worker(ChatGPTCatalogueWorker(self.auth_directory))

    def refresh_gemini(self):
        if self._closed or self.locked or _worker_running(self.worker):return
        self._start_catalogue_worker(GeminiCatalogueWorker())

    def _start_catalogue_worker(self,worker):
        self.worker=worker
        self._track_worker(worker)
        worker.result.connect(self._on_catalogue_result)
        worker.start()

    def _accept_worker_result(self,worker):
        return (not self._closed and not self.locked and worker is self.worker
                and getattr(worker,'activity_generation',None)==self._activity_generation)

    def _on_catalogue_result(self,entries,message):
        worker=self.sender()
        if not self._accept_worker_result(worker):return
        if isinstance(worker,OllamaCatalogueWorker):
            self.catalog={key:entry for key,entry in self.catalog.items() if entry['profile']['provider']!='ollama'}
        self._catalogue_result(entries,message)

    def test_connections(self):
        if self._closed or self.locked or _worker_running(self.worker):return
        seen={};profiles=[]
        try:
            for role in ('planner','analyst','analyst-review','critic'):
                key=self.rows[role]['model'].currentData()
                if key in self.catalog and key not in seen:
                    seen[key]=True
                    prof=self.bind_antigravity_profile(self.catalog[key]['profile'])
                    profiles.append((role,prof))
            for idx,combo in enumerate(self.fallback_slots,start=1):
                key=combo.currentData()
                if key in self.catalog and key not in seen:
                    seen[key]=True
                    prof=self.bind_antigravity_profile(self.catalog[key]['profile'])
                    profiles.append((f'yedek-{idx}',prof))
            for role in ACTIVE_FALLBACK_ROLES:
                for idx,key in enumerate(self.role_fallback_preferences.get(role,()),start=1):
                    if key in self.catalog and key not in seen:
                        seen[key]=True
                        prof=self.bind_antigravity_profile(self.catalog[key]['profile'])
                        profiles.append((f'{role}-yedek-{idx}',prof))
        except ValueError as exc:
            self._update_notice('Bağlantı testi engellendi: '+str(exc))
            return
        if not profiles:
            self._update_notice('Test edilecek seçili model veya yedek bulunmuyor.');return
        transfer=dict(allow_goal=self.goal_grant.isChecked(),allow_task_scope=self.scope_grant.isChecked(),allow_excerpts=self.excerpt_grant.isChecked())
        api_profiles=[(lbl,prof) for lbl,prof in profiles if isinstance(prof,dict) and prof.get('provider')=='api_provider']
        if api_profiles:
            if not transfer.get('allow_goal') or not transfer.get('allow_task_scope'):
                self._update_notice(
                    'Bağlantı testi engellendi: harici API sağlayıcı testi için bulut veri aktarım izinleri (amaç + kapsam) açık olmalıdır.'
                )
                return
            from rea_openai_compatible_adapter import (
                resolve_connection_test_output_cap,
                resolve_connection_test_reasoning_effort,
            )
            from rehkc_api_provider_panel import confirm_api_connection_test,connection_test_unit_price
            lines=[]
            for lbl,prof in api_profiles:
                cap=resolve_connection_test_output_cap(prof['output_tokens'])
                eff=resolve_connection_test_reasoning_effort(
                    prof.get('reasoning_mode'),
                    prof.get('reasoning_allowed_efforts'),
                )
                eff_bit=f', effort={eff}' if eff is not None else ''
                lines.append(
                    f"[{lbl}] {prof['model']} ({prof['base']})\n"
                    f"max_calls=1 · istenen en çok {cap} token çıktı{eff_bit}\n"
                    f"{connection_test_unit_price(prof['pricing'])}."
                )
            confirm_text=(
                'Model başına tek sentetik hazır-durum isteği.\n\n'
                + '\n\n'.join(lines)
                + '\n\nÜcret doğabilir. Kullanım ve fatura belirsizdir. Sunucunun tavana uyması garanti edilmez.'
                + '\n\nBağlantı testi gönderilsin mi?'
            )
            generation=self._activity_generation
            confirmed=confirm_api_connection_test(self._dialog_parent(self.test_models_button),confirm_text)
            if generation!=self._activity_generation:return
            if not confirmed:
                self._update_notice('Bağlantı testi iptal edildi (0 harici istek gönderildi).')
                return
            if self._closed or self.locked or _worker_running(self.worker):return
            if not self.goal_grant.isChecked() or not self.scope_grant.isChecked():
                self._update_notice('Bulut veri aktarım izinleri değişti. Bağlantı testi gönderilmedi.')
                return
        self._update_notice('Seçili birincil modeller ve yedek sırası canlı bağlantı/hazırlık testinden geçiriliyor…')
        self.worker=ConnectionTestWorker(profiles,transfer,allow_ollama_load=self.allow_ollama_load.isChecked())
        self._track_worker(self.worker)
        self.worker.result.connect(self._connection_test_result);self.worker.start()

    def _connection_test_result(self,outcomes):
        if not self._accept_worker_result(self.sender()):return
        self.last_connection_tests=list(outcomes)
        lines=[]
        for o in outcomes:
            status='DOĞRULANDI' if o.get('ok') else 'BAŞARISIZ'
            extra=(' ('+str(o.get('elapsed'))+'s)' if o.get('ok') else ' — '+str(o.get('reason','')))
            prefix=f"[{o['slot']}] " if o.get('slot') else ''
            lines.append(f"{prefix}{o.get('provider')}/{o.get('model')}: {status}{extra}")
        self._update_fallback_policy_notice()
        self._update_notice('Bağlantı testi: '+' | '.join(lines))

    def _catalogue_result(self,entries,message):
        self.set_catalog(entries);self._update_notice(message)

    def refresh_antigravity(self):
        if self._closed or self.locked or _worker_running(self.worker):return
        from rea_antigravity_adapter import is_login_terminal_session_active
        if _worker_running(self._antigravity_login_worker) or is_login_terminal_session_active():
            self._update_notice('Resmi agy login terminali açıkken katalog yenilemesi yapılamaz; önce terminali kapatın (fail-closed).')
            return
        seq=self._bump_antigravity_seq()
        w=AntigravityCatalogueWorker(expected_account=self.selected_antigravity_account())
        self.worker=w
        self._track_worker(w)
        w.result.connect(lambda entries,message,state=None,s=seq:self._antigravity_result(entries,message,state,seq=s))
        w.start()

    def _antigravity_result(self,entries,message,state=None,*,seq=None):
        if self._closed or self.locked:return
        if seq is not None and seq!=self._antigravity_state_seq:return
        if isinstance(state,dict):
            self._antigravity_state=copy.deepcopy(state)
        self._update_antigravity_session_label()
        if entries:
            self.catalog={key:e for key,e in self.catalog.items() if e['profile']['provider']!='antigravity'}
        self._catalogue_result(entries,message)

    def choose_proof(self):
        if self.locked:return
        path,_=QFileDialog.getOpenFileName(self._dialog_parent(self.proof_button),'Başarılı OAuth inference içeren SQLite kaydı','','SQLite (*.sqlite)')
        if not path:return
        try:
            entries=cloud_proof(path,self.auth_directory);self.set_catalog(entries)
            self._update_notice('Kayıt ve seçili hesap salt okunur doğrulandı; bulut isteği gönderilmedi.')
        except Exception as exc:self._update_notice('OAuth kaydı kullanılabilir değil: '+str(exc)[:300])

    def choose_auth_directory(self):
        if self.locked:return
        path=QFileDialog.getExistingDirectory(self._dialog_parent(self.auth_button),'Mevcut AnkaRe OAuth profil dizini',str(self.auth_directory))
        if path:
            self.auth_directory=Path(path)
            self._update_notice('OAuth profil dizini seçildi. Token okunarak ekrana yazılmaz, yenilenmez veya kopyalanmaz. Başarılı inference kaydıyla doğrulayın.')

    def apply_default(self,include_manual=True):
        if self.locked:return None
        provider,base,model=self.primary()
        match=next((k for k,e in self.catalog.items() if e['profile']['provider']==provider and e['profile']['base']==base and e['profile']['model']==model),None)
        for role,row in self.rows.items():
            if row['pin'].isChecked():continue
            if not include_manual and row['mode'].currentData()=='manual':continue
            if match is not None:
                row['mode'].setCurrentIndex(0);row['provider'].setCurrentIndex(row['provider'].findData(provider));self._models(role,match)
            elif row['mode'].currentData()=='default' and row['model'].currentData() in self.catalog:
                row['model'].setCurrentIndex(-1)
        if match is not None:
            self._update_notice('')
        elif model:
            self._update_notice(
                f'Varsayılan kural uygulanamadı: formdaki yerel model ({model}) yüklü katalogda yok; '
                'otomatik değiştirilmedi. Yüklü bir model seçin veya manuel rol ataması yapın.'
            )
        else:
            self._update_notice('Varsayılan kural uygulanamadı: formdaki yerel model yüklü katalogda yok. Manuel seçim veya katalog yenileme gerekli.')
        return match

    def set_lab_context(self,selection,ida=None,lab_tools=None,x64dbg_gui=None,hypervisor=None,guest_os=None):
        self._lab_context=dict(selection=selection,ida=ida,lab_tools=lab_tools,x64dbg_gui=x64dbg_gui,hypervisor=hypervisor,guest_os=guest_os) if selection is not None else None
        self._update_lab_capability_notice()
        self.readinessChanged.emit()

    def _update_lab_capability_notice(self):
        if not hasattr(self,'lab_capability_notice'):return
        granted=[role for role,row in self.rows.items() if row['authority'].isChecked()]
        ctx=getattr(self,'_lab_context',None)
        if ctx is None:
            mode='LAB geniş seçili roller: '+', '.join(granted)+' (BAŞLATMA ENGELLİ: önce uzak LAB seçin)' if granted else 'LAB geniş KAPALI (varsayılan güvenli mod)'
            self.lab_capability_notice.setText('Yürütme ortamı: Yerel Kubuntu · '+mode)
            return
        binding=(ctx.get('selection') or {}).get('binding') or {}
        worker=binding.get('worker') or {}
        machine=str(worker.get('machine_id','?'))[:12]
        hv=ctx.get('hypervisor') if isinstance(ctx.get('hypervisor'),dict) else None
        hv_desc=(f" · Proxmox {hv.get('node','?')}/{hv.get('vmid','?')}" if hv and hv.get('provider')=='proxmox' else '')
        gos=ctx.get('guest_os') if isinstance(ctx.get('guest_os'),dict) else None
        if gos is not None and gos.get('trusted'):
            from rea_lab_os_context import format_guest_os_summary
            os_desc=format_guest_os_summary(gos)
        else:
            os_desc=f"{worker.get('os','?')}/{worker.get('architecture','?')}"
        os_family = (gos or {}).get('family', 'windows' if str(worker.get('os', '')).lower().startswith('win') else 'unknown')
        os_src = (gos or {}).get('source', 'authenticated_worker')
        lines=[f"Seçili LAB: {binding.get('lab_id','?')} · Makine: {machine}… · {os_desc} · Kaynak: {os_src}{hv_desc}"]
        if os_family == 'linux':
            lines.append(
                'Linux LAB yürütme sınırı: sınırlı POSIX statik analiz adaptörleri (file/readelf/objdump/strings/rabin2/yara · '
                'hedef ikili çalıştırılmaz; Windows PowerShell/x64dbg kapalı; canlı gdb/lldb ayrı yetki kapılı).'
            )
        elif granted:
            lines.append('LAB geniş AÇIK ('+', '.join(granted)+'): PowerShell/CMD terminal, dosya sistemi (list/stat/read/hash/write/copy/move/remove), RE araç keşif/çalıştırma'
                         +(' + IDA MCP' if ctx.get('ida') else '')+' — Kubuntu izole; Windows terminal OS sandbox değildir; orijinal PE/IDB lab_fs_* korumalı.')
        else:
            lines.append('LAB geniş KAPALI: yalnız salt-okunur / varsayılan kayıtlı analiz sınırları'
                         +(' (IDA MCP bağlı)' if ctx.get('ida') else '')+'.')
        lt=ctx.get('lab_tools')
        if isinstance(lt,dict) and lt.get('supported'):
            avail=', '.join(lt.get('available') or ()) or 'yok'
            unavail=', '.join(lt.get('unavailable') or ()) or 'yok'
            lines.append(f'Doğrulanmış LAB araçları — Kullanılabilir: {avail} | Eksik: {unavail}')
        xg=ctx.get('x64dbg_gui')
        if os_family == 'windows' and isinstance(xg,dict) and xg.get('supported'):
            sess=xg.get('session') or {}
            gui_meta=xg.get('x64dbg_gui') or {}
            owned=[s for s in (xg.get('owned_sessions') or ()) if s.get('alive')]
            active_str=', '.join(f"PID={s.get('debugger_pid')} hedef={str(s.get('fixture_sha256',''))[:10]}" for s in owned) or 'yok'
            status='HAZIR' if xg.get('gui_ready') else ('KİLİTLİ/ENGELLİ: '+', '.join(xg.get('blocked_reasons') or ('hazır değil',)))
            gate='oturum işlemleri yalnız LAB geniş AÇIK roller için etkin' if (xg.get('gui_ready') and granted) else 'oturum işlemleri kapalı (LAB geniş AÇIK + Session 1 hazır gerekli)'
            dbg_path_bit=(f" · Seçili: {gui_meta.get('path')} [{str(gui_meta.get('sha256',''))[:12]}…]" if gui_meta.get('path') else '')
            lines.append(
                f"İnteraktif x64dbg GUI: {status} · Session {sess.get('active_console_session_id','?')} · SID {sess.get('user_sid','?')}{dbg_path_bit} "
                f"· Aktif debugger: {active_str} · Yetki: {gate} · (keşif: salt-okunur; headless öncelikli)"
            )
        self.lab_capability_notice.setText('\n'.join(lines))

    def _update_notice(self,message=None):
        # Status messages never cache a snapshot of mutable role selections.
        if message is not None:self._notice_status=message
        status=getattr(self,'_notice_status','')
        self.notice.setText((status+'\n' if status else '')+self.explanation())
        self._update_lab_capability_notice()
        self._update_validation_notice()
        self._update_fallback_policy_notice()
        self.readinessChanged.emit()

    def explanation(self):
        lines=[]
        for role,row in self.rows.items():
            mode='manuel seçim' if row['mode'].currentData()=='manual' else 'kural: formdaki mevcut yerel model'
            selected=row['model'].currentText() or 'Model seçilmedi'
            lines.append(role+': '+mode+' → '+row['provider'].currentText()+' / '+selected+
                         (' [sabit]' if row['pin'].isChecked() else '')+
                         (' [LAB geniş]' if row['authority'].isChecked() else ''))
        bench=[f'{i}. {c.currentText()}' for i,c in enumerate(getattr(self,'fallback_slots',()),start=1) if c.currentData() is not None]
        if bench and getattr(self,'auto_fallback',None) and self.auto_fallback.isChecked():
            lines.append('Yedek sırası: '+' → '.join(bench))
        pr_lines=[]
        for r in ACTIVE_FALLBACK_ROLES:
            keys=[k for k in self.role_fallback_preferences.get(r,()) if k in self.catalog]
            if keys:
                names=' → '.join(f"{self.catalog[k]['profile']['provider']}/{self.catalog[k]['profile']['model']}" for k in keys)
                pr_lines.append(f'{r}: {names}')
        if pr_lines:
            state_lbl='AÇIK (denetimli)' if (getattr(self,'auto_fallback',None) and self.auto_fallback.isChecked()) else 'KAPALI (yalnız tercih)'
            lines.append(f'Rol bazlı yedekler [{state_lbl}]: ' + ' | '.join(pr_lines))
        return '\n'.join(lines)

    def _verify_api_provider_profile_live(self,profile,*,chosen_effort=None):
        """Apply optional declared reasoning_effort and re-verify api_provider pin against live registry."""
        prof=copy.deepcopy(profile)
        if chosen_effort is not None:
            allowed=tuple(prof.get('reasoning_allowed_efforts') or ())
            if prof.get('reasoning_mode')!='openai_reasoning_effort' or chosen_effort not in allowed:
                raise ValueError(f"Seçili API modeli için desteklenmeyen reasoning_effort ({chosen_effort!r})")
            prof['reasoning_effort']=chosen_effort
            prof.pop('capability_snapshot',None)
            prof.pop('capability_sha256',None)
            prof.pop('transport',None)
        if self.policy_schema==SCHEMA:
            prof=enrich_profile(prof)
        if not self.locked:
            from rea_api_provider_runtime import pin_from_api_provider_profile, verify_pinned_api_provider_continuation
            pin=pin_from_api_provider_profile(prof)
            reg_dir=prof.get('registry_dir')
            reg=self._resolve_api_provider_registry()
            if reg_dir and str(reg.directory.resolve())!=str(Path(reg_dir).resolve()):
                from rea_api_provider_registry import ApiProviderRegistry
                reg=ApiProviderRegistry(directory=Path(reg_dir))
            verify_pinned_api_provider_continuation(pin,reg)
        return prof

    def document(self,target):
        roles={};profiles={}
        for role,row in self.rows.items():
            key=row['model'].currentData()
            is_optional=role in OPTIONAL_LEGACY_ROLES
            if key not in self.catalog:
                if is_optional:
                    # Inactive legacy roles (semantic, critic-final) are optional in static flow:
                    # omit when unassigned/unusable rather than blocking the 4 active static roles.
                    continue
                if isinstance(key,str) and key.startswith('api_blocked:'):
                    raise ValueError(f"{role}: seçili dinamik API modeli devre dışı/eksik ({row['model'].currentText()})")
                raise ValueError(role+': kullanılabilir model seçilmedi')
            profile=copy.deepcopy(self.catalog[key]['profile'])
            if row['mode'].currentData()=='default' and not row['pin'].isChecked():
                if (profile['provider'],profile['base'],profile['model'])!=self.primary():
                    if is_optional:
                        continue
                    raise ValueError('Varsayılan kuralı uygulayın veya manuel seçim yapın')
            chosen_ctx=row['context_opt'].currentData() if 'context_opt' in row else None
            chosen_eff=row['thinking'].currentData() if 'thinking' in row and row['thinking'].isEnabled() else None
            if profile.get('provider')=='antigravity':
                profile=self.bind_antigravity_profile(profile)
                key=fingerprint(profile)
            elif profile.get('provider')=='api_provider':
                profile=self._verify_api_provider_profile_live(profile,chosen_effort=chosen_eff)
                key=fingerprint(profile)
            elif (profile.get('provider')=='ollama' and row['mode'].currentData()=='manual'
                    and isinstance(chosen_ctx,int) and chosen_ctx!=profile.get('context')):
                profile.pop('capability_snapshot',None)
                profile.pop('capability_sha256',None)
                profile.pop('transport',None)
                profile['context']=chosen_ctx
                if self.policy_schema==SCHEMA:profile=enrich_profile(profile)
                key=fingerprint(profile)
            elif self.policy_schema==SCHEMA:
                profile=enrich_profile(profile)
            profiles[key]=profile
            roles[role]=dict(profile=key,mode=row['mode'].currentData(),locked=row['pin'].isChecked(),reasoning=copy.deepcopy(LEGACY) if self.policy_schema==SCHEMA else None,calls=row['calls'].value(),
                full_intervention=row['authority'].isChecked(),rule='manual-pinned' if row['mode'].currentData()=='manual' else 'current-local-form-model')
        grant=copy.deepcopy(AUTHORITY)
        grant['full_intervention']=any(v['full_intervention'] for v in roles.values())
        doc=dict(schema=self.policy_schema,target_sha256=target,roles=roles,profiles=profiles,authority=grant,
            transfer=dict(allow_goal=self.goal_grant.isChecked(),allow_task_scope=self.scope_grant.isChecked(),allow_excerpts=self.excerpt_grant.isChecked()))
        bench_ids=[]
        per_role_doc={}
        for role in ACTIVE_FALLBACK_ROLES:
            r_keys=[k for k in self.role_fallback_preferences.get(role,()) if k is not None]
            if not r_keys:continue
            r_out=[]
            for idx_r,fb_key in enumerate(r_keys,start=1):
                if fb_key not in self.catalog:raise ValueError(f'{role} {idx_r}. yedek için geçerli bir model seçin')
                fb_prof=copy.deepcopy(self.catalog[fb_key]['profile'])
                if fb_prof.get('provider')=='antigravity':
                    fb_prof=self.bind_antigravity_profile(fb_prof)
                    eff_fb_key=fingerprint(fb_prof)
                elif fb_prof.get('provider')=='api_provider':
                    fb_prof=self._verify_api_provider_profile_live(fb_prof)
                    eff_fb_key=fingerprint(fb_prof)
                else:
                    if self.policy_schema==SCHEMA:fb_prof=enrich_profile(fb_prof)
                    eff_fb_key=fb_key
                if eff_fb_key in r_out:raise ValueError(f'{role}: aynı model birden fazla yedek sırasında seçilemez')
                profiles[eff_fb_key]=fb_prof
                r_out.append(eff_fb_key)
            per_role_doc[role]=r_out
        if self.auto_fallback.isChecked():
            for idx,combo in enumerate(self.fallback_slots,start=1):
                fb_key=combo.currentData()
                if fb_key is None:continue
                if fb_key not in self.catalog:raise ValueError(f'{idx}. yedek için geçerli bir model seçin')
                fb_prof=copy.deepcopy(self.catalog[fb_key]['profile'])
                if fb_prof.get('provider')=='antigravity':
                    fb_prof=self.bind_antigravity_profile(fb_prof)
                    eff_fb_key=fingerprint(fb_prof)
                elif fb_prof.get('provider')=='api_provider':
                    fb_prof=self._verify_api_provider_profile_live(fb_prof)
                    eff_fb_key=fingerprint(fb_prof)
                else:
                    if self.policy_schema==SCHEMA:fb_prof=enrich_profile(fb_prof)
                    eff_fb_key=fb_key
                if eff_fb_key in bench_ids:raise ValueError('Yedek listesinde aynı model birden fazla kez seçilemez')
                profiles[eff_fb_key]=fb_prof
                bench_ids.append(eff_fb_key)
            if not bench_ids and not per_role_doc:
                raise ValueError('Sıralı yedek etkinse en az bir ortak veya rol bazlı yedek model seçin')
            fb_doc=dict(auto_fallback=True,profiles=bench_ids)
            if per_role_doc:fb_doc['per_role']=per_role_doc
            if self.allow_ollama_load.isChecked():fb_doc['allow_ollama_load']=True
            doc['fallback']=fb_doc
        elif per_role_doc or self.allow_ollama_load.isChecked():
            fb_doc=dict(auto_fallback=False,profiles=[])
            if per_role_doc:fb_doc['per_role']=per_role_doc
            if self.allow_ollama_load.isChecked():fb_doc['allow_ollama_load']=True
            doc['fallback']=fb_doc
        return validate_policy(doc)

    def set_document(self,document):
        if document is None:
            self.policy_schema=SCHEMA
            self.enabled_box.setChecked(False)
            self.auto_fallback.setChecked(False)
            self.allow_ollama_load.setChecked(False)
            self.role_fallback_preferences={r:[] for r in ACTIVE_FALLBACK_ROLES}
            for combo in self.fallback_slots:
                combo.blockSignals(True);combo.setCurrentIndex(0);combo.blockSignals(False)
            for w in (self.goal_grant,self.scope_grant,self.excerpt_grant):w.setChecked(False)
            for row in self.rows.values():row['authority'].setChecked(False)
            self._update_fallback_policy_notice()
            self._refresh_role_capabilities()
            return
        p=validate_policy(document);self.locked=False;self.policy_schema=p['schema']
        self._antigravity_legacy_notice=''
        legacy_ag=inspect_legacy_antigravity_profiles(p)
        if legacy_ag:
            # Never silently assign an account to legacy v1..v4 profiles; surface explicit migration notice!
            self._antigravity_legacy_notice=legacy_ag[0]['message']
        else:
            ag_exp=next(
                (v.get('expected_account') for v in p['profiles'].values()
                 if v.get('provider')=='antigravity' and isinstance(v.get('expected_account'),dict)),
                None,
            )
            if ag_exp is not None:
                found_acct=self.antigravity_account_store.find_by_sha256(ag_exp['account_sha256'])
                if found_acct is not None:
                    idx_a=self.antigravity_account_combo.findData(found_acct['id'])
                    if idx_a>=0:
                        self.antigravity_account_combo.blockSignals(True)
                        self.antigravity_account_combo.setCurrentIndex(idx_a)
                        self.antigravity_account_combo.blockSignals(False)
                else:
                    self._antigravity_legacy_notice=(
                        f"Kayıtlı görevdeki sabitlenen Antigravity hesabı ({format_account_display(ag_exp)}) "
                        'bu makinenin hesap listesinde kayıtlı değil; sessizce değiştirilmedi.'
                    )
        self._update_antigravity_session_label()
        cloud=next((v for v in p['profiles'].values() if v['provider']=='chatgpt'),None)
        if cloud:self.auth_directory=Path(cloud['auth_directory'])
        self.set_catalog([dict(id=k,label=v['model']+' — kaydedilmiş atama',profile=v) for k,v in p['profiles'].items()])
        for role in ROLES:
            row=self.rows[role]
            if role not in p['roles']:
                # Optional legacy role omitted in a 4-role static policy: keep cleanly unassigned.
                row['pin'].setChecked(False)
                row['mode'].setCurrentIndex(max(0,row['mode'].findData('default')))
                idx_lm=row['provider'].findData('lmstudio')
                if idx_lm>=0:row['provider'].setCurrentIndex(idx_lm)
                row['model'].blockSignals(True)
                row['model'].clear()
                row['model'].addItem('Opsiyonel (atanmadı)',None)
                row['model'].setCurrentIndex(0)
                row['model'].blockSignals(False)
                row['calls'].setValue(2)
                row['authority'].setChecked(False)
                continue
            value=p['roles'][role]
            row['pin'].setChecked(value['locked']);row['mode'].setCurrentIndex(row['mode'].findData(value['mode']))
            prof_v=p['profiles'][value['profile']]
            row['provider'].setCurrentIndex(row['provider'].findData(prof_v['provider']));self._models(role,value['profile']);row['calls'].setValue(value['calls']);row['authority'].setChecked(value['full_intervention'])
            if prof_v.get('provider')=='api_provider' and prof_v.get('reasoning_effort') is not None:
                idx_eff=row['thinking'].findData(prof_v.get('reasoning_effort'))
                if idx_eff>=0:
                    row['thinking'].blockSignals(True)
                    row['thinking'].setCurrentIndex(idx_eff)
                    row['thinking'].blockSignals(False)
        fb=p.get('fallback') or {}
        fb_ids=list(fb['profiles']) if isinstance(fb.get('profiles'),list) else ([fb['profile']] if fb.get('profile') else [])
        raw_pr=fb.get('per_role') if isinstance(fb.get('per_role'),dict) else {}
        self.role_fallback_preferences={r:list(raw_pr.get(r) or ()) for r in ACTIVE_FALLBACK_ROLES}
        self.auto_fallback.blockSignals(True)
        self.auto_fallback.setChecked(bool(fb.get('auto_fallback')))
        self.auto_fallback.blockSignals(False)
        self.allow_ollama_load.setChecked(bool(fb.get('allow_ollama_load',False)))
        for idx,combo in enumerate(self.fallback_slots):
            combo.blockSignals(True)
            target_id=fb_ids[idx] if idx<len(fb_ids) else None
            found=combo.findData(target_id) if target_id is not None else 0
            combo.setCurrentIndex(found if found>=0 else 0)
            combo.blockSignals(False)
        for widget,key in ((self.goal_grant,'allow_goal'),(self.scope_grant,'allow_task_scope'),(self.excerpt_grant,'allow_excerpts')):widget.setChecked(p['transfer'][key])
        self._update_fallback_policy_notice()
        self._refresh_role_capabilities()
        self.enabled_box.setChecked(True);self._update_notice('')

    def reset_defaults(self):
        self.invalidate_lmstudio_refresh()
        self._bump_antigravity_seq()
        self._antigravity_state=None
        self._antigravity_legacy_notice=''
        self.reload_antigravity_accounts()
        self.locked=False
        self.policy_schema=SCHEMA
        self.catalog={}
        self._api_inadmissible_entries={}
        self._api_last_selected_meta={}
        self._api_registry_error=''
        self.last_connection_tests=[]
        self.role_fallback_preferences={r:[] for r in ('planner','analyst','analyst-review','critic')}
        self.enabled_box.setChecked(False)
        self.auto_fallback.blockSignals(True);self.auto_fallback.setChecked(False);self.auto_fallback.blockSignals(False)
        self.allow_ollama_load.setChecked(False)
        for combo in self.fallback_slots:
            combo.blockSignals(True);combo.clear();combo.addItem('— Seçilmedi —',None);combo.setCurrentIndex(0);combo.blockSignals(False)
        for w in (self.goal_grant,self.scope_grant,self.excerpt_grant):w.setChecked(False)
        for role,row in self.rows.items():
            row['pin'].blockSignals(True);row['pin'].setChecked(False);row['pin'].blockSignals(False)
            row['authority'].blockSignals(True);row['authority'].setChecked(False);row['authority'].blockSignals(False)
            row['calls'].blockSignals(True);row['calls'].setValue(4 if role=='critic' else 2);row['calls'].blockSignals(False)
            row['mode'].blockSignals(True);row['mode'].setCurrentIndex(0);row['mode'].blockSignals(False)
            row['provider'].blockSignals(True);row['provider'].clear();row['provider'].addItem('LM Studio','lmstudio');row['provider'].setCurrentIndex(0);row['provider'].blockSignals(False)
            row['model'].blockSignals(True);row['model'].clear();row['model'].blockSignals(False)
            self._manual(role)
        self._update_fallback_policy_notice()
        self._refresh_role_capabilities()
        self._update_notice('Otomatik seçenek: formdaki mevcut yerel modeli kullanır. Başarı/performans seçicisi değildir.')

    def set_locked(self,locked):
        self.locked=locked
        if locked:
            if isinstance(self.worker,ConnectionTestWorker):
                self.worker.request_cancel()
            self.invalidate_lmstudio_refresh()
            self._bump_antigravity_seq()
        self.test_models_button.setEnabled(not locked and not self._closed)
        for w in (self.enabled_box,self.refresh_button,self.ollama_button,self.chatgpt_button,self.gemini_button,self.default_button,self.proof_button,self.antigravity_button,self.antigravity_account_combo,self.antigravity_manage_accounts_button,self.antigravity_verify_account_button,self.antigravity_login_button,self.auth_button,self.role_fallback_button,self.auto_fallback,self.allow_ollama_load,self.goal_grant,self.scope_grant,self.excerpt_grant):w.setEnabled(not locked)
        for combo in self.fallback_slots:combo.setEnabled(not locked)
        for role,row in self.rows.items():
            for key in ('mode','calls','pin'):row[key].setEnabled(not locked)
            row['authority'].setEnabled(not locked and role not in ('semantic','critic-final'))
            if 'context_opt' in row:
                row['context_opt'].setEnabled(not locked and row['mode'].currentData()=='manual' and row['provider'].currentData()=='ollama')
            self._manual(role)
