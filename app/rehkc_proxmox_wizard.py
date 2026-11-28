"""First-class Proxmox VE LAB connection wizard for AnkaRe Development GUI.

Responsibilities:
- Collect Proxmox VE HTTPS endpoint, API Token ID, masked Token Secret (transient in-memory
  only; NEVER persisted or logged), and strict TLS trust mode (System CA or explicitly
  verified SHA-256 certificate pin).
- Perform non-blocking async read-only Proxmox inventory discovery and transparent TLS
  certificate inspection (zero token sent during certificate inspection).
- Let the operator explicitly choose a QEMU VM (never auto-selecting VM116 or mutating any VM).
- Explicitly bind the selected Proxmox VM to an authenticated AnkaRe Windows Worker
  enrollment JSON (verified via rea_lab_selection.py), or honestly mark 'Worker not enrolled'
  with manual setup guidance.
- Display on-LAB discovered tools under the 'reuse installed tools first' policy.
- Persist ONLY secret-free association metadata (0o600) in DEV private config.
"""
import json
from pathlib import Path
import sys

from PyQt5.QtCore import QProcess, QThread, QTimer, Qt, pyqtSignal
from PyQt5.QtWidgets import (
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QRadioButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from rea_lab_associations import (
    HypervisorAssociationStore,
    build_association_record,
    evaluate_lab_tool_reuse,
    reconcile_vm_observation,
    verify_worker_matches_association,
)
from rea_lab_os_context import format_guest_os_summary
from rea_lab_hypervisor import (
    HypervisorError,
    ProxmoxCredentials,
    ProxmoxLabProvider,
    TlsTrustConfig,
    fetch_peer_certificate_info,
    normalize_proxmox_endpoint,
    normalize_sha256_fingerprint,
    redact_secrets,
)
from rea_lab_selection import ProfileCatalog, enrollment

_active_threads = set()


class _CertInspectWorker(QThread):
    completed = pyqtSignal(int, bool, object, str)

    def __init__(self, seq, endpoint, timeout=6.0):
        super().__init__()
        self.seq = seq
        self.endpoint = endpoint
        self.timeout = timeout

    def run(self):
        try:
            info = fetch_peer_certificate_info(self.endpoint, timeout=self.timeout)
            self.completed.emit(self.seq, True, info, '')
        except Exception as exc:
            self.completed.emit(self.seq, False, None, redact_secrets(str(exc)))


class _ProxmoxInventoryWorker(QThread):
    completed = pyqtSignal(int, bool, object, str)

    def __init__(self, seq, endpoint, credentials, tls_config, timeout=8.0):
        super().__init__()
        self.seq = seq
        self.endpoint = endpoint
        self.credentials = credentials
        self.tls_config = tls_config
        self.timeout = timeout

    def run(self):
        secrets = self.credentials.secret_values()
        try:
            provider = ProxmoxLabProvider(
                self.endpoint,
                self.credentials,
                tls=self.tls_config,
                timeout=self.timeout,
            )
            inventory = provider.list_vms()
            self.completed.emit(self.seq, True, inventory, '')
        except Exception as exc:
            self.completed.emit(self.seq, False, None, redact_secrets(str(exc), secrets))
        finally:
            self.credentials = None


class ProxmoxWizardDialog(QDialog):
    """Non-blocking Proxmox VE read-only LAB connection and Worker binding wizard."""

    def __init__(
        self,
        parent=None,
        *,
        catalog=None,
        associations=None,
        existing_association=None,
    ):
        super().__init__(parent)
        self.setWindowTitle('Proxmox VE LAB Bağlantı Sihirbazı (Salt-Okunur Envanter)')
        self.resize(840, 760)
        self.catalog = ProfileCatalog() if catalog is None else catalog
        if associations is not None:
            self.associations = associations
        else:
            self.associations = HypervisorAssociationStore(self.catalog.directory.parent / 'lab-associations')
        self.existing_association = existing_association
        self.saved_association = None
        self.deleted_association_id = None
        self.last_inventory = None
        self.last_reconciliation = None
        self.selected_vm = None
        self.verified_worker_reply = None
        self.verified_worker_entry = None
        self.verified_tool_policy = None
        self.last_cert_info = None
        self._closed = False
        self._cert_seq = 0
        self._conn_seq = 0
        self._worker_probe_seq = 0
        self._worker_timed_out = False
        self._inflight_thread = None

        self.worker_probe = QProcess(self)
        self.worker_probe.finished.connect(self._worker_probe_finished)
        self.worker_probe.errorOccurred.connect(self._worker_probe_error)
        self.worker_timer = QTimer(self)
        self.worker_timer.setSingleShot(True)
        self.worker_timer.timeout.connect(self._worker_probe_timeout)

        outer = QVBoxLayout(self)
        intro = QLabel(
            'Proxmox VE yalnızca sanal makinelerin nerede çalıştığını salt-okunur (GET / VM.Audit) olarak listeler. '
            'Analiz işlemleri yalnızca ayrı kimliği doğrulanmış AnkaRe Windows Worker üzerinden yürütülür. '
            'VM başlatma, durdurma, snapshot, silme veya Proxmox host kabuğu bu sihirbazda KAPALIDIR.'
        )
        intro.setWordWrap(True)
        intro.setTextFormat(Qt.PlainText)
        outer.addWidget(intro)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        body = QWidget()
        layout = QVBoxLayout(body)
        scroll.setWidget(body)
        outer.addWidget(scroll, 1)

        # --- Section 1: Proxmox Connection ---
        conn_group = QGroupBox('1. Proxmox VE Bağlantısı (Yalnızca Salt-Okunur HTTPS API)')
        conn_form = QFormLayout(conn_group)
        self.conn_form = conn_form

        self.provider_combo = QComboBox()
        self.provider_combo.addItem('Proxmox VE (HTTPS API · salt-okunur)', 'proxmox')
        conn_form.addRow('Sağlayıcı', self.provider_combo)

        self.nickname_edit = QLineEdit()
        self.nickname_edit.setMaxLength(100)
        self.nickname_edit.setPlaceholderText('İsteğe bağlı görünen ad (ör. Ev LAB Proxmox)')
        conn_form.addRow('LAB / Proxmox adı', self.nickname_edit)

        self.endpoint_edit = QLineEdit()
        self.endpoint_edit.setPlaceholderText('https://sunucu-veya-ip:8006 (varsayılan port 8006)')
        conn_form.addRow('HTTPS adresi', self.endpoint_edit)

        self.token_id_edit = QLineEdit()
        self.token_id_edit.setPlaceholderText('kullanici@pve!saltokunur')
        conn_form.addRow('API Token ID', self.token_id_edit)

        self.token_secret_edit = QLineEdit()
        self.token_secret_edit.setEchoMode(QLineEdit.Password)
        self.token_secret_edit.setPlaceholderText('Gizli token anahtarı (yalnızca bellekte tutulur, kaydedilmez)')
        conn_form.addRow('API Token Gizli Anahtarı', self.token_secret_edit)

        self.secret_notice = QLabel(
            'Güvenlik: Token gizli anahtarı düz metin olarak yapılandırmaya, run.json’a, SQLite’a veya günlüklere '
            'ASLA yazılmaz. Kalıcı anahtarlık kurulu olmadığından sonraki oturumda Proxmox yenilemek için yeniden girilir.'
        )
        self.secret_notice.setWordWrap(True)
        self.secret_notice.setTextFormat(Qt.PlainText)
        conn_form.addRow('', self.secret_notice)

        self.tls_mode_combo = QComboBox()
        self.tls_mode_combo.addItem('Sistem CA güveni (varsayılan — geçerli HTTPS sertifikası)', 'system_ca')
        self.tls_mode_combo.addItem('Doğrulanmış SHA-256 sertifika parmak izi (pin)', 'pinned_sha256')
        conn_form.addRow('TLS doğrulama', self.tls_mode_combo)

        ca_row = QHBoxLayout()
        self.ca_file_edit = QLineEdit()
        self.ca_file_edit.setPlaceholderText('İsteğe bağlı özel CA PEM dosyası (boş: sistem güven deposu)')
        self.ca_browse_button = QPushButton('CA PEM seç…')
        ca_row.addWidget(self.ca_file_edit, 1)
        ca_row.addWidget(self.ca_browse_button)
        self.ca_row_widget = QWidget()
        self.ca_row_widget.setLayout(ca_row)
        conn_form.addRow('Özel CA dosyası', self.ca_row_widget)

        fp_row = QHBoxLayout()
        self.fingerprint_edit = QLineEdit()
        self.fingerprint_edit.setPlaceholderText('AA:BB:CC:... (64 hex karakter SHA-256 parmak izi)')
        self.inspect_cert_button = QPushButton('Sertifikayı incele (token gönderilmez)')
        fp_row.addWidget(self.fingerprint_edit, 1)
        fp_row.addWidget(self.inspect_cert_button)
        self.fp_row_widget = QWidget()
        self.fp_row_widget.setLayout(fp_row)
        conn_form.addRow('Sertifika SHA-256 pini', self.fp_row_widget)

        self.cert_info_label = QLabel('')
        self.cert_info_label.setWordWrap(True)
        self.cert_info_label.setTextFormat(Qt.PlainText)
        conn_form.addRow('', self.cert_info_label)

        conn_actions = QHBoxLayout()
        self.connect_button = QPushButton('Proxmox bağlantısını test et ve VM’leri listele')
        conn_actions.addWidget(self.connect_button)
        conn_actions.addStretch(1)
        conn_form.addRow('', conn_actions)

        self.proxmox_status_label = QLabel(
            'Proxmox API: DOĞRULANMADI (salt-okunur VM.Audit token henüz girilmedi / sınanmadı).'
        )
        self.proxmox_status_label.setWordWrap(True)
        self.proxmox_status_label.setTextFormat(Qt.PlainText)
        conn_form.addRow('Proxmox durumu', self.proxmox_status_label)

        layout.addWidget(conn_group)

        # --- Section 2: VM Selection ---
        vm_group = QGroupBox('2. QEMU VM Seçimi (Açık Seçim · Otomatik VM Seçimi Yapılmaz)')
        vm_layout = QVBoxLayout(vm_group)

        self.vm_notice_label = QLabel(
            'Önce Proxmox bağlantısını sınayın ve hedef QEMU VM satırını açıkça seçin.'
        )
        self.vm_notice_label.setWordWrap(True)
        self.vm_notice_label.setTextFormat(Qt.PlainText)
        vm_layout.addWidget(self.vm_notice_label)

        self.vm_table = QTableWidget(0, 5)
        self.vm_table.setHorizontalHeaderLabels(['Node', 'VMID', 'VM Adı', 'Tür', 'Durum'])
        self.vm_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.vm_table.setSelectionMode(QTableWidget.SingleSelection)
        self.vm_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.vm_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.vm_table.setMinimumHeight(140)
        vm_layout.addWidget(self.vm_table)

        self.selected_vm_label = QLabel('Seçili VM: (henüz seçilmedi)')
        self.selected_vm_label.setWordWrap(True)
        self.selected_vm_label.setTextFormat(Qt.PlainText)
        vm_layout.addWidget(self.selected_vm_label)

        layout.addWidget(vm_group)

        # --- Section 3: Worker Binding ---
        worker_group = QGroupBox('3. AnkaRe LAB Worker Eşlemesi (Ayrı Kimlik Doğrulama, Önce OS ve Araç Keşfi)')
        worker_layout = QVBoxLayout(worker_group)

        self.worker_mode_enrolled = QRadioButton('Kimliği doğrulanmış Worker bağla (rehberli sihirbaz veya mevcut enrollment)')
        self.worker_mode_unenrolled = QRadioButton('Bu VM’de Worker henüz kurulu / kayıtlı değil (yalnız Proxmox VM kaydını sakla)')
        self.worker_mode_enrolled.setChecked(True)
        worker_layout.addWidget(self.worker_mode_enrolled)
        worker_layout.addWidget(self.worker_mode_unenrolled)

        self.enrolled_box = QWidget()
        enr_form = QFormLayout(self.enrolled_box)
        enr_row = QHBoxLayout()
        self.worker_combo = QComboBox()
        self.guided_onboard_button = QPushButton('Rehberli Worker bağlantısı oluştur…')
        self.browse_enrollment_button = QPushButton('Enrollment JSON seç…')
        enr_row.addWidget(self.worker_combo, 1)
        enr_row.addWidget(self.guided_onboard_button)
        enr_row.addWidget(self.browse_enrollment_button)
        enr_form.addRow('Worker enrollment', enr_row)

        worker_btn_row = QHBoxLayout()
        self.test_worker_button = QPushButton('Worker kimliğini, konuk OS sürümünü ve LAB araçlarını sına')
        worker_btn_row.addWidget(self.test_worker_button)
        worker_btn_row.addStretch(1)
        enr_form.addRow('', worker_btn_row)
        worker_layout.addWidget(self.enrolled_box)

        self.unenrolled_guide = QLabel(
            'Worker kayıtlı değil: Proxmox API, konuk işletim sistemi içinde analiz çalıştırmaz ve arka planda '
            'otomatik yönetici kurulumu yapmaz (Proxmox API kimliği ≠ konuk OS SSH erişimi). '
            'Konuk VM üzerinde AnkaRe Worker kuruluysa elle JSON yazmadan yukarıdaki '
            '"Rehberli Worker bağlantısı oluştur…" düğmesiyle pinli 0600 enrollment oluşturabilirsiniz; '
            'kurulu değilse önce konuk içinde açık yönetici onayıyla Worker kurup ardından rehberli sihirbazı çalıştırın.'
        )
        self.unenrolled_guide.setWordWrap(True)
        self.unenrolled_guide.setTextFormat(Qt.PlainText)
        self.unenrolled_guide.setVisible(False)
        worker_layout.addWidget(self.unenrolled_guide)

        self.worker_status_label = QLabel('Worker durumu: sınanmadı.')
        self.worker_status_label.setWordWrap(True)
        self.worker_status_label.setTextFormat(Qt.PlainText)
        worker_layout.addWidget(self.worker_status_label)

        self.worker_inventory_text = QPlainTextEdit()
        self.worker_inventory_text.setReadOnly(True)
        self.worker_inventory_text.setMinimumHeight(120)
        worker_layout.addWidget(self.worker_inventory_text)

        layout.addWidget(worker_group)

        # --- Footer ---
        footer = QHBoxLayout()
        self.save_button = QPushButton('Proxmox VM eşlemesini kaydet (gizli anahtar kaydedilmez)')
        self.delete_button = QPushButton('Kaydı sil')
        self.delete_button.setVisible(existing_association is not None)
        self.close_button = QPushButton('Kapat')
        footer.addWidget(self.save_button)
        footer.addWidget(self.delete_button)
        footer.addStretch(1)
        footer.addWidget(self.close_button)
        outer.addLayout(footer)

        # Signals
        self.tls_mode_combo.currentIndexChanged.connect(self._on_tls_mode_changed)
        self.ca_browse_button.clicked.connect(self._browse_ca)
        self.inspect_cert_button.clicked.connect(self.inspect_certificate)
        self.connect_button.clicked.connect(self.test_proxmox_connection)
        self.endpoint_edit.textChanged.connect(self._on_endpoint_edited)
        self.token_id_edit.textChanged.connect(self._on_connection_fields_edited)
        self.token_secret_edit.textChanged.connect(self._on_connection_fields_edited)
        self.fingerprint_edit.textChanged.connect(self._on_connection_fields_edited)
        self.ca_file_edit.textChanged.connect(self._on_connection_fields_edited)
        self.vm_table.itemSelectionChanged.connect(self._on_vm_selection_changed)
        self.worker_mode_enrolled.toggled.connect(self._on_worker_mode_changed)
        self.worker_combo.currentIndexChanged.connect(self._on_worker_selection_changed)
        self.guided_onboard_button.clicked.connect(self._open_guided_worker_onboarding)
        self.browse_enrollment_button.clicked.connect(self._browse_enrollment)
        self.test_worker_button.clicked.connect(self.test_worker)
        self.save_button.clicked.connect(self.save_association)
        self.delete_button.clicked.connect(self.delete_association)
        self.close_button.clicked.connect(self.reject)

        self._reload_worker_catalog()
        if existing_association is not None:
            self._load_existing(existing_association)
        self._on_tls_mode_changed()
        self._on_worker_mode_changed()
        self._update_buttons()

    def _reload_worker_catalog(self, select_sha=None, extra_profile=None):
        self.worker_combo.blockSignals(True)
        try:
            self.worker_combo.clear()
            self.worker_combo.addItem('— Mevcut Worker enrollment seçin —', None)
            seen = set()
            try:
                entries = self.catalog.entries()
            except (OSError, ValueError, RuntimeError):
                entries = []
            for entry in entries:
                seen.add(entry['sha256'])
                self.worker_combo.addItem(f"{entry['label']} ({entry['sha256'][:10]}…)", entry)
                if select_sha and entry['sha256'] == select_sha:
                    self.worker_combo.setCurrentIndex(self.worker_combo.count() - 1)
            if extra_profile is not None and extra_profile['sha256'] not in seen:
                self.worker_combo.addItem(
                    f"{extra_profile['label']} [bağlı dosya · {extra_profile['sha256'][:10]}…]",
                    extra_profile,
                )
                if select_sha == extra_profile['sha256']:
                    self.worker_combo.setCurrentIndex(self.worker_combo.count() - 1)
        finally:
            self.worker_combo.blockSignals(False)

    def _load_existing(self, assoc):
        self.nickname_edit.setText(assoc['label'])
        self.endpoint_edit.setText(assoc['endpoint'])
        self.token_id_edit.setText(assoc['token_id'])
        tls = assoc['tls']
        idx = self.tls_mode_combo.findData(tls['mode'])
        if idx >= 0:
            self.tls_mode_combo.setCurrentIndex(idx)
        if tls.get('ca_file'):
            self.ca_file_edit.setText(tls['ca_file'])
        if tls.get('fingerprint_sha256'):
            self.fingerprint_edit.setText(tls['fingerprint_sha256'])
        vm = assoc['vm']
        self.selected_vm = {
            'node': vm['node'],
            'vmid': vm['vmid'],
            'name': vm['last_observed_name'],
            'vm_type': vm['vm_type'],
            'status': 'unknown',
        }
        self.selected_vm_label.setText(
            f"Kayıtlı VM: {vm['node']}/{vm['vmid']} ({vm['last_observed_name']}) — "
            'canlı durum için token gizli anahtarını girip Proxmox’u yenileyin.'
        )
        self.proxmox_status_label.setText(
            'Proxmox API: DOĞRULANMADI — kayıtlı Proxmox bağlantısı yüklendi '
            '(gizli token saklanmaz; canlı API doğrulaması için oturumda yeniden girin).'
        )
        worker = assoc.get('worker')
        if worker is None:
            self.worker_mode_unenrolled.setChecked(True)
            self.worker_status_label.setText('Worker kayıtlı değil (manuel Windows Worker kurulumu gerekli).')
        else:
            self.worker_mode_enrolled.setChecked(True)
            extra = {
                'profile': worker['enrollment_profile'],
                'sha256': worker['enrollment_sha256'],
                'label': Path(worker['enrollment_profile']).name,
                'lab_id': worker['lab_id'],
                'expected_worker_id': worker.get('expected_worker_id'),
                'expected_machine_id': worker.get('expected_machine_id'),
            }
            self._reload_worker_catalog(select_sha=worker['enrollment_sha256'], extra_profile=extra)
            self.worker_status_label.setText(
                f"Kayıtlı Worker pini: LAB {worker['lab_id'][:12]}… (canlı hazırlık için Worker’ı sınayın)."
            )

    def _on_tls_mode_changed(self):
        mode = self.tls_mode_combo.currentData()
        show_ca = mode == 'system_ca'
        show_fp = mode == 'pinned_sha256'
        self.ca_row_widget.setVisible(show_ca)
        ca_label = self.conn_form.labelForField(self.ca_row_widget)
        if ca_label is not None:
            ca_label.setVisible(show_ca)
        self.fp_row_widget.setVisible(show_fp)
        fp_label = self.conn_form.labelForField(self.fp_row_widget)
        if fp_label is not None:
            fp_label.setVisible(show_fp)
        self.cert_info_label.setVisible(show_fp)
        self._invalidate_proxmox_requests()

    def _on_endpoint_edited(self):
        self._invalidate_proxmox_requests()
        if self.existing_association is None:
            self.last_inventory = None
            self.selected_vm = None
            self.vm_table.setRowCount(0)
            self.selected_vm_label.setText('Seçili VM: (henüz seçilmedi)')
            self._update_buttons()

    def _on_connection_fields_edited(self):
        self._invalidate_proxmox_requests()

    def _invalidate_proxmox_requests(self):
        self._cert_seq += 1
        self._conn_seq += 1
        if not self._closed:
            self.connect_button.setEnabled(True)
            self.inspect_cert_button.setEnabled(True)

    def _invalidate_worker_probe(self):
        self._worker_probe_seq += 1
        self._active_probe_seq = None
        self._active_probe_entry = None
        if self.worker_probe.state() != QProcess.NotRunning:
            self.worker_timer.stop()
            self.worker_probe.kill()

    def _on_worker_mode_changed(self):
        self._invalidate_worker_probe()
        enrolled = self.worker_mode_enrolled.isChecked()
        self.enrolled_box.setVisible(enrolled)
        self.unenrolled_guide.setVisible(not enrolled)
        if not enrolled:
            self.verified_worker_reply = None
            self.verified_worker_entry = None
            self.verified_tool_policy = None
            self.worker_status_label.setText('Worker kayıtlı değil olarak işaretlenecek.')
            self.worker_inventory_text.clear()
        self._update_buttons()

    def _on_worker_selection_changed(self):
        self._invalidate_worker_probe()
        self.verified_worker_reply = None
        self.verified_worker_entry = None
        self.verified_tool_policy = None
        self.worker_inventory_text.clear()
        data = self.worker_combo.currentData()
        self.worker_status_label.setText(
            'Worker seçildi · kimlik ve hazırlık henüz sınanmadı.' if data else 'Worker enrollment seçilmedi.'
        )
        self._update_buttons()

    def _browse_ca(self):
        path, _ = QFileDialog.getOpenFileName(self, 'Özel CA Sertifikası (PEM)', '', 'PEM (*.pem *.crt);;Tüm dosyalar (*)')
        if path:
            self.ca_file_edit.setText(path)

    def _open_guided_worker_onboarding(self):
        from rehkc_worker_onboarding import WorkerOnboardingDialog
        vm = self.selected_vm
        suggested = self.nickname_edit.text().strip() or (
            f"Proxmox {vm['node']}/{vm['vmid']} ({vm['name']})" if isinstance(vm, dict) else ''
        )
        pref = f"{vm['node']}/{vm['vmid']}" if isinstance(vm, dict) else None
        dlg = WorkerOnboardingDialog(
            self,
            catalog=self.catalog,
            suggested_label=suggested,
            provider_reference=pref,
        )
        if dlg.exec_() and dlg.created_enrollment is not None:
            entry = dlg.created_enrollment['catalog_entry']
            self.worker_mode_enrolled.setChecked(True)
            self._reload_worker_catalog(select_sha=entry['sha256'])
            self._on_worker_selection_changed()
            if isinstance(dlg.created_enrollment.get('inspect_reply'), dict):
                reply_copy = dict(dlg.created_enrollment['inspect_reply'])
                gos = dlg.created_enrollment.get('guest_os_context')
                if isinstance(gos, dict):
                    reply_copy['guest_os_context'] = gos
                self.verified_worker_reply = reply_copy
                self.verified_worker_entry = entry
                os_txt = format_guest_os_summary(gos) if isinstance(gos, dict) else ''
                self.worker_status_label.setText(
                    f"Rehberli Worker doğrulandı ve kaydedildi · {os_txt} · LAB {self.verified_worker_reply['lab_id'][:12]}…"
                )
            self._update_buttons()

    def _browse_enrollment(self):
        path, _ = QFileDialog.getOpenFileName(self, 'Mevcut Worker enrollment JSON', '', 'JSON (*.json)')
        if not path:
            return
        try:
            _, locator, digest = enrollment(path)
        except Exception as exc:
            self.worker_status_label.setText('Enrollment dosyası geçersiz: ' + redact_secrets(str(exc))[:240])
            return
        extra = {
            'profile': str(Path(path).absolute()),
            'sha256': digest,
            'label': Path(path).name,
            'lab_id': locator,
        }
        self._reload_worker_catalog(select_sha=digest, extra_profile=extra)
        self._on_worker_selection_changed()

    def _build_tls_config(self):
        mode = self.tls_mode_combo.currentData()
        if mode == 'system_ca':
            ca_text = self.ca_file_edit.text().strip() or None
            if ca_text and not Path(ca_text).is_absolute():
                raise ValueError('CA sertifika dosyası mutlak yol olmalı')
            return TlsTrustConfig(mode='system_ca', ca_file=ca_text, fingerprint_sha256=None)
        fp_text = self.fingerprint_edit.text().strip()
        if not fp_text:
            raise ValueError(
                'Sabit parmak izi modunda SHA-256 sertifika parmak izi girin veya "Sertifikayı incele" ile doğrulayın'
            )
        return TlsTrustConfig(mode='pinned_sha256', ca_file=None, fingerprint_sha256=normalize_sha256_fingerprint(fp_text))

    def _start_thread(self, worker):
        self._inflight_thread = worker
        _active_threads.add(worker)
        worker.finished.connect(lambda w=worker: _active_threads.discard(w))
        worker.start()

    def inspect_certificate(self):
        if self._closed:
            return
        try:
            canonical_ep, _, _ = normalize_proxmox_endpoint(self.endpoint_edit.text())
        except ValueError as exc:
            self.cert_info_label.setText('Sertifika incelenemedi: ' + str(exc))
            return
        self._cert_seq += 1
        seq = self._cert_seq
        self.inspect_cert_button.setEnabled(False)
        self.cert_info_label.setText(f'TLS sertifikası inceleniyor ({canonical_ep} · token gönderilmez)…')
        worker = _CertInspectWorker(seq, canonical_ep)
        worker.completed.connect(self._on_cert_inspect_completed)
        self._start_thread(worker)

    def _on_cert_inspect_completed(self, seq, ok, info, error_text):
        if self._closed or seq != self._cert_seq:
            return
        self.inspect_cert_button.setEnabled(True)
        if not ok or not isinstance(info, dict):
            self.cert_info_label.setText('Sertifika alınamadı: ' + (error_text or 'bilinmeyen hata'))
            return
        self.last_cert_info = info
        fp = info['fingerprint_sha256']
        summary = (
            f"Gözlenen sunucu sertifikası ({info['endpoint']}) — henüz otomatik kabul edilmedi:\n"
            f"SHA-256: {fp}\n"
            f"Subject: {info.get('subject') or '(bilinmiyor)'}\n"
            f"Issuer: {info.get('issuer') or '(bilinmiyor)'}\n"
            f"Geçerlilik: {info.get('not_before') or '?'} → {info.get('not_after') or '?'}"
        )
        self.cert_info_label.setText(summary)
        choice = QMessageBox.question(
            self,
            'Proxmox TLS Sertifika Parmak İzini Doğrula',
            summary + '\n\nBu parmak izinin kendi Proxmox sunucunuza ait olduğunu doğrulayıp sabitlemek istiyor musunuz?',
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if choice == QMessageBox.Yes:
            self.fingerprint_edit.setText(fp)

    def test_proxmox_connection(self):
        if self._closed:
            return
        try:
            canonical_ep, _, _ = normalize_proxmox_endpoint(self.endpoint_edit.text())
            creds = ProxmoxCredentials(self.token_id_edit.text(), self.token_secret_edit.text())
            tls_cfg = self._build_tls_config()
        except ValueError as exc:
            self.proxmox_status_label.setText(
                'Bağlantı başlatılamadı: ' + redact_secrets(str(exc), (self.token_secret_edit.text(),))
            )
            return
        self._conn_seq += 1
        seq = self._conn_seq
        self.connect_button.setEnabled(False)
        self.proxmox_status_label.setText(f'Proxmox API sorgulanıyor ({canonical_ep} · salt-okunur GET)…')
        worker = _ProxmoxInventoryWorker(seq, canonical_ep, creds, tls_cfg)
        worker.completed.connect(self._on_proxmox_inventory_completed)
        self._start_thread(worker)

    def _on_proxmox_inventory_completed(self, seq, ok, inventory, error_text):
        if self._closed or seq != self._conn_seq:
            return
        self.connect_button.setEnabled(True)
        if not ok or inventory is None:
            self.last_inventory = None
            self.proxmox_status_label.setText('Proxmox bağlantısı başarısız: ' + (error_text or 'bilinmeyen hata'))
            self._update_buttons()
            return
        self.last_inventory = inventory
        self._populate_vm_table(inventory)
        ver_part = f' · {inventory.cluster_version}' if inventory.cluster_version else ''
        status_text = f"Proxmox bağlı ({inventory.endpoint}{ver_part}) · {len(inventory.vms)} QEMU VM bulundu."
        if inventory.permission_warning:
            status_text += '\n' + inventory.permission_warning
        self.proxmox_status_label.setText(status_text)

        notice_lines = list(inventory.notes)
        if self.existing_association is not None and self.existing_association['endpoint'] == inventory.endpoint:
            rec = reconcile_vm_observation(self.existing_association, inventory)
            self.last_reconciliation = rec
            notice_lines.extend(rec['warnings'])
            if rec['state'] == 'found' and rec['vm'] is not None:
                self._select_vm_in_table(rec['vm'].node, rec['vm'].vmid)
            else:
                vm = self.existing_association['vm']
                self.selected_vm_label.setText(
                    f"UYARI: Kayıtlı VM {vm['node']}/{vm['vmid']} ({vm['last_observed_name']}) canlı envanterde "
                    'bulunamadı veya yetki dışı — sessiz yeniden eşleme YAPILMADI.'
                )
        else:
            # Fresh connection: NEVER auto-select any VM (including VM116).
            self.vm_table.clearSelection()
            self.selected_vm = None
            self.selected_vm_label.setText('Seçili VM: (listeden bir QEMU VM satırına tıklayın)')
        self.vm_notice_label.setText('\n'.join(notice_lines) if notice_lines else 'Hedef QEMU VM satırını seçin.')
        self._update_buttons()

    def _populate_vm_table(self, inventory):
        self.vm_table.blockSignals(True)
        try:
            self.vm_table.setRowCount(len(inventory.vms))
            for row_idx, vm in enumerate(inventory.vms):
                status_disp = vm.status + (' (şablon)' if vm.template else '')
                values = (vm.node, str(vm.vmid), vm.name, vm.vm_type, status_disp)
                for col, text in enumerate(values):
                    item = QTableWidgetItem(text)
                    if col == 0:
                        item.setData(Qt.UserRole, vm.to_dict())
                    self.vm_table.setItem(row_idx, col, item)
            self.vm_table.clearSelection()
        finally:
            self.vm_table.blockSignals(False)

    def _select_vm_in_table(self, node, vmid):
        for row in range(self.vm_table.rowCount()):
            item = self.vm_table.item(row, 0)
            data = item.data(Qt.UserRole) if item is not None else None
            if isinstance(data, dict) and data.get('node') == node and data.get('vmid') == vmid:
                self.vm_table.selectRow(row)
                self._on_vm_selection_changed()
                return True
        return False

    def _on_vm_selection_changed(self):
        rows = self.vm_table.selectionModel().selectedRows() if self.vm_table.selectionModel() else []
        if not rows:
            return
        row_idx = rows[0].row()
        item = self.vm_table.item(row_idx, 0)
        data = item.data(Qt.UserRole) if item is not None else None
        if not isinstance(data, dict):
            return
        prev_vm = self.selected_vm
        self.selected_vm = dict(data)
        extra = ''
        if (isinstance(prev_vm, dict)
                and (prev_vm.get('node'), prev_vm.get('vmid')) != (data.get('node'), data.get('vmid'))
                and self.verified_worker_reply is not None):
            self._invalidate_worker_probe()
            self.verified_worker_reply = None
            self.verified_worker_entry = None
            self.verified_tool_policy = None
            self.worker_status_label.setText(
                'Seçili VM değişti; yeni VM için Worker kimliğini yeniden sınayın (sessiz VM eşleme yapılmaz).'
            )
            self.worker_inventory_text.clear()
        if data.get('status') != 'running':
            extra = ' — UYARI: VM şu an çalışmıyor; AnkaRe VM’yi otomatik başlatmaz.'
        if data.get('template'):
            extra += ' — UYARI: Bu kayıt bir VM şablonudur.'
        self.selected_vm_label.setText(
            f"Seçili VM: {data['node']}/{data['vmid']} · {data['name']} · durum={data['status']}{extra}"
        )
        self._update_buttons()

    def test_worker(self):
        if self._closed or self.worker_probe.state() != QProcess.NotRunning:
            return
        entry = self.worker_combo.currentData()
        if not isinstance(entry, dict):
            self.worker_status_label.setText('Önce bir Worker enrollment JSON seçin.')
            return
        self.verified_worker_reply = None
        self.verified_worker_entry = None
        self.verified_tool_policy = None
        self.worker_inventory_text.clear()
        self._worker_probe_seq += 1
        self._active_probe_seq = self._worker_probe_seq
        self._active_probe_entry = dict(entry)
        self._worker_timed_out = False
        self.test_worker_button.setEnabled(False)
        self.worker_status_label.setText('Worker kimliği, pinleri ve kurulu LAB araçları doğrulanıyor…')
        args = [
            '-E', '-s', '-B',
            str(Path(__file__).with_name('rea_lab_selection.py')),
            entry['profile'],
            entry['sha256'],
        ]
        self.worker_probe.start(sys.executable, args)
        self.worker_timer.start(35000)

    def _worker_probe_error(self, error):
        if error == QProcess.FailedToStart:
            self.worker_timer.stop()
            self._update_buttons()
            self.worker_status_label.setText('Worker bağlantı denetimi başlatılamadı.')

    def _worker_probe_timeout(self):
        if self.worker_probe.state() != QProcess.NotRunning:
            self._worker_timed_out = True
            self.worker_probe.kill()

    def _worker_probe_finished(self, code, exit_status):
        self.worker_timer.stop()
        if self._closed:
            return
        timed_out = self._worker_timed_out
        self._worker_timed_out = False
        probe_seq = getattr(self, '_active_probe_seq', None)
        entry = getattr(self, '_active_probe_entry', None)
        current_entry = self.worker_combo.currentData()
        if (probe_seq != self._worker_probe_seq
                or not self.worker_mode_enrolled.isChecked()
                or not isinstance(entry, dict)
                or not isinstance(current_entry, dict)
                or current_entry.get('sha256') != entry.get('sha256')):
            self._update_buttons()
            return
        self.test_worker_button.setEnabled(True)
        raw = bytes(self.worker_probe.readAllStandardOutput())
        err = bytes(self.worker_probe.readAllStandardError()).decode('utf-8', 'replace').strip()
        try:
            if timed_out:
                raise TimeoutError('Worker doğrulama zaman aşımına uğradı')
            if code or exit_status != QProcess.NormalExit or len(raw) > 262144:
                raise ValueError('Worker probe failed')
            reply = json.loads(raw)
            if reply.get('enrollment_sha256') != entry['sha256']:
                raise ValueError('Worker seçimi değişti')
            if (self.existing_association is not None
                    and self.existing_association.get('worker') is not None
                    and self.existing_association['worker']['enrollment_sha256'] == entry['sha256']):
                verify_worker_matches_association(self.existing_association, reply)
            worker = reply['worker']
            self.verified_worker_reply = reply
            self.verified_worker_entry = entry
            self.verified_tool_policy = evaluate_lab_tool_reuse(
                reply.get('lab_tools'),
                worker_identity=worker,
                os_probe=reply.get('guest_os_probe'),
                guest_os_context=reply.get('guest_os_context'),
                lab_id=reply.get('lab_id'),
                machine_id=worker.get('machine_id'),
                x64dbg_gui_report=reply.get('x64dbg_gui'),
                ida_report=reply.get('ida'),
                association=self.existing_association if self.last_inventory is None else None,
            )
            gos = self.verified_tool_policy.get('guest_os') or {}
            os_summary = format_guest_os_summary(gos) if isinstance(gos, dict) else f"{worker['os']}/{worker['architecture']}"
            ready = reply.get('ready') is True
            self.worker_status_label.setText(
                f"Worker doğrulandı · Çevrimiçi ve hazır ({os_summary} · "
                f"LAB {reply['lab_id'][:12]}…)"
                if ready else
                f"Worker kimliği doğrulandı · hazır değil ({os_summary} · LAB {reply['lab_id'][:12]}…)"
            )
            lines = [
                f"LAB: {reply['lab_id']}",
                f"Sistem: {worker['os']} / {worker['architecture']} · {os_summary} · Kaynak: {gos.get('source', 'unknown')} ({gos.get('os_detail_source', 'unknown')})",
                f"Worker ID: {worker['worker_id']}",
                f"Makine ID: {worker['machine_id']}",
                '',
                *self.verified_tool_policy['summary_lines'],
            ]
            xg = reply.get('x64dbg_gui')
            if isinstance(xg, dict) and xg.get('supported'):
                gui_meta = xg.get('x64dbg_gui') or {}
                hl_meta = xg.get('x64dbg_headless') or {}
                lines.append(
                    'İnteraktif x64dbg GUI: '
                    + ('HAZIR (Session 1)' if xg.get('gui_ready') else 'ENGELLİ/KİLİTLİ')
                    + (f" · {gui_meta.get('path')} [SHA-256: {gui_meta.get('sha256')}]" if gui_meta.get('path') else '')
                )
                if hl_meta.get('path'):
                    lines.append(f"x64dbg Headless: {hl_meta.get('path')} [SHA-256: {hl_meta.get('sha256')}]")
            self.worker_inventory_text.setPlainText('\n'.join(lines))
        except TimeoutError:
            self.verified_worker_reply = None
            self.verified_worker_entry = None
            self.verified_tool_policy = None
            self.worker_status_label.setText('Zaman aşımı: Worker doğrulama yanıt vermedi; LAB durumu değiştirilmedi.')
        except Exception as exc:
            self.verified_worker_reply = None
            self.verified_worker_entry = None
            self.verified_tool_policy = None
            if err.splitlines()[-1:] == ['worker_pipe_unavailable']:
                self.worker_status_label.setText('SSH doğrulandı · Kayıtlı Worker pipe’ı yanıt vermedi (çevrimdışı).')
            else:
                self.worker_status_label.setText(
                    'Worker doğrulanamadı: ' + redact_secrets(str(exc))[:240]
                )
        self._update_buttons()

    def _update_buttons(self):
        can_save = self.selected_vm is not None
        self.save_button.setEnabled(can_save)
        self.test_worker_button.setEnabled(
            self.worker_mode_enrolled.isChecked()
            and self.worker_combo.currentData() is not None
            and self.worker_probe.state() == QProcess.NotRunning
        )

    def save_association(self):
        if self.selected_vm is None:
            self.proxmox_status_label.setText('Kaydetmeden önce bir QEMU VM seçin.')
            return
        try:
            canonical_ep, host, _ = normalize_proxmox_endpoint(self.endpoint_edit.text())
            tls_cfg = self._build_tls_config()
            token_id = self.token_id_edit.text().strip()
            vm = self.selected_vm
            label = self.nickname_edit.text().strip() or f"Proxmox {vm['node']}/{vm['vmid']} ({vm['name']})"
            worker_payload = None
            if self.worker_mode_enrolled.isChecked():
                selected_entry = self.worker_combo.currentData()
                if not isinstance(selected_entry, dict):
                    raise ValueError(
                        'Mevcut bir Worker enrollment JSON seçin veya "Worker henüz kurulu/kayıtlı değil" seçeneğini işaretleyin'
                    )
                prof_doc, locator, digest = enrollment(selected_entry['profile'])
                if digest != selected_entry['sha256']:
                    raise ValueError('Seçilen Worker enrollment dosyası değişmiş; yeniden seçin')
                expected_worker_id = prof_doc.get('expected_worker_id')
                expected_machine_id = prof_doc.get('expected_machine_id')
                verified_os = None
                verified_arch = None
                verified_extra = {}
                if (self.verified_worker_reply is not None
                        and self.verified_worker_reply.get('enrollment_sha256') == digest):
                    w = self.verified_worker_reply['worker']
                    expected_worker_id = w.get('worker_id')
                    expected_machine_id = w.get('machine_id')
                    verified_os = w.get('os')
                    verified_arch = w.get('architecture')
                    gos = (
                        self.verified_worker_reply.get('guest_os_context')
                        or (self.verified_tool_policy.get('guest_os') if isinstance(self.verified_tool_policy, dict) else None)
                    )
                    if isinstance(gos, dict) and gos.get('trusted'):
                        verified_extra = {
                            'verified_product_family': gos.get('product_family'),
                            'verified_edition': gos.get('distro_or_edition'),
                            'verified_version': gos.get('version_or_build'),
                            'verified_build': gos.get('build'),
                            'verified_os_fingerprint': gos.get('os_identity_sha256'),
                        }
                elif (self.existing_association is not None
                        and self.existing_association.get('worker') is not None
                        and self.existing_association['worker']['enrollment_sha256'] == digest):
                    old_w = self.existing_association['worker']
                    expected_worker_id = expected_worker_id or old_w.get('expected_worker_id')
                    expected_machine_id = expected_machine_id or old_w.get('expected_machine_id')
                    verified_os = old_w.get('verified_os')
                    verified_arch = old_w.get('verified_architecture')
                    for k in ('verified_product_family', 'verified_edition', 'verified_version', 'verified_build', 'verified_os_fingerprint'):
                        if k in old_w:
                            verified_extra[k] = old_w[k]
                catalog_sha = None
                try:
                    existing_entries = self.catalog.entries()
                except (OSError, ValueError, RuntimeError):
                    existing_entries = []
                if any(e['sha256'] == digest for e in existing_entries):
                    catalog_sha = digest
                else:
                    added = self.catalog.add(selected_entry['profile'], label)
                    catalog_sha = added['sha256']
                worker_payload = {
                    'enrollment_profile': str(Path(selected_entry['profile']).absolute()),
                    'enrollment_sha256': digest,
                    'lab_id': locator,
                    'expected_worker_id': expected_worker_id,
                    'expected_machine_id': expected_machine_id,
                    'catalog_sha256': catalog_sha,
                    'verified_os': verified_os,
                    'verified_architecture': verified_arch,
                    **verified_extra,
                }
            record = build_association_record(
                label=label,
                endpoint=canonical_ep,
                tls=tls_cfg,
                token_id=token_id,
                node=vm['node'],
                vmid=vm['vmid'],
                vm_name=vm.get('name') or f"vm-{vm['vmid']}",
                worker=worker_payload,
                association_id=self.existing_association['id'] if self.existing_association else None,
                created_utc=self.existing_association['created_utc'] if self.existing_association else None,
            )
            self.saved_association = self.associations.save(record)
            self.accept()
        except Exception as exc:
            secrets = (self.token_secret_edit.text(),)
            self.proxmox_status_label.setText('Kaydedilemedi: ' + redact_secrets(str(exc), secrets)[:300])

    def delete_association(self):
        if self.existing_association is None:
            return
        assoc_id = self.existing_association['id']
        try:
            self.associations.delete(assoc_id)
            self.deleted_association_id = assoc_id
            self.accept()
        except Exception as exc:
            self.proxmox_status_label.setText('Kayıt silinemedi: ' + redact_secrets(str(exc))[:240])

    def done(self, result):
        self._closed = True
        self._cert_seq += 1
        self._conn_seq += 1
        self._worker_probe_seq += 1
        self._inflight_thread = None
        self.worker_timer.stop()
        if self.worker_probe.state() != QProcess.NotRunning:
            self.worker_probe.kill()
            self.worker_probe.waitForFinished(1000)
        # Clear transient secret from widget memory on close.
        self.token_secret_edit.clear()
        super().done(result)
